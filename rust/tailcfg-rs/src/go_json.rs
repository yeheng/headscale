//! Go's `encoding/json` output, byte for byte.
//!
//! Go escapes more than JSON asks for: `encoding/json` writes `<`, `>` and
//! `&` as `\u003c`, `\u003e` and `\u0026` (HTML escaping is on unless an
//! encoder is told otherwise, and the original never does), and U+2028 and
//! U+2029 as `\u2028` and `\u2029`. A user's display name from an identity
//! provider, a hostname or an SSH user can carry any of them.
//!
//! The values the two produce decode to the same thing, so a client does not
//! care; the golden corpus and the captures do, because they are compared as
//! bytes. Everything the server puts on the wire goes through here.
//!
//! What the types already do, and this module leaves alone: the field order
//! (the declaration order), the presence of the fields, the float format
//! ([`crate::serde_util::go_float`]), and the order of the keys of a map (a
//! Go map is written with its keys sorted as strings).
//!
//! The indentation is Go's `json.MarshalIndent(v, "", "  ")`: two spaces, and
//! an empty list or object stays `[]` or `{}`.

use std::io;

use serde::Serialize;
use serde_json::ser::{CharEscape, Formatter, PrettyFormatter};

/// Serializes a value the way Go's `json.Marshal` does: compact.
pub fn to_vec<T: ?Sized + Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    let mut out = Vec::new();
    to_writer(&mut out, value)?;
    Ok(out)
}

/// Serializes a value the way Go's `json.Marshal` does, as text.
pub fn to_string<T: ?Sized + Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let bytes = to_vec(value)?;
    // serde_json only writes valid UTF-8.
    Ok(String::from_utf8(bytes).unwrap_or_default())
}

/// Serializes a value the way Go's `json.MarshalIndent(v, "", "  ")` does.
pub fn to_string_pretty<T: ?Sized + Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let mut out = Vec::new();
    to_writer_pretty(&mut out, value)?;
    Ok(String::from_utf8(out).unwrap_or_default())
}

/// Writes a value the way Go's `json.Marshal` does: compact.
pub fn to_writer<W: ?Sized + io::Write, T: ?Sized + Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), serde_json::Error> {
    let mut serializer = serde_json::Serializer::with_formatter(writer, GoFormatter::compact());
    value.serialize(&mut serializer)
}

/// Writes a value the way Go's `json.MarshalIndent(v, "", "  ")` does.
pub fn to_writer_pretty<W: ?Sized + io::Write, T: ?Sized + Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), serde_json::Error> {
    let mut serializer = serde_json::Serializer::with_formatter(writer, GoFormatter::pretty());
    value.serialize(&mut serializer)
}

/// `serde_json`'s formatter with Go's string escaping.
///
/// Everything but the string fragments is the standard formatter's: the
/// structure, the indentation and the numbers are the same in both
/// languages once the types have done their part.
#[derive(Debug, Default)]
enum GoFormatter {
    /// `json.Marshal`.
    #[default]
    Compact,
    /// `json.MarshalIndent(v, "", "  ")`.
    Pretty(PrettyFormatter<'static>),
}

impl GoFormatter {
    fn compact() -> Self {
        Self::Compact
    }

    fn pretty() -> Self {
        Self::Pretty(PrettyFormatter::with_indent(b"  "))
    }
}

macro_rules! forward {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            fn $name<W: ?Sized + io::Write>(
                &mut self,
                writer: &mut W,
                $($arg: $ty,)*
            ) -> io::Result<()> {
                match self {
                    Self::Compact => serde_json::ser::CompactFormatter.$name(writer, $($arg,)*),
                    Self::Pretty(pretty) => pretty.$name(writer, $($arg,)*),
                }
            }
        )*
    };
}

impl Formatter for GoFormatter {
    forward! {
        write_null();
        write_bool(value: bool);
        write_i8(value: i8);
        write_i16(value: i16);
        write_i32(value: i32);
        write_i64(value: i64);
        write_i128(value: i128);
        write_u8(value: u8);
        write_u16(value: u16);
        write_u32(value: u32);
        write_u64(value: u64);
        write_u128(value: u128);
        write_f32(value: f32);
        write_f64(value: f64);
        write_number_str(value: &str);
        begin_string();
        end_string();
        write_byte_array(value: &[u8]);
        begin_array();
        end_array();
        begin_array_value(first: bool);
        end_array_value();
        begin_object();
        end_object();
        begin_object_key(first: bool);
        end_object_key();
        begin_object_value();
        end_object_value();
        write_char_escape(char_escape: CharEscape);
        write_raw_fragment(fragment: &str);
    }

    /// The one that differs: Go escapes `<`, `>`, `&`, U+2028 and U+2029
    /// inside a string, and this is where every string, keys included,
    /// passes through.
    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let _ = self;
        let mut rest = fragment;
        while let Some(index) = rest.find(GO_ESCAPES) {
            writer.write_all(&rest.as_bytes()[..index])?;
            let character = rest[index..].chars().next().unwrap_or('<');
            writer.write_all(go_escape(character).as_bytes())?;
            rest = &rest[index + character.len_utf8()..];
        }
        writer.write_all(rest.as_bytes())
    }
}

/// The characters Go escapes inside a string, on top of JSON's own.
const GO_ESCAPES: [char; 5] = ['<', '>', '&', '\u{2028}', '\u{2029}'];

/// The escape Go writes for one of [`GO_ESCAPES`].
fn go_escape(character: char) -> &'static str {
    match character {
        '<' => "\\u003c",
        '>' => "\\u003e",
        '&' => "\\u0026",
        '\u{2028}' => "\\u2028",
        _ => "\\u2029",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The expected strings are the output of Go's `encoding/json` for the
    /// same inputs.
    #[test]
    fn strings_are_escaped_like_go() {
        let cases: [(&str, &str); 11] = [
            ("<>&", "\"\\u003c\\u003e\\u0026\""),
            ("a\u{2028}b\u{2029}c", "\"a\\u2028b\\u2029c\""),
            (
                "q\" b\\ n\n t\t del\x7f c\u{1}",
                "\"q\\\" b\\\\ n\\n t\\t del\x7f c\\u0001\"",
            ),
            ("héllo → 😀", "\"héllo → 😀\""),
            ("😀<", "\"😀\\u003c\""),
            ("", "\"\""),
            ("\u{85}\u{a0}\u{2027}", "\"\u{85}\u{a0}\u{2027}\""),
            ("\x7f\u{1b}[", "\"\x7f\\u001b[\""),
            ("/slash/'", "\"/slash/'\""),
            ("\u{200b}\u{feff}", "\"\u{200b}\u{feff}\""),
            // Nothing to escape: written as is.
            ("plain-ident_ifier.:", "\"plain-ident_ifier.:\""),
        ];
        for (input, expected) in cases {
            assert_eq!(to_string(&input).expect("a string"), expected, "{input:?}");
        }
    }

    /// The document is Go's `json.Marshal` of the same value.
    #[test]
    fn a_document_is_written_like_go() {
        let value = json!({
            "s": "<a&b>",
            "list": [1, 2],
            "e": {},
            "nil": null,
        });
        assert_eq!(
            to_string(&value).expect("a document"),
            "{\"e\":{},\"list\":[1,2],\"nil\":null,\"s\":\"\\u003ca\\u0026b\\u003e\"}"
        );
    }

    /// A float behind Go's own format goes through the formatter untouched.
    #[test]
    fn a_float_in_go_s_format_is_written_as_go_writes_it() {
        #[derive(Serialize)]
        struct Region {
            #[serde(
                rename = "Latitude",
                serialize_with = "crate::serde_util::serialize_f64"
            )]
            latitude: f64,
            #[serde(
                rename = "Longitude",
                serialize_with = "crate::serde_util::serialize_f64"
            )]
            longitude: f64,
        }
        let region = Region {
            latitude: 30.0,
            longitude: 1e21,
        };
        assert_eq!(
            to_string(&region).expect("a document"),
            "{\"Latitude\":30,\"Longitude\":1e+21}"
        );
    }

    /// An empty list and an empty object stay compact inside an indented
    /// document, as in Go's `MarshalIndent`.
    #[test]
    fn the_indentation_is_go_s() {
        let value = json!([[], {}, [1]]);
        let expected = "[\n  [],\n  {},\n  [\n    1\n  ]\n]";
        assert_eq!(to_string_pretty(&value).expect("indented"), expected);
    }

    /// A key is escaped like a value.
    #[test]
    fn object_keys_are_escaped_like_go() {
        let value = json!({"a<b": 1});
        assert_eq!(to_string(&value).expect("a document"), "{\"a\\u003cb\":1}");
    }

    #[test]
    fn the_compact_and_pretty_forms_write_the_same_bytes_without_whitespace() {
        #[derive(Serialize)]
        struct Node {
            #[serde(rename = "Name")]
            name: &'static str,
            #[serde(rename = "Tags", skip_serializing_if = "Option::is_none")]
            tags: Option<[&'static str; 1]>,
        }
        let node = Node {
            name: "a&b",
            tags: Some(["tag:x"]),
        };
        assert_eq!(
            to_string(&node).expect("compact"),
            "{\"Name\":\"a\\u0026b\",\"Tags\":[\"tag:x\"]}"
        );
        assert_eq!(
            to_string_pretty(&node).expect("pretty"),
            "{\n  \"Name\": \"a\\u0026b\",\n  \"Tags\": [\n    \"tag:x\"\n  ]\n}"
        );
    }
}
