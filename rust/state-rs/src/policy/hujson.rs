//! `HuJSON`, the format a policy is written in: JSON with comments and trailing
//! commas (`github.com/tailscale/hujson`).
//!
//! The original parses every policy text with `hujson.Parse`
//! (`hscontrol/policy/v2/policy.go`, `report.go`), so the port needs the same
//! reader before it can decode a single policy: a policy file is `HuJSON`, and the
//! stored `policies.data` column holds what an operator wrote, comments and all.
//!
//! What is ported here is the reader and the two functions the original builds on
//! it:
//!
//! - [`parse`] — `hujson.Parse`: a value with its byte offsets and the comments
//!   around it, or an error that names a line and a column.
//! - [`standardize`] — `hujson.Standardize`: the same document as standard JSON,
//!   every comment and trailing comma replaced by a space so that a byte offset
//!   and a line number still mean what they meant in the input.
//! - [`check_policy_text`] — `CheckPolicyText` (`policy.go:52`): the one answer
//!   start-up, a reload, the file watch and API v0 give for the same bytes.
//!
//! The grammar is hujson's: whitespace is ` \t\r\n`, a line comment runs to the
//! next `\n` (and a U+2028 or U+2029 in one is an error, as it is there), a block
//! comment runs to `*/`, and a comma may precede the `}` or `]` that closes its
//! object or array. A number, a string, `true`, `false` and `null` are then held
//! to `encoding/json`'s own rules, which hujson reaches through `json.Valid`;
//! that is what makes `01`, `1.` and `+1` a refusal rather than a value.
//!
//! A character in a refusal is quoted as Go's `strconv.QuoteRune` quotes it
//! ([`crate::policy::report::go_quote_rune`]), so the sentence an operator reads
//! is the original's, not only the place.

use std::fmt;
use std::ops::Range;

/// What a JSON value is, as Go's `Value.Kind` reports it.
///
/// A number is [`Kind::Number`] whatever its text: the original reduces every
/// number to one kind, because a policy never asks which spelling it had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `null`
    Null,
    /// `false`
    False,
    /// `true`
    True,
    /// A quoted string.
    String,
    /// A number, in any spelling `encoding/json` accepts.
    Number,
    /// An object.
    Object,
    /// An array.
    Array,
}

/// One value of a document, with the bytes around it.
///
/// The three ranges are what hujson calls `BeforeExtra`, the value itself and
/// `AfterExtra`: comments and whitespace, which a policy never reads but a
/// report points at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node<'a> {
    /// The comments and whitespace before the value.
    pub before: &'a [u8],
    /// The offset of the first byte of the value.
    pub start: usize,
    /// The offset of the byte after the value.
    pub end: usize,
    /// The comments and whitespace after the value, up to the `,` or the `}` or
    /// `]` that follows it.
    pub after: &'a [u8],
    /// What the value is.
    pub value: Value<'a>,
}

impl Node<'_> {
    /// What the value is.
    #[must_use]
    pub fn kind(&self) -> Kind {
        match &self.value {
            Value::Literal(literal) => literal.kind,
            Value::Object(_) => Kind::Object,
            Value::Array(_) => Kind::Array,
        }
    }

    /// The value's own bytes, without the comments around them.
    ///
    /// A caller with the document in hand cuts its three ranges from it; a
    /// literal can also read its bytes here.
    #[must_use]
    pub fn span(&self) -> Range<usize> {
        self.start..self.end
    }
}

/// A value without the comments around it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    /// `null`, `true`, `false`, a string or a number, as written.
    Literal(Literal<'a>),
    /// An object, its members in the order the text wrote them.
    Object(Object<'a>),
    /// An array.
    Array(Array<'a>),
}

/// A `null`, a boolean, a string or a number, exactly as the text holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Literal<'a> {
    /// What the literal is.
    pub kind: Kind,
    /// The literal's own bytes, quotes and escapes included.
    pub bytes: &'a [u8],
}

impl Literal<'_> {
    /// The text of a string literal, unescaped; any other literal as written.
    ///
    /// The original's `Literal.String` reads a string through
    /// `encoding/json` and answers the raw bytes otherwise; this one answers
    /// `None` for a string that does not decode, which the original cannot
    /// reach because it parsed the literal first.
    #[must_use]
    pub fn as_text(&self) -> Option<String> {
        if self.kind != Kind::String {
            return Some(String::from_utf8_lossy(self.bytes).into_owned());
        }

        unquote(self.bytes)
    }
}

/// An object, its members in the order the text wrote them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object<'a> {
    /// The members, in order. A repeated name is kept: the original's decoder
    /// lets the last one win, and a report names each as it found them.
    pub members: Vec<Member<'a>>,
    /// The comments and whitespace before the closing brace.
    pub after: &'a [u8],
    /// Whether a comma closed the last member.
    pub trailing_comma: bool,
}

/// An array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Array<'a> {
    /// The elements, in order.
    pub elements: Vec<Node<'a>>,
    /// The comments and whitespace before the closing bracket.
    pub after: &'a [u8],
    /// Whether a comma closed the last element.
    pub trailing_comma: bool,
}

/// One `name: value` of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member<'a> {
    /// The name, which the parser has already held to a string literal.
    pub name: Node<'a>,
    /// The value.
    pub value: Node<'a>,
}

/// A text that is not a document: hujson's own refusal, at the byte it is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    offset: usize,
    line: usize,
    column: usize,
    message: String,
}

impl Error {
    /// The byte the refusal is about.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// The line of that byte, counting from 1, as the original counts it.
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }

    /// The column of that byte in bytes, counting from 1, as the original
    /// counts it.
    #[must_use]
    pub fn column(&self) -> usize {
        self.column
    }

    /// What is wrong, in the original's words.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    fn at(text: &[u8], offset: usize, message: String) -> Self {
        let (line, column) = line_column(text, offset);

        Self {
            offset,
            line,
            column,
            message,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hujson: line {}, column {}: {}",
            self.line, self.column, self.message
        )
    }
}

impl std::error::Error for Error {}

/// Why a text is not a policy, which is the original's `CheckPolicyText`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyTextError {
    /// `ErrPolicyNUL`: a NUL byte, which PostgreSQL cannot store, even inside a
    /// comment. The byte's line and column.
    Nul {
        /// The line of the byte.
        line: usize,
        /// The column of the byte.
        column: usize,
    },
    /// `ErrPolicyEmpty`: a text that is empty or only white space.
    Empty,
    /// `ErrPolicyNotObject`: a value that parses but is not an object, such as
    /// `null`, a list or a string. The line and column of the value.
    NotObject {
        /// The line of the value.
        line: usize,
        /// The column of the value.
        column: usize,
    },
}

impl fmt::Display for PolicyTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The sentence is the original's. The line and the column are fields
        // there too, and the text does not carry them: a report places them
        // (`report.go`'s `placedError.Error` answers the inner sentence alone).
        match self {
            Self::Nul { .. } => {
                f.write_str("the text has a NUL byte, which a policy cannot hold; remove it")
            }
            Self::Empty => f.write_str("policy is empty, use \"{}\" to allow all"),
            Self::NotObject { .. } => f.write_str("the policy must be an object, such as {}"),
        }
    }
}

impl std::error::Error for PolicyTextError {}

/// `hujson.Parse`: the text as a document, or what is wrong with it.
///
/// # Errors
///
/// A refusal at the byte it is about: a value that ends early, a character where
/// hujson's grammar has none, a literal `encoding/json` would not accept, a
/// comment that does not end inside a comment, and anything left over after the
/// top-level value.
pub fn parse(text: &[u8]) -> Result<Node<'_>, Error> {
    let mut parser = Parser::new(text);
    let (node, end) = parser.parse_next(0)?;

    if end < text.len() {
        return Err(parser.invalid_character(end, "after top-level value"));
    }

    Ok(node)
}

/// `hujson.Standardize`: the same document as standard JSON.
///
/// Every comment and every trailing comma becomes a space, and every other byte
/// stays where it was, so a line number and a byte offset in the answer mean
/// what they meant in the input — which is what the original relies on when it
/// reports a problem at a place in a policy.
///
/// # Errors
///
/// Whatever [`parse`] refuses.
pub fn standardize(text: &[u8]) -> Result<Vec<u8>, Error> {
    let mut parser = Parser::new(text);
    let (_, end) = parser.parse_next(0)?;

    if end < text.len() {
        return Err(parser.invalid_character(end, "after top-level value"));
    }

    let mut standard = text.to_vec();

    for Range { start, end } in &parser.blank {
        for byte in &mut standard[*start..*end] {
            // The original keeps the line breaks so that a line number does not
            // move; everything else in a comment or a trailing comma is a space.
            if !matches!(*byte, b' ' | b'\t' | b'\r' | b'\n') {
                *byte = b' ';
            }
        }
    }

    Ok(standard)
}

/// `CheckPolicyText` (`policy.go:52`): what these bytes are as a policy.
///
/// The answer start-up, a reload, the watch of a policy file and a write through
/// API v0 all give for the same bytes:
///
/// - a NUL byte is refused with its place, because PostgreSQL cannot store one;
/// - a text that is empty or only white space is [`PolicyTextError::Empty`];
/// - a value that parses but is not an object is refused with its place;
/// - **a text that does not parse is allowed here.** The parse says why, and the
///   caller that parses reports it; the original keeps this split because the
///   older APIs take `null`, which installs no policy.
///
/// # Errors
///
/// [`PolicyTextError`], as above.
pub fn check_policy_text(text: &[u8]) -> Result<(), PolicyTextError> {
    if let Some(index) = text.iter().position(|byte| *byte == 0) {
        let (line, column) = line_column(text, index);

        return Err(PolicyTextError::Nul { line, column });
    }

    // The whole document, not its first value: a text with anything after the
    // value does not parse, and a text that does not parse is allowed here.
    let Ok(node) = parse(text) else {
        if text.iter().all(u8::is_ascii_whitespace) {
            return Err(PolicyTextError::Empty);
        }

        return Ok(());
    };

    if node.kind() == Kind::Object {
        return Ok(());
    }

    let (line, column) = line_column(text, node.start);

    Err(PolicyTextError::NotObject { line, column })
}

/// One line, one column, both counting from 1, the column in bytes.
///
/// hujson's own `lineColumn`, in one pass so that the count is not a second walk
/// over the text.
fn line_column(text: &[u8], offset: usize) -> (usize, usize) {
    let mut line = 1;
    let mut line_start = 0;

    for (index, byte) in text[..offset].iter().enumerate() {
        if *byte == b'\n' {
            line += 1;
            line_start = index + 1;
        }
    }

    (line, offset - line_start + 1)
}

/// Where hujson's parse is, and which bytes `standardize` blanks.
struct Parser<'a> {
    text: &'a [u8],
    /// The ranges of comments and trailing commas, which a standard document
    /// does not have.
    blank: Vec<Range<usize>>,
}

impl<'a> Parser<'a> {
    fn new(text: &'a [u8]) -> Self {
        Self {
            text,
            blank: Vec::new(),
        }
    }

    /// `parseNext`: the value at `n`, with the comments around it, and the
    /// offset after them.
    fn parse_next(&mut self, n: usize) -> Result<(Node<'a>, usize), Error> {
        let text = self.text;
        let before_start = n;
        let n = self.consume_extra(n)?;
        let before = &text[before_start..n];

        let (value, end) = self.parse_trimmed(n)?;
        let after_start = end;
        let end = self.consume_extra(end)?;

        Ok((
            Node {
                before,
                start: n,
                end: after_start,
                after: &text[after_start..end],
                value,
            },
            end,
        ))
    }

    /// `parseNextTrimmed`: the value at `n` itself.
    fn parse_trimmed(&mut self, n: usize) -> Result<(Value<'a>, usize), Error> {
        let text = self.text;

        let Some(first) = text.get(n).copied() else {
            return Err(Error::at(
                text,
                n,
                String::from("parsing value: unexpected EOF"),
            ));
        };

        match first {
            b'{' => self.parse_object(n),
            b'}' => Err(Error::at(
                text,
                n,
                String::from("invalid character '}' at start of value"),
            )),
            b'[' => self.parse_array(n),
            b']' => Err(Error::at(
                text,
                n,
                String::from("invalid character ']' at start of value"),
            )),
            b'"' => {
                let (literal, end) = self.parse_string(n)?;

                Ok((Value::Literal(literal), end))
            }
            _ => {
                let start = n;
                let mut end = n;

                while let Some(byte) = text.get(end).copied() {
                    let token = byte == b'-'
                        || byte == b'+'
                        || byte == b'.'
                        || byte.is_ascii_alphanumeric();
                    if !token {
                        break;
                    }
                    end += 1;
                }

                let bytes = &text[start..end];

                if bytes.is_empty() {
                    return Err(self.invalid_character(start, "at start of value"));
                }
                if !literal_is_valid(bytes) {
                    return Err(Error::at(
                        text,
                        start,
                        format!("invalid literal: {}", String::from_utf8_lossy(bytes)),
                    ));
                }

                Ok((
                    Value::Literal(Literal {
                        kind: literal_kind(bytes),
                        bytes,
                    }),
                    end,
                ))
            }
        }
    }

    /// An object from the `{` at `n`.
    fn parse_object(&mut self, n: usize) -> Result<(Value<'a>, usize), Error> {
        let text = self.text;
        let mut members = Vec::new();
        let mut end = n + 1;
        // The comma that closed the last member, when one did: a trailing comma
        // is the case where the next thing is the closing brace.
        let mut comma: Option<usize> = None;

        loop {
            let before_start = end;
            end = self.consume_extra(end)?;

            match text.get(end).copied() {
                None => {
                    return Err(Error::at(
                        text,
                        end,
                        String::from("parsing value: unexpected EOF"),
                    ));
                }
                Some(b'}') => {
                    let after = &text[before_start..end];

                    if let Some(comma) = comma {
                        self.blank.push(comma..comma + 1);

                        return Ok((
                            Value::Object(Object {
                                trailing_comma: !members.is_empty(),
                                members,
                                after,
                            }),
                            end + 1,
                        ));
                    }

                    return Ok((
                        Value::Object(Object {
                            members,
                            after,
                            trailing_comma: false,
                        }),
                        end + 1,
                    ));
                }
                Some(_) => {}
            }

            let (name, next) = self.parse_next(end)?;
            if name.kind() != Kind::String {
                return Err(self.invalid_character(name.start, "at start of object name"));
            }

            end = match text.get(next).copied() {
                None => {
                    return Err(Error::at(
                        text,
                        next,
                        String::from("parsing object after name: unexpected EOF"),
                    ));
                }
                Some(b':') => next + 1,
                Some(_) => return Err(self.invalid_character(next, "after object name")),
            };

            let (value, next) = self.parse_next(end)?;

            members.push(Member { name, value });
            end = next;
            match text.get(end).copied() {
                None => {
                    return Err(Error::at(
                        text,
                        end,
                        String::from("parsing object after value: unexpected EOF"),
                    ));
                }
                Some(b',') => {
                    comma = Some(end);
                    end += 1;
                }
                Some(b'}') => {
                    // The original moves the last value's trailing comments onto
                    // the object, which is where a closing brace reports them.
                    let last = &mut members.last_mut().expect("a member was just pushed").value;
                    let after = last.after;
                    last.after = &[];

                    return Ok((
                        Value::Object(Object {
                            members,
                            after,
                            trailing_comma: false,
                        }),
                        end + 1,
                    ));
                }
                Some(_) => {
                    return Err(
                        self.invalid_character(end, "after object value (expecting ',' or '}')")
                    );
                }
            }
        }
    }

    /// An array from the `[` at `n`.
    fn parse_array(&mut self, n: usize) -> Result<(Value<'a>, usize), Error> {
        let text = self.text;
        let mut elements = Vec::new();
        let mut end = n + 1;
        let mut comma: Option<usize> = None;

        loop {
            let before_start = end;
            end = self.consume_extra(end)?;

            match text.get(end).copied() {
                None => {
                    return Err(Error::at(
                        text,
                        end,
                        String::from("parsing value: unexpected EOF"),
                    ));
                }
                Some(b']') => {
                    let after = &text[before_start..end];

                    if let Some(comma) = comma {
                        self.blank.push(comma..comma + 1);

                        return Ok((
                            Value::Array(Array {
                                trailing_comma: !elements.is_empty(),
                                elements,
                                after,
                            }),
                            end + 1,
                        ));
                    }

                    return Ok((
                        Value::Array(Array {
                            elements,
                            after,
                            trailing_comma: false,
                        }),
                        end + 1,
                    ));
                }
                Some(_) => {}
            }

            let (element, next) = self.parse_next(end)?;

            elements.push(element);
            end = next;
            match text.get(end).copied() {
                None => {
                    return Err(Error::at(
                        text,
                        end,
                        String::from("parsing array after value: unexpected EOF"),
                    ));
                }
                Some(b',') => {
                    comma = Some(end);
                    end += 1;
                }
                Some(b']') => {
                    let last = elements.last_mut().expect("an element was just pushed");
                    let after = last.after;
                    last.after = &[];

                    return Ok((
                        Value::Array(Array {
                            elements,
                            after,
                            trailing_comma: false,
                        }),
                        end + 1,
                    ));
                }
                Some(_) => {
                    return Err(
                        self.invalid_character(end, "after array value (expecting ',' or ']')")
                    );
                }
            }
        }
    }

    /// A string from the `"` at `n`, held to `encoding/json`'s rules.
    fn parse_string(&mut self, n: usize) -> Result<(Literal<'a>, usize), Error> {
        let text = self.text;
        let start = n;
        let mut end = n + 1;
        let mut escaped = false;

        loop {
            let Some(byte) = text.get(end).copied() else {
                return Err(Error::at(
                    text,
                    end,
                    String::from("parsing string: unexpected EOF"),
                ));
            };

            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                end += 1;

                let bytes = &text[start..end];
                if !literal_is_valid(bytes) {
                    return Err(Error::at(
                        text,
                        start,
                        format!("invalid literal: {}", String::from_utf8_lossy(bytes)),
                    ));
                }

                return Ok((
                    Literal {
                        kind: Kind::String,
                        bytes,
                    },
                    end,
                ));
            }

            end += 1;
        }
    }

    /// `consumeExtra`: the whitespace and comments from `n`, recording what a
    /// standard document would not hold.
    fn consume_extra(&mut self, mut n: usize) -> Result<usize, Error> {
        let text = self.text;

        while let Some(byte) = text.get(n).copied() {
            match byte {
                b' ' | b'\t' | b'\r' | b'\n' => {
                    while matches!(text.get(n).copied(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                        n += 1;
                    }
                }
                b'/' => {
                    let line_comment = text[n..].starts_with(b"//");
                    let length = comment_length(&text[n..]);

                    match length {
                        Some(0) => return Ok(n),
                        None => {
                            return Err(Error::at(
                                text,
                                n,
                                String::from("parsing comment: unexpected EOF"),
                            ));
                        }
                        Some(length) => {
                            let comment = &text[n..n + length];

                            if std::str::from_utf8(comment).is_err() {
                                return Err(Error::at(
                                    text,
                                    n,
                                    String::from("invalid UTF-8 in comment"),
                                ));
                            }

                            if line_comment && let Some(index) = line_separator(comment) {
                                return Err(self.invalid_character(n + index, "in line comment"));
                            }

                            self.blank.push(n..n + length);
                            n += length;
                        }
                    }
                }
                _ => return Ok(n),
            }
        }

        Ok(n)
    }

    /// hujson's `newInvalidCharacterError`: the character at `offset`, and
    /// where it is not allowed.
    fn invalid_character(&self, offset: usize, place: &str) -> Error {
        let text = self.text;
        let rest = &text[offset..];
        let what = match std::str::from_utf8(rest) {
            Ok(valid) => {
                let character = valid.chars().next().expect("a byte to decode");
                quoted_character(character)
            }
            Err(error) if error.valid_up_to() == 0 => format!("'\\x{:02x}'", rest[0]),
            Err(error) => {
                let character = std::str::from_utf8(&rest[..error.valid_up_to()])
                    .expect("the valid prefix")
                    .chars()
                    .next()
                    .expect("a byte to decode");
                quoted_character(character)
            }
        };

        Error::at(text, offset, format!("invalid character {what} {place}"))
    }
}

/// How a character is written in a refusal: Go's `strconv.QuoteRune`, which
/// `%q` gives for a rune.
fn quoted_character(character: char) -> String {
    crate::policy::report::go_quote_rune(character)
}

/// Where the line after a `//` comment starts, if a U+2028 or a U+2029 is inside
/// it: hujson counts those as line ends inside a comment, and refuses them.
fn line_separator(comment: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(comment).ok()?;

    text.char_indices()
        .find(|(_, character)| matches!(character, '\u{2028}' | '\u{2029}'))
        .map(|(index, _)| index)
}

/// How many bytes the comment at the start of `text` is, `Some(0)` when it is
/// not a comment at all, `None` when it does not end.
///
/// hujson's `consumeComment`.
fn comment_length(text: &[u8]) -> Option<usize> {
    let (start, end): (&[u8], &[u8]) = if text.starts_with(b"//") {
        (b"//", b"\n")
    } else if text.starts_with(b"/*") {
        (b"/*", b"*/")
    } else {
        return Some(0);
    };

    let rest = &text[start.len()..];
    let index = rest.windows(end.len()).position(|window| window == end)?;

    Some(start.len() + index + end.len())
}

/// `encoding/json`'s `Valid`, for one literal with no whitespace around it.
///
/// hujson reaches this through `json.Valid`; the grammar is the standard's:
/// `null`, `true`, `false`, a string whose escapes are `\" \\ \/ \b \f \n \r \t`
/// or `\uXXXX`, and a number `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
/// Bytes at or above 0x20 inside a string are taken as they are, as Go takes
/// them, even when they are not UTF-8.
fn literal_is_valid(bytes: &[u8]) -> bool {
    match bytes.first().copied() {
        Some(b'"') => string_is_valid(bytes),
        Some(b'-' | b'0'..=b'9') => number_is_valid(bytes),
        _ => matches!(bytes, b"null" | b"true" | b"false"),
    }
}

/// A JSON string, quotes and escapes included.
fn string_is_valid(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes.last() != Some(&b'"') {
        return false;
    }

    let inner = &bytes[1..bytes.len() - 1];
    let mut index = 0;

    while index < inner.len() {
        match inner[index] {
            b'\\' => {
                index += 1;
                let Some(escape) = inner.get(index).copied() else {
                    return false;
                };

                if escape == b'u' {
                    let digits = &inner[index + 1..];

                    if digits.len() < 4 || !digits[..4].iter().all(u8::is_ascii_hexdigit) {
                        return false;
                    }
                    index += 5;
                } else if matches!(
                    escape,
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                ) {
                    index += 1;
                } else {
                    return false;
                }
            }
            byte if byte < 0x20 => return false,
            _ => index += 1,
        }
    }

    true
}

/// A JSON number.
fn number_is_valid(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    let mut digits = 0;

    if rest.first() == Some(&b'-') {
        rest = &rest[1..];
    }

    let mut integer = rest;

    while matches!(integer.first().copied(), Some(b'0'..=b'9')) {
        integer = &integer[1..];
        digits += 1;
    }

    if digits == 0 {
        return false;
    }

    // A leading zero may not be followed by another digit: `01` is not a number.
    if digits > 1 && rest[0] == b'0' {
        return false;
    }

    let mut rest = integer;

    if rest.first() == Some(&b'.') {
        rest = &rest[1..];

        let mut fraction = 0;
        while matches!(rest.first().copied(), Some(b'0'..=b'9')) {
            rest = &rest[1..];
            fraction += 1;
        }

        if fraction == 0 {
            return false;
        }
    }

    if matches!(rest.first().copied(), Some(b'e' | b'E')) {
        rest = &rest[1..];

        if matches!(rest.first().copied(), Some(b'+' | b'-')) {
            rest = &rest[1..];
        }

        let mut exponent = 0;
        while matches!(rest.first().copied(), Some(b'0'..=b'9')) {
            rest = &rest[1..];
            exponent += 1;
        }

        if exponent == 0 {
            return false;
        }
    }

    rest.is_empty()
}

/// What a literal is, from its first byte, as hujson's `Literal.Kind` reads it.
fn literal_kind(bytes: &[u8]) -> Kind {
    match bytes.first() {
        Some(b'n') => Kind::Null,
        Some(b'f') => Kind::False,
        Some(b't') => Kind::True,
        Some(b'"') => Kind::String,
        _ => Kind::Number,
    }
}

/// The text of a JSON string literal, unescaped.
///
/// `None` when the literal is not a JSON string, which [`Literal::as_text`]
/// turns into the raw bytes for a non-string literal.
fn unquote(bytes: &[u8]) -> Option<String> {
    let inner = bytes.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let mut out = String::with_capacity(inner.len());
    let mut index = 0;

    while index < inner.len() {
        let byte = inner[index];

        if byte != b'\\' {
            // Bytes at or above 0x20 are taken as they are; a byte that is not
            // UTF-8 becomes the replacement character, as Go's decoder makes it.
            let length = utf8_length(byte);
            let end = (index + length).min(inner.len());
            out.push_str(&String::from_utf8_lossy(&inner[index..end]));
            index = end;
            continue;
        }

        index += 1;
        let escape = *inner.get(index)?;
        index += 1;

        match escape {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let digits = inner.get(index..index + 4)?;
                let value = u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;

                index += 4;

                // A high surrogate pairs with the low surrogate after it; a
                // lone one is the replacement character, as Go writes it.
                if (0xd800..0xdc00).contains(&value) {
                    let paired = inner
                        .get(index..index + 6)
                        .and_then(|suffix| std::str::from_utf8(suffix).ok())
                        .and_then(|suffix| suffix.strip_prefix("\\u"))
                        .and_then(|digits| u32::from_str_radix(digits, 16).ok())
                        .filter(|low| (0xdc00..0xe000).contains(low));

                    if let Some(low) = paired {
                        let pair = 0x1_0000 + ((value - 0xd800) << 10) + (low - 0xdc00);
                        out.push(char::from_u32(pair).unwrap_or('\u{fffd}'));
                        index += 6;
                    } else {
                        out.push('\u{fffd}');
                    }
                } else {
                    out.push(char::from_u32(value).unwrap_or('\u{fffd}'));
                }
            }
            _ => return None,
        }
    }

    Some(out)
}

/// How many bytes the UTF-8 sequence of a first byte is.
fn utf8_length(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The document's root as the test wrote it.
    fn root(text: &str) -> Result<Node<'_>, Error> {
        parse(text.as_bytes())
    }

    #[test]
    fn the_grammar_is_hujsons() {
        for accepted in [
            "{}",
            "[]",
            "null",
            "true",
            "false",
            "1",
            "-1.5e+10",
            "\"a\"",
            "{} ",
            " \n\t{}",
            // Comments before, inside and after the value.
            "// a comment\n{}",
            "{} // a comment\n",
            "{ /* a */ }",
            "{ /* a\nb */ }",
            "/* lead */ { /* in */ } /* tail */",
            // Trailing commas, after a member and after an element.
            "{\"a\": 1,}",
            "[1,]",
            // A comma with a comment between it and the closing brace.
            "{\"a\": 1, /* c */ }",
            // Strings with every escape.
            r#""\"\\\/\b\f\n\r\t\u00e9""#,
            // A string holding bytes that are not UTF-8, which Go accepts too.
            "{\"a\": \"\u{7f}\"}",
            // The three shapes of a Go pseudo-version, as policy text can hold it.
            "{\"version\": \"v0.29.1-0.20261203200604-f0c10b2a80a6\"}",
        ] {
            root(accepted).unwrap_or_else(|error| panic!("{accepted:?} is `HuJSON`: {error}"));
        }
    }

    #[test]
    fn a_text_that_is_not_hujson_is_refused_where_the_original_refuses_it() {
        // (text, offset of the byte the refusal is about, the original's words)
        for (text, offset, message) in [
            ("", 0, "parsing value: unexpected EOF"),
            ("   ", 3, "parsing value: unexpected EOF"),
            ("{", 1, "parsing value: unexpected EOF"),
            ("{\"a\"", 4, "parsing object after name: unexpected EOF"),
            ("{\"a\": 1", 7, "parsing object after value: unexpected EOF"),
            ("{\"a\" 1}", 5, "invalid character '1' after object name"),
            (
                "{\"a\": 1 2}",
                8,
                "invalid character '2' after object value (expecting ',' or '}')",
            ),
            (
                "[1 2]",
                3,
                "invalid character '2' after array value (expecting ',' or ']')",
            ),
            ("{1: 2}", 1, "invalid character '1' at start of object name"),
            ("{} x", 3, "invalid character 'x' after top-level value"),
            ("nul", 0, "invalid literal: nul"),
            ("01", 0, "invalid literal: 01"),
            ("1.", 0, "invalid literal: 1."),
            ("+1", 0, "invalid literal: +1"),
            ("\"a", 2, "parsing string: unexpected EOF"),
            ("\"a\\q\"", 0, "invalid literal: \"a\\q\""),
            ("\"\\u00\"", 0, "invalid literal: \"\\u00\""),
            ("/* open", 0, "parsing comment: unexpected EOF"),
            ("// open", 0, "parsing comment: unexpected EOF"),
            ("@", 0, "invalid character '@' at start of value"),
            ("{} // a comment", 3, "parsing comment: unexpected EOF"),
            ("[,]", 1, "invalid character ',' at start of value"),
            ("{,}", 1, "invalid character ',' at start of value"),
        ] {
            let error = root(text).expect_err(&format!("{text:?} is not `HuJSON`"));
            assert_eq!(error.offset(), offset, "{text:?}: {error}");
            assert_eq!(error.message(), message, "{text:?}");
        }
    }

    #[test]
    fn a_line_separator_inside_a_line_comment_is_refused() {
        let text = "// a\u{2028}b\n{}";
        let error = root(text).expect_err("a line separator ends a line comment");

        assert_eq!(
            error.message(),
            "invalid character '\\u2028' in line comment"
        );
        assert_eq!(error.offset(), 4);
    }

    #[test]
    fn the_offsets_are_the_bytes_of_the_input() {
        let text = " { /* x */ \"a\" : 1 } ";
        let node = root(text).expect("a document");
        let Value::Object(object) = &node.value else {
            panic!("an object");
        };

        assert_eq!(node.start, 1);
        assert_eq!(&text[node.span()], "{ /* x */ \"a\" : 1 }");
        assert_eq!(node.before, b" ");
        assert_eq!(node.after, b" ");

        let member = &object.members[0];
        assert_eq!(member.name.span().start, 11);
        assert_eq!(&text[member.name.span()], "\"a\"");
        assert_eq!(&text[member.value.span()], "1");
        // The comments around the value are the object's, not the member's.
        assert_eq!(object.after, b" ");
        assert!(!object.trailing_comma);
    }

    #[test]
    fn standardizing_blanks_what_standard_json_has_not() {
        let text = "{\"a\": 1, /* c */ // d\n}";
        let standard =
            String::from_utf8(standardize(text.as_bytes()).expect("a document")).expect("UTF-8");

        assert_eq!(standard, "{\"a\": 1              \n}");
        assert_eq!(
            standard.len(),
            text.len(),
            "a byte offset still means the same"
        );

        // A trailing comma becomes a space too, and only that byte changes.
        let text = "{\"a\": 1,\n}";
        assert_eq!(
            String::from_utf8(standardize(text.as_bytes()).expect("a document")).expect("UTF-8"),
            "{\"a\": 1 \n}"
        );

        let text = "{ /* a\nb */ }";
        assert_eq!(
            String::from_utf8(standardize(text.as_bytes()).expect("a document")).expect("UTF-8"),
            "{     \n     }"
        );

        // Already standard: unchanged, and standardizing again changes nothing.
        let text = "{\"a\": [1, 2]}";
        let once = standardize(text.as_bytes()).expect("a document");
        assert_eq!(once, text.as_bytes());
        assert_eq!(standardize(&once).expect("a document"), once);
    }

    #[test]
    fn a_document_keeps_every_member_and_the_last_one_decides_the_reading() {
        let text = "{\"a\": 1, \"a\": 2}";
        let node = root(text).expect("a document");
        let Value::Object(object) = &node.value else {
            panic!("an object");
        };

        assert_eq!(
            object.members.len(),
            2,
            "both held, as the original holds them"
        );
        assert_eq!(object.members[1].name.value, object.members[0].name.value);
    }

    #[test]
    fn a_policy_text_is_checked_the_way_the_original_checks_it() {
        assert_eq!(check_policy_text(b"{}"), Ok(()));
        assert_eq!(check_policy_text(b"{\"acls\": []}"), Ok(()));
        assert_eq!(
            check_policy_text(b""),
            Err(PolicyTextError::Empty),
            "an empty text"
        );
        assert_eq!(
            check_policy_text(b"  \n\t"),
            Err(PolicyTextError::Empty),
            "white space only"
        );
        assert_eq!(
            check_policy_text(b"\n[1]"),
            Err(PolicyTextError::NotObject { line: 2, column: 1 }),
            "a list"
        );
        assert_eq!(
            check_policy_text(b"null"),
            Err(PolicyTextError::NotObject { line: 1, column: 1 })
        );
        assert_eq!(
            check_policy_text(b"{\"a\": 1}\x00"),
            Err(PolicyTextError::Nul { line: 1, column: 9 })
        );
        // A text that does not parse is allowed here: the parse says why.
        assert_eq!(
            check_policy_text(b"{\"a\": }"),
            Ok(()),
            "a parse error is the parse's to report"
        );
        assert_eq!(
            check_policy_text(b"[1] trailing"),
            Ok(()),
            "a value with anything after it does not parse, so it is allowed here"
        );
    }

    #[test]
    fn a_string_reads_back_unescaped() {
        let node = root(r#""a\u00e9\n\"b\"""#).expect("a document");
        let Value::Literal(literal) = node.value else {
            panic!("a literal");
        };

        assert_eq!(literal.as_text().expect("a string"), "aé\n\"b\"");
    }

    #[test]
    fn numbers_follow_the_standards_grammar() {
        for valid in ["0", "-0", "1", "-1", "10", "1.5", "1e5", "1E+5", "-1.5e-10"] {
            assert!(literal_is_valid(valid.as_bytes()), "{valid}");
        }
        for invalid in ["", "-", "01", "1.", ".1", "1e", "1e+", "+1", "--1", "1..2"] {
            assert!(!literal_is_valid(invalid.as_bytes()), "{invalid}");
        }
    }
}
