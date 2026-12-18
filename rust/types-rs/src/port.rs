//! The Rust port of `hscontrol/types/`.
//!
//! Thirteen exports of `hscontrol/types/` cross the bridge; the rest of the package stays in Go
//! because it takes pointers, named types or types from other packages (the crate's README lists
//! each one and why). What is ported here is the small, self-contained part of the package: the
//! defaults, the credential spellings, the secret-hiding helper, the listen-address parser, the
//! user-text rules and the OIDC identifier cleaner.
//!
//! Most of the work is not the logic but the *texts*: Go's `fmt` verbs, `strconv`'s quoting,
//! `net/url`'s parser and `net/mail`'s address parser all have rules the port has to copy
//! byte for byte, because headscale shows these errors to operators and the API answers with
//! them. The port therefore carries
//!
//! - Go's `strconv.Quote` and `QuoteRune`, with the printable set of Go's own Unicode tables
//!   (`PRINTABLE` below), so a label, an address or a byte is spelled the way Go spells it;
//! - Go's `net/url` parser and writer, because `CleanIdentifier` rewrites a URL and
//!   `ValidateProfilePicURL` reads one;
//! - Go's `net/mail` address rules, because `ValidateEmail` accepts only a bare address;
//! - Go's `net.SplitHostPort` and `strconv.ParseUint`, because `PortFromAddr` names the port of
//!   a listen address;
//! - Go's `os.ExpandEnv` and the `*fs.PathError` texts, because `ResolveSecret` reads a file
//!   and expands `${VARIABLES}` in its path.
//!
//! Two of the exports read the world outside the process: `ResolveSecret` reads the
//! environment (to expand `${VARIABLES}` in a secret file's path) and the file itself, and
//! `DefaultBatcherWorkers` asks the operating system how many CPUs there are, as Go's
//! `runtime.NumCPU` does. The bridge kept both for that reason.
//!
//! `HideSecrets` and the two credential lists exist to keep a secret out of a log line: the port
//! walks a path the way the original does, front by front, and cuts what follows a front to its
//! kind. The original's own habits come with it: the front is written in lower case whatever
//! the path held, the kind behind `hskey-` is the next word, and a secret that has no word
//! behind its front is cut after the front and not before it.
//!
//! The error texts are the Go ones. Where Go returns a sentinel error (`ErrUserEmailInvalid`
//! and friends), the port returns the sentinel's own text, because that is what the generated
//! wrapper turns back into the sentinel; where Go returns a plain error, the port returns the
//! same text the original formats.
//!
//! Two boundaries are worth naming. A Go string may hold bytes that are not valid UTF-8; the
//! bridge hands the port a `String`, so such bytes arrive as U+FFFD, and the secret of a file
//! that holds them is read back with the same replacement. And an environment variable whose
//! value is not valid UTF-8 expands to nothing, where Go would expand it to its bytes.
//!
//! The recorded cases and the tests of `ResolveSecret` read the secret files in the crate's
//! `testdata/` folder, and the recording holds their absolute path: the crate has to stay where
//! it is, or the recording has to be made again.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Read;

/// The error texts of the sentinels in `hscontrol/types/users.go`.
///
/// The wrapper in `go/types.go` maps a text back to the sentinel it belongs to, so the port
/// must answer with the text alone: `ErrUserEmailInvalid` is "email is not an email address".
const ERR_USER_EMAIL_INVALID: &str = "email is not an email address";
/// `ErrUserProfilePicURLInvalid` (`hscontrol/types/users.go:183`).
const ERR_USER_PROFILE_PIC_URL_INVALID: &str =
    "profile picture URL is not an absolute http or https URL";
/// `ErrUserTextInvalid` (`hscontrol/types/users.go:184`).
const ERR_USER_TEXT_INVALID: &str = "text has a control or bidirectional formatting character";

/// `errEmptyListenAddr` (`hscontrol/types/listener.go:11`).
const ERR_EMPTY_LISTEN_ADDR: &str = "address is empty";
/// `ErrHostnameTooLong` (`hscontrol/types/common.go:31`).
const ERR_HOSTNAME_TOO_LONG: &str = "hostname too long, cannot accept more than 255 ASCII chars";
/// `errSecretEmpty` (`hscontrol/types/secret.go:8`).
const ERR_SECRET_EMPTY: &str = "file is empty";

/// `MaxHostnameLength` (`hscontrol/types/const.go:28`).
const MAX_HOSTNAME_LENGTH: usize = 255;

/// `maxLabelLength` of `tailscale.com/util/dnsname`: the longest label RFC 1035 allows.
const MAX_LABEL_LENGTH: usize = 63;

/// `secretFront` (`hscontrol/types/credential.go:62`): the start of every secret headscale makes.
const SECRET_FRONT: &str = "hskey-";

/// The spellings authentication accepts, in the order `credentialPrefixes` lists them
/// (`hscontrol/types/credential.go:31`): the API key, the pre-auth key, the OAuth client (both
/// headscale's and Tailscale's spelling) and the OAuth access token.
const CREDENTIAL_PREFIXES: &[&str] = &[
    "hskey-api-",
    "hskey-auth-",
    "hskey-client-",
    "tskey-client-",
    "hskey-oauthtok-",
];

/// The starts of a word that may be a secret of this server (`hscontrol/types/credential.go:68`):
/// `hskey-`, and every credential spelling that does not start with it.
const SECRET_FRONTS: &[&str] = &["hskey-", "tskey-client-"];

/// The characters Go's `unicode.IsSpace` accepts, as their UTF-8 bytes.
const GO_SPACES: &[&str] = &[
    "\u{0009}", "\u{000a}", "\u{000b}", "\u{000c}", "\u{000d}", "\u{0020}", "\u{0085}", "\u{00a0}",
    "\u{1680}", "\u{2000}", "\u{2001}", "\u{2002}", "\u{2003}", "\u{2004}", "\u{2005}", "\u{2006}",
    "\u{2007}", "\u{2008}", "\u{2009}", "\u{200a}", "\u{2028}", "\u{2029}", "\u{202f}", "\u{205f}",
    "\u{3000}",
];

/// The printable characters of Go's Unicode tables: the categories L, M, N, P and S, as Go
/// 1.27's tables hold them (Unicode 17.0.0). Sorted and disjoint; `the_printable_table_is_sorted`
/// proves it. Go's `unicode.IsPrint` accepts these and the ASCII space, and nothing else, and
/// `strconv.Quote` writes every other rune as an escape.
const PRINTABLE: &[(u32, u32)] = &[
    (0x0021, 0x007E),
    (0x00A1, 0x00AC),
    (0x00AE, 0x0377),
    (0x037A, 0x037F),
    (0x0384, 0x038A),
    (0x038C, 0x038C),
    (0x038E, 0x03A1),
    (0x03A3, 0x052F),
    (0x0531, 0x0556),
    (0x0559, 0x058A),
    (0x058D, 0x058F),
    (0x0591, 0x05C7),
    (0x05D0, 0x05EA),
    (0x05EF, 0x05F4),
    (0x0606, 0x061B),
    (0x061D, 0x06DC),
    (0x06DE, 0x070D),
    (0x0710, 0x074A),
    (0x074D, 0x07B1),
    (0x07C0, 0x07FA),
    (0x07FD, 0x082D),
    (0x0830, 0x083E),
    (0x0840, 0x085B),
    (0x085E, 0x085E),
    (0x0860, 0x086A),
    (0x0870, 0x088F),
    (0x0897, 0x08E1),
    (0x08E3, 0x0983),
    (0x0985, 0x098C),
    (0x098F, 0x0990),
    (0x0993, 0x09A8),
    (0x09AA, 0x09B0),
    (0x09B2, 0x09B2),
    (0x09B6, 0x09B9),
    (0x09BC, 0x09C4),
    (0x09C7, 0x09C8),
    (0x09CB, 0x09CE),
    (0x09D7, 0x09D7),
    (0x09DC, 0x09DD),
    (0x09DF, 0x09E3),
    (0x09E6, 0x09FE),
    (0x0A01, 0x0A03),
    (0x0A05, 0x0A0A),
    (0x0A0F, 0x0A10),
    (0x0A13, 0x0A28),
    (0x0A2A, 0x0A30),
    (0x0A32, 0x0A33),
    (0x0A35, 0x0A36),
    (0x0A38, 0x0A39),
    (0x0A3C, 0x0A3C),
    (0x0A3E, 0x0A42),
    (0x0A47, 0x0A48),
    (0x0A4B, 0x0A4D),
    (0x0A51, 0x0A51),
    (0x0A59, 0x0A5C),
    (0x0A5E, 0x0A5E),
    (0x0A66, 0x0A76),
    (0x0A81, 0x0A83),
    (0x0A85, 0x0A8D),
    (0x0A8F, 0x0A91),
    (0x0A93, 0x0AA8),
    (0x0AAA, 0x0AB0),
    (0x0AB2, 0x0AB3),
    (0x0AB5, 0x0AB9),
    (0x0ABC, 0x0AC5),
    (0x0AC7, 0x0AC9),
    (0x0ACB, 0x0ACD),
    (0x0AD0, 0x0AD0),
    (0x0AE0, 0x0AE3),
    (0x0AE6, 0x0AF1),
    (0x0AF9, 0x0AFF),
    (0x0B01, 0x0B03),
    (0x0B05, 0x0B0C),
    (0x0B0F, 0x0B10),
    (0x0B13, 0x0B28),
    (0x0B2A, 0x0B30),
    (0x0B32, 0x0B33),
    (0x0B35, 0x0B39),
    (0x0B3C, 0x0B44),
    (0x0B47, 0x0B48),
    (0x0B4B, 0x0B4D),
    (0x0B55, 0x0B57),
    (0x0B5C, 0x0B5D),
    (0x0B5F, 0x0B63),
    (0x0B66, 0x0B77),
    (0x0B82, 0x0B83),
    (0x0B85, 0x0B8A),
    (0x0B8E, 0x0B90),
    (0x0B92, 0x0B95),
    (0x0B99, 0x0B9A),
    (0x0B9C, 0x0B9C),
    (0x0B9E, 0x0B9F),
    (0x0BA3, 0x0BA4),
    (0x0BA8, 0x0BAA),
    (0x0BAE, 0x0BB9),
    (0x0BBE, 0x0BC2),
    (0x0BC6, 0x0BC8),
    (0x0BCA, 0x0BCD),
    (0x0BD0, 0x0BD0),
    (0x0BD7, 0x0BD7),
    (0x0BE6, 0x0BFA),
    (0x0C00, 0x0C0C),
    (0x0C0E, 0x0C10),
    (0x0C12, 0x0C28),
    (0x0C2A, 0x0C39),
    (0x0C3C, 0x0C44),
    (0x0C46, 0x0C48),
    (0x0C4A, 0x0C4D),
    (0x0C55, 0x0C56),
    (0x0C58, 0x0C5A),
    (0x0C5C, 0x0C5D),
    (0x0C60, 0x0C63),
    (0x0C66, 0x0C6F),
    (0x0C77, 0x0C8C),
    (0x0C8E, 0x0C90),
    (0x0C92, 0x0CA8),
    (0x0CAA, 0x0CB3),
    (0x0CB5, 0x0CB9),
    (0x0CBC, 0x0CC4),
    (0x0CC6, 0x0CC8),
    (0x0CCA, 0x0CCD),
    (0x0CD5, 0x0CD6),
    (0x0CDC, 0x0CDE),
    (0x0CE0, 0x0CE3),
    (0x0CE6, 0x0CEF),
    (0x0CF1, 0x0CF3),
    (0x0D00, 0x0D0C),
    (0x0D0E, 0x0D10),
    (0x0D12, 0x0D44),
    (0x0D46, 0x0D48),
    (0x0D4A, 0x0D4F),
    (0x0D54, 0x0D63),
    (0x0D66, 0x0D7F),
    (0x0D81, 0x0D83),
    (0x0D85, 0x0D96),
    (0x0D9A, 0x0DB1),
    (0x0DB3, 0x0DBB),
    (0x0DBD, 0x0DBD),
    (0x0DC0, 0x0DC6),
    (0x0DCA, 0x0DCA),
    (0x0DCF, 0x0DD4),
    (0x0DD6, 0x0DD6),
    (0x0DD8, 0x0DDF),
    (0x0DE6, 0x0DEF),
    (0x0DF2, 0x0DF4),
    (0x0E01, 0x0E3A),
    (0x0E3F, 0x0E5B),
    (0x0E81, 0x0E82),
    (0x0E84, 0x0E84),
    (0x0E86, 0x0E8A),
    (0x0E8C, 0x0EA3),
    (0x0EA5, 0x0EA5),
    (0x0EA7, 0x0EBD),
    (0x0EC0, 0x0EC4),
    (0x0EC6, 0x0EC6),
    (0x0EC8, 0x0ECE),
    (0x0ED0, 0x0ED9),
    (0x0EDC, 0x0EDF),
    (0x0F00, 0x0F47),
    (0x0F49, 0x0F6C),
    (0x0F71, 0x0F97),
    (0x0F99, 0x0FBC),
    (0x0FBE, 0x0FCC),
    (0x0FCE, 0x0FDA),
    (0x1000, 0x10C5),
    (0x10C7, 0x10C7),
    (0x10CD, 0x10CD),
    (0x10D0, 0x1248),
    (0x124A, 0x124D),
    (0x1250, 0x1256),
    (0x1258, 0x1258),
    (0x125A, 0x125D),
    (0x1260, 0x1288),
    (0x128A, 0x128D),
    (0x1290, 0x12B0),
    (0x12B2, 0x12B5),
    (0x12B8, 0x12BE),
    (0x12C0, 0x12C0),
    (0x12C2, 0x12C5),
    (0x12C8, 0x12D6),
    (0x12D8, 0x1310),
    (0x1312, 0x1315),
    (0x1318, 0x135A),
    (0x135D, 0x137C),
    (0x1380, 0x1399),
    (0x13A0, 0x13F5),
    (0x13F8, 0x13FD),
    (0x1400, 0x167F),
    (0x1681, 0x169C),
    (0x16A0, 0x16F8),
    (0x1700, 0x1715),
    (0x171F, 0x1736),
    (0x1740, 0x1753),
    (0x1760, 0x176C),
    (0x176E, 0x1770),
    (0x1772, 0x1773),
    (0x1780, 0x17DD),
    (0x17E0, 0x17E9),
    (0x17F0, 0x17F9),
    (0x1800, 0x180D),
    (0x180F, 0x1819),
    (0x1820, 0x1878),
    (0x1880, 0x18AA),
    (0x18B0, 0x18F5),
    (0x1900, 0x191E),
    (0x1920, 0x192B),
    (0x1930, 0x193B),
    (0x1940, 0x1940),
    (0x1944, 0x196D),
    (0x1970, 0x1974),
    (0x1980, 0x19AB),
    (0x19B0, 0x19C9),
    (0x19D0, 0x19DA),
    (0x19DE, 0x1A1B),
    (0x1A1E, 0x1A5E),
    (0x1A60, 0x1A7C),
    (0x1A7F, 0x1A89),
    (0x1A90, 0x1A99),
    (0x1AA0, 0x1AAD),
    (0x1AB0, 0x1ADD),
    (0x1AE0, 0x1AEB),
    (0x1B00, 0x1B4C),
    (0x1B4E, 0x1BF3),
    (0x1BFC, 0x1C37),
    (0x1C3B, 0x1C49),
    (0x1C4D, 0x1C8A),
    (0x1C90, 0x1CBA),
    (0x1CBD, 0x1CC7),
    (0x1CD0, 0x1CFA),
    (0x1D00, 0x1F15),
    (0x1F18, 0x1F1D),
    (0x1F20, 0x1F45),
    (0x1F48, 0x1F4D),
    (0x1F50, 0x1F57),
    (0x1F59, 0x1F59),
    (0x1F5B, 0x1F5B),
    (0x1F5D, 0x1F5D),
    (0x1F5F, 0x1F7D),
    (0x1F80, 0x1FB4),
    (0x1FB6, 0x1FC4),
    (0x1FC6, 0x1FD3),
    (0x1FD6, 0x1FDB),
    (0x1FDD, 0x1FEF),
    (0x1FF2, 0x1FF4),
    (0x1FF6, 0x1FFE),
    (0x2010, 0x2027),
    (0x2030, 0x205E),
    (0x2070, 0x2071),
    (0x2074, 0x208E),
    (0x2090, 0x209C),
    (0x20A0, 0x20C1),
    (0x20D0, 0x20F0),
    (0x2100, 0x218B),
    (0x2190, 0x2429),
    (0x2440, 0x244A),
    (0x2460, 0x2B73),
    (0x2B76, 0x2CF3),
    (0x2CF9, 0x2D25),
    (0x2D27, 0x2D27),
    (0x2D2D, 0x2D2D),
    (0x2D30, 0x2D67),
    (0x2D6F, 0x2D70),
    (0x2D7F, 0x2D96),
    (0x2DA0, 0x2DA6),
    (0x2DA8, 0x2DAE),
    (0x2DB0, 0x2DB6),
    (0x2DB8, 0x2DBE),
    (0x2DC0, 0x2DC6),
    (0x2DC8, 0x2DCE),
    (0x2DD0, 0x2DD6),
    (0x2DD8, 0x2DDE),
    (0x2DE0, 0x2E5D),
    (0x2E80, 0x2E99),
    (0x2E9B, 0x2EF3),
    (0x2F00, 0x2FD5),
    (0x2FF0, 0x2FFF),
    (0x3001, 0x303F),
    (0x3041, 0x3096),
    (0x3099, 0x30FF),
    (0x3105, 0x312F),
    (0x3131, 0x318E),
    (0x3190, 0x31E5),
    (0x31EF, 0x321E),
    (0x3220, 0xA48C),
    (0xA490, 0xA4C6),
    (0xA4D0, 0xA62B),
    (0xA640, 0xA6F7),
    (0xA700, 0xA7DC),
    (0xA7F1, 0xA82C),
    (0xA830, 0xA839),
    (0xA840, 0xA877),
    (0xA880, 0xA8C5),
    (0xA8CE, 0xA8D9),
    (0xA8E0, 0xA953),
    (0xA95F, 0xA97C),
    (0xA980, 0xA9CD),
    (0xA9CF, 0xA9D9),
    (0xA9DE, 0xA9FE),
    (0xAA00, 0xAA36),
    (0xAA40, 0xAA4D),
    (0xAA50, 0xAA59),
    (0xAA5C, 0xAAC2),
    (0xAADB, 0xAAF6),
    (0xAB01, 0xAB06),
    (0xAB09, 0xAB0E),
    (0xAB11, 0xAB16),
    (0xAB20, 0xAB26),
    (0xAB28, 0xAB2E),
    (0xAB30, 0xAB6B),
    (0xAB70, 0xABED),
    (0xABF0, 0xABF9),
    (0xAC00, 0xD7A3),
    (0xD7B0, 0xD7C6),
    (0xD7CB, 0xD7FB),
    (0xF900, 0xFA6D),
    (0xFA70, 0xFAD9),
    (0xFB00, 0xFB06),
    (0xFB13, 0xFB17),
    (0xFB1D, 0xFB36),
    (0xFB38, 0xFB3C),
    (0xFB3E, 0xFB3E),
    (0xFB40, 0xFB41),
    (0xFB43, 0xFB44),
    (0xFB46, 0xFDCF),
    (0xFDF0, 0xFE19),
    (0xFE20, 0xFE52),
    (0xFE54, 0xFE66),
    (0xFE68, 0xFE6B),
    (0xFE70, 0xFE74),
    (0xFE76, 0xFEFC),
    (0xFF01, 0xFFBE),
    (0xFFC2, 0xFFC7),
    (0xFFCA, 0xFFCF),
    (0xFFD2, 0xFFD7),
    (0xFFDA, 0xFFDC),
    (0xFFE0, 0xFFE6),
    (0xFFE8, 0xFFEE),
    (0xFFFC, 0xFFFD),
    (0x10000, 0x1000B),
    (0x1000D, 0x10026),
    (0x10028, 0x1003A),
    (0x1003C, 0x1003D),
    (0x1003F, 0x1004D),
    (0x10050, 0x1005D),
    (0x10080, 0x100FA),
    (0x10100, 0x10102),
    (0x10107, 0x10133),
    (0x10137, 0x1018E),
    (0x10190, 0x1019C),
    (0x101A0, 0x101A0),
    (0x101D0, 0x101FD),
    (0x10280, 0x1029C),
    (0x102A0, 0x102D0),
    (0x102E0, 0x102FB),
    (0x10300, 0x10323),
    (0x1032D, 0x1034A),
    (0x10350, 0x1037A),
    (0x10380, 0x1039D),
    (0x1039F, 0x103C3),
    (0x103C8, 0x103D5),
    (0x10400, 0x1049D),
    (0x104A0, 0x104A9),
    (0x104B0, 0x104D3),
    (0x104D8, 0x104FB),
    (0x10500, 0x10527),
    (0x10530, 0x10563),
    (0x1056F, 0x1057A),
    (0x1057C, 0x1058A),
    (0x1058C, 0x10592),
    (0x10594, 0x10595),
    (0x10597, 0x105A1),
    (0x105A3, 0x105B1),
    (0x105B3, 0x105B9),
    (0x105BB, 0x105BC),
    (0x105C0, 0x105F3),
    (0x10600, 0x10736),
    (0x10740, 0x10755),
    (0x10760, 0x10767),
    (0x10780, 0x10785),
    (0x10787, 0x107B0),
    (0x107B2, 0x107BA),
    (0x10800, 0x10805),
    (0x10808, 0x10808),
    (0x1080A, 0x10835),
    (0x10837, 0x10838),
    (0x1083C, 0x1083C),
    (0x1083F, 0x10855),
    (0x10857, 0x1089E),
    (0x108A7, 0x108AF),
    (0x108E0, 0x108F2),
    (0x108F4, 0x108F5),
    (0x108FB, 0x1091B),
    (0x1091F, 0x10939),
    (0x1093F, 0x10959),
    (0x10980, 0x109B7),
    (0x109BC, 0x109CF),
    (0x109D2, 0x10A03),
    (0x10A05, 0x10A06),
    (0x10A0C, 0x10A13),
    (0x10A15, 0x10A17),
    (0x10A19, 0x10A35),
    (0x10A38, 0x10A3A),
    (0x10A3F, 0x10A48),
    (0x10A50, 0x10A58),
    (0x10A60, 0x10A9F),
    (0x10AC0, 0x10AE6),
    (0x10AEB, 0x10AF6),
    (0x10B00, 0x10B35),
    (0x10B39, 0x10B55),
    (0x10B58, 0x10B72),
    (0x10B78, 0x10B91),
    (0x10B99, 0x10B9C),
    (0x10BA9, 0x10BAF),
    (0x10C00, 0x10C48),
    (0x10C80, 0x10CB2),
    (0x10CC0, 0x10CF2),
    (0x10CFA, 0x10D27),
    (0x10D30, 0x10D39),
    (0x10D40, 0x10D65),
    (0x10D69, 0x10D85),
    (0x10D8E, 0x10D8F),
    (0x10E60, 0x10E7E),
    (0x10E80, 0x10EA9),
    (0x10EAB, 0x10EAD),
    (0x10EB0, 0x10EB1),
    (0x10EC2, 0x10EC7),
    (0x10ED0, 0x10ED8),
    (0x10EFA, 0x10F27),
    (0x10F30, 0x10F59),
    (0x10F70, 0x10F89),
    (0x10FB0, 0x10FCB),
    (0x10FE0, 0x10FF6),
    (0x11000, 0x1104D),
    (0x11052, 0x11075),
    (0x1107F, 0x110BC),
    (0x110BE, 0x110C2),
    (0x110D0, 0x110E8),
    (0x110F0, 0x110F9),
    (0x11100, 0x11134),
    (0x11136, 0x11147),
    (0x11150, 0x11176),
    (0x11180, 0x111DF),
    (0x111E1, 0x111F4),
    (0x11200, 0x11211),
    (0x11213, 0x11241),
    (0x11280, 0x11286),
    (0x11288, 0x11288),
    (0x1128A, 0x1128D),
    (0x1128F, 0x1129D),
    (0x1129F, 0x112A9),
    (0x112B0, 0x112EA),
    (0x112F0, 0x112F9),
    (0x11300, 0x11303),
    (0x11305, 0x1130C),
    (0x1130F, 0x11310),
    (0x11313, 0x11328),
    (0x1132A, 0x11330),
    (0x11332, 0x11333),
    (0x11335, 0x11339),
    (0x1133B, 0x11344),
    (0x11347, 0x11348),
    (0x1134B, 0x1134D),
    (0x11350, 0x11350),
    (0x11357, 0x11357),
    (0x1135D, 0x11363),
    (0x11366, 0x1136C),
    (0x11370, 0x11374),
    (0x11380, 0x11389),
    (0x1138B, 0x1138B),
    (0x1138E, 0x1138E),
    (0x11390, 0x113B5),
    (0x113B7, 0x113C0),
    (0x113C2, 0x113C2),
    (0x113C5, 0x113C5),
    (0x113C7, 0x113CA),
    (0x113CC, 0x113D5),
    (0x113D7, 0x113D8),
    (0x113E1, 0x113E2),
    (0x11400, 0x1145B),
    (0x1145D, 0x11461),
    (0x11480, 0x114C7),
    (0x114D0, 0x114D9),
    (0x11580, 0x115B5),
    (0x115B8, 0x115DD),
    (0x11600, 0x11644),
    (0x11650, 0x11659),
    (0x11660, 0x1166C),
    (0x11680, 0x116B9),
    (0x116C0, 0x116C9),
    (0x116D0, 0x116E3),
    (0x11700, 0x1171A),
    (0x1171D, 0x1172B),
    (0x11730, 0x11746),
    (0x11800, 0x1183B),
    (0x118A0, 0x118F2),
    (0x118FF, 0x11906),
    (0x11909, 0x11909),
    (0x1190C, 0x11913),
    (0x11915, 0x11916),
    (0x11918, 0x11935),
    (0x11937, 0x11938),
    (0x1193B, 0x11946),
    (0x11950, 0x11959),
    (0x119A0, 0x119A7),
    (0x119AA, 0x119D7),
    (0x119DA, 0x119E4),
    (0x11A00, 0x11A47),
    (0x11A50, 0x11AA2),
    (0x11AB0, 0x11AF8),
    (0x11B00, 0x11B09),
    (0x11B60, 0x11B67),
    (0x11BC0, 0x11BE1),
    (0x11BF0, 0x11BF9),
    (0x11C00, 0x11C08),
    (0x11C0A, 0x11C36),
    (0x11C38, 0x11C45),
    (0x11C50, 0x11C6C),
    (0x11C70, 0x11C8F),
    (0x11C92, 0x11CA7),
    (0x11CA9, 0x11CB6),
    (0x11D00, 0x11D06),
    (0x11D08, 0x11D09),
    (0x11D0B, 0x11D36),
    (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D),
    (0x11D3F, 0x11D47),
    (0x11D50, 0x11D59),
    (0x11D60, 0x11D65),
    (0x11D67, 0x11D68),
    (0x11D6A, 0x11D8E),
    (0x11D90, 0x11D91),
    (0x11D93, 0x11D98),
    (0x11DA0, 0x11DA9),
    (0x11DB0, 0x11DDB),
    (0x11DE0, 0x11DE9),
    (0x11EE0, 0x11EF8),
    (0x11F00, 0x11F10),
    (0x11F12, 0x11F3A),
    (0x11F3E, 0x11F5A),
    (0x11FB0, 0x11FB0),
    (0x11FC0, 0x11FF1),
    (0x11FFF, 0x12399),
    (0x12400, 0x1246E),
    (0x12470, 0x12474),
    (0x12480, 0x12543),
    (0x12F90, 0x12FF2),
    (0x13000, 0x1342F),
    (0x13440, 0x13455),
    (0x13460, 0x143FA),
    (0x14400, 0x14646),
    (0x16100, 0x16139),
    (0x16800, 0x16A38),
    (0x16A40, 0x16A5E),
    (0x16A60, 0x16A69),
    (0x16A6E, 0x16ABE),
    (0x16AC0, 0x16AC9),
    (0x16AD0, 0x16AED),
    (0x16AF0, 0x16AF5),
    (0x16B00, 0x16B45),
    (0x16B50, 0x16B59),
    (0x16B5B, 0x16B61),
    (0x16B63, 0x16B77),
    (0x16B7D, 0x16B8F),
    (0x16D40, 0x16D79),
    (0x16E40, 0x16E9A),
    (0x16EA0, 0x16EB8),
    (0x16EBB, 0x16ED3),
    (0x16F00, 0x16F4A),
    (0x16F4F, 0x16F87),
    (0x16F8F, 0x16F9F),
    (0x16FE0, 0x16FE4),
    (0x16FF0, 0x16FF6),
    (0x17000, 0x18CD5),
    (0x18CFF, 0x18D1E),
    (0x18D80, 0x18DF2),
    (0x1AFF0, 0x1AFF3),
    (0x1AFF5, 0x1AFFB),
    (0x1AFFD, 0x1AFFE),
    (0x1B000, 0x1B122),
    (0x1B132, 0x1B132),
    (0x1B150, 0x1B152),
    (0x1B155, 0x1B155),
    (0x1B164, 0x1B167),
    (0x1B170, 0x1B2FB),
    (0x1BC00, 0x1BC6A),
    (0x1BC70, 0x1BC7C),
    (0x1BC80, 0x1BC88),
    (0x1BC90, 0x1BC99),
    (0x1BC9C, 0x1BC9F),
    (0x1CC00, 0x1CCFC),
    (0x1CD00, 0x1CEB3),
    (0x1CEBA, 0x1CED0),
    (0x1CEE0, 0x1CEF0),
    (0x1CF00, 0x1CF2D),
    (0x1CF30, 0x1CF46),
    (0x1CF50, 0x1CFC3),
    (0x1D000, 0x1D0F5),
    (0x1D100, 0x1D126),
    (0x1D129, 0x1D172),
    (0x1D17B, 0x1D1EA),
    (0x1D200, 0x1D245),
    (0x1D2C0, 0x1D2D3),
    (0x1D2E0, 0x1D2F3),
    (0x1D300, 0x1D356),
    (0x1D360, 0x1D378),
    (0x1D400, 0x1D454),
    (0x1D456, 0x1D49C),
    (0x1D49E, 0x1D49F),
    (0x1D4A2, 0x1D4A2),
    (0x1D4A5, 0x1D4A6),
    (0x1D4A9, 0x1D4AC),
    (0x1D4AE, 0x1D4B9),
    (0x1D4BB, 0x1D4BB),
    (0x1D4BD, 0x1D4C3),
    (0x1D4C5, 0x1D505),
    (0x1D507, 0x1D50A),
    (0x1D50D, 0x1D514),
    (0x1D516, 0x1D51C),
    (0x1D51E, 0x1D539),
    (0x1D53B, 0x1D53E),
    (0x1D540, 0x1D544),
    (0x1D546, 0x1D546),
    (0x1D54A, 0x1D550),
    (0x1D552, 0x1D6A5),
    (0x1D6A8, 0x1D7CB),
    (0x1D7CE, 0x1DA8B),
    (0x1DA9B, 0x1DA9F),
    (0x1DAA1, 0x1DAAF),
    (0x1DF00, 0x1DF1E),
    (0x1DF25, 0x1DF2A),
    (0x1E000, 0x1E006),
    (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024),
    (0x1E026, 0x1E02A),
    (0x1E030, 0x1E06D),
    (0x1E08F, 0x1E08F),
    (0x1E100, 0x1E12C),
    (0x1E130, 0x1E13D),
    (0x1E140, 0x1E149),
    (0x1E14E, 0x1E14F),
    (0x1E290, 0x1E2AE),
    (0x1E2C0, 0x1E2F9),
    (0x1E2FF, 0x1E2FF),
    (0x1E4D0, 0x1E4F9),
    (0x1E5D0, 0x1E5FA),
    (0x1E5FF, 0x1E5FF),
    (0x1E6C0, 0x1E6DE),
    (0x1E6E0, 0x1E6F5),
    (0x1E6FE, 0x1E6FF),
    (0x1E7E0, 0x1E7E6),
    (0x1E7E8, 0x1E7EB),
    (0x1E7ED, 0x1E7EE),
    (0x1E7F0, 0x1E7FE),
    (0x1E800, 0x1E8C4),
    (0x1E8C7, 0x1E8D6),
    (0x1E900, 0x1E94B),
    (0x1E950, 0x1E959),
    (0x1E95E, 0x1E95F),
    (0x1EC71, 0x1ECB4),
    (0x1ED01, 0x1ED3D),
    (0x1EE00, 0x1EE03),
    (0x1EE05, 0x1EE1F),
    (0x1EE21, 0x1EE22),
    (0x1EE24, 0x1EE24),
    (0x1EE27, 0x1EE27),
    (0x1EE29, 0x1EE32),
    (0x1EE34, 0x1EE37),
    (0x1EE39, 0x1EE39),
    (0x1EE3B, 0x1EE3B),
    (0x1EE42, 0x1EE42),
    (0x1EE47, 0x1EE47),
    (0x1EE49, 0x1EE49),
    (0x1EE4B, 0x1EE4B),
    (0x1EE4D, 0x1EE4F),
    (0x1EE51, 0x1EE52),
    (0x1EE54, 0x1EE54),
    (0x1EE57, 0x1EE57),
    (0x1EE59, 0x1EE59),
    (0x1EE5B, 0x1EE5B),
    (0x1EE5D, 0x1EE5D),
    (0x1EE5F, 0x1EE5F),
    (0x1EE61, 0x1EE62),
    (0x1EE64, 0x1EE64),
    (0x1EE67, 0x1EE6A),
    (0x1EE6C, 0x1EE72),
    (0x1EE74, 0x1EE77),
    (0x1EE79, 0x1EE7C),
    (0x1EE7E, 0x1EE7E),
    (0x1EE80, 0x1EE89),
    (0x1EE8B, 0x1EE9B),
    (0x1EEA1, 0x1EEA3),
    (0x1EEA5, 0x1EEA9),
    (0x1EEAB, 0x1EEBB),
    (0x1EEF0, 0x1EEF1),
    (0x1F000, 0x1F02B),
    (0x1F030, 0x1F093),
    (0x1F0A0, 0x1F0AE),
    (0x1F0B1, 0x1F0BF),
    (0x1F0C1, 0x1F0CF),
    (0x1F0D1, 0x1F0F5),
    (0x1F100, 0x1F1AD),
    (0x1F1E6, 0x1F202),
    (0x1F210, 0x1F23B),
    (0x1F240, 0x1F248),
    (0x1F250, 0x1F251),
    (0x1F260, 0x1F265),
    (0x1F300, 0x1F6D8),
    (0x1F6DC, 0x1F6EC),
    (0x1F6F0, 0x1F6FC),
    (0x1F700, 0x1F7D9),
    (0x1F7E0, 0x1F7EB),
    (0x1F7F0, 0x1F7F0),
    (0x1F800, 0x1F80B),
    (0x1F810, 0x1F847),
    (0x1F850, 0x1F859),
    (0x1F860, 0x1F887),
    (0x1F890, 0x1F8AD),
    (0x1F8B0, 0x1F8BB),
    (0x1F8C0, 0x1F8C1),
    (0x1F8D0, 0x1F8D8),
    (0x1F900, 0x1FA57),
    (0x1FA60, 0x1FA6D),
    (0x1FA70, 0x1FA7C),
    (0x1FA80, 0x1FA8A),
    (0x1FA8E, 0x1FAC6),
    (0x1FAC8, 0x1FAC8),
    (0x1FACD, 0x1FADC),
    (0x1FADF, 0x1FAEA),
    (0x1FAEF, 0x1FAF8),
    (0x1FB00, 0x1FB92),
    (0x1FB94, 0x1FBFA),
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2B81D),
    (0x2B820, 0x2CEAD),
    (0x2CEB0, 0x2EBE0),
    (0x2EBF0, 0x2EE5D),
    (0x2F800, 0x2FA1D),
    (0x30000, 0x3134A),
    (0x31350, 0x33479),
    (0xE0100, 0xE01EF),
];

/// Whether `c` lies in one of `table`'s ranges, which are sorted and disjoint.
fn in_ranges(table: &[(u32, u32)], c: char) -> bool {
    let code = c as u32;
    let after = table.partition_point(|&(first, _)| first <= code);
    after > 0 && code <= table[after - 1].1
}

/// `unicode.IsPrint`: the categories L, M, N, P and S, plus the ASCII space.
fn is_print(c: char) -> bool {
    c == ' ' || in_ranges(PRINTABLE, c)
}

/// `strconv.appendEscapedRune`: the rune as Go writes it inside a literal.
fn escape_rune(r: char, quote: char) -> String {
    let mut out = String::new();

    if r == quote || r == '\\' {
        out.push('\\');
        out.push(r);

        return out;
    }

    if is_print(r) {
        out.push(r);

        return out;
    }

    match r {
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        _ => {
            let code = r as u32;
            if code < 0x20 || code == 0x7f {
                out.push_str(&format!("\\x{code:02x}"));
            } else if code < 0x10000 {
                out.push_str(&format!("\\u{code:04x}"));
            } else {
                out.push_str(&format!("\\U{code:08x}"));
            }
        }
    }

    out
}

/// `strconv.Quote`: the string as a Go double-quoted literal.
fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        out.push_str(&escape_rune(c, '"'));
    }
    out.push('"');

    out
}

/// `strconv.QuoteRune`: the rune as a Go single-quoted literal, as `fmt` writes a byte with
/// the `%q` verb.
fn go_quote_rune(r: char) -> String {
    let mut out = String::with_capacity(8);
    out.push('\'');
    out.push_str(&escape_rune(r, '\''));
    out.push('\'');

    out
}

/// The encodings `net/url` escapes by, from `net/url`'s own table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Path,
    Host,
    Zone,
    UserPassword,
    QueryComponent,
    Fragment,
}

/// `net/url`'s `shouldEscape`: whether the byte has to be written as `%XX` in this part of a URL.
fn should_escape(c: u8, mode: Encoding) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }

    if matches!(mode, Encoding::Host | Encoding::Zone)
        && matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
        )
    {
        return false;
    }

    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => {
            return match mode {
                Encoding::Path => c == b'?',
                Encoding::UserPassword => c == b'@' || c == b'/' || c == b'?' || c == b':',
                Encoding::QueryComponent => true,
                Encoding::Fragment => false,
                Encoding::Host | Encoding::Zone => true,
            };
        }
        _ => {}
    }

    if mode == Encoding::Fragment && matches!(c, b'!' | b'(' | b')' | b'*') {
        return false;
    }

    true
}

/// `net/url`'s `escape`: the string with every byte the mode escapes written as `%XX`.
fn url_escape(s: &str, mode: Encoding) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    for &c in s.as_bytes() {
        if should_escape(c, mode) {
            out.push(b'%');
            out.extend_from_slice(format!("{:02X}", c).as_bytes());
        } else {
            out.push(c);
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// Whether the byte is a hexadecimal digit, as `net/url`'s `ishex` says.
fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// The value of a hexadecimal digit, as `net/url`'s `unhex` says.
fn unhex(c: u8) -> u8 {
    9 * (c >> 6) + (c & 15)
}

/// `strconv.Quote` over bytes: Go quotes the bytes of a string, and a byte that is not
/// valid UTF-8 becomes `\xHH`.
fn go_quote_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');

    let mut i = 0usize;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte < 0x80 {
            out.push_str(&escape_rune(byte as char, '"'));
            i += 1;

            continue;
        }

        match decode_rune(&bytes[i..]) {
            Some((r, size)) => {
                out.push_str(&escape_rune(r, '"'));
                i += size;
            }
            None => {
                // A byte that is not part of a valid rune.
                out.push_str(&format!("\\x{byte:02x}"));
                i += 1;
            }
        }
    }

    out.push('"');

    out
}

/// The first rune of the bytes and its width, as `utf8.DecodeRuneInString` reads them: an
/// invalid byte is a rune of its own.
fn decode_rune(bytes: &[u8]) -> Option<(char, usize)> {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.chars().next().map(|r| (r, r.len_utf8())),
        Err(err) => {
            let valid = err.valid_up_to();
            if valid == 0 {
                return None;
            }
            let text = std::str::from_utf8(&bytes[..valid]).ok()?;

            text.chars().next().map(|r| (r, r.len_utf8()))
        }
    }
}

/// `net/url`'s `unescape`: the string with its `%XX` escapes read, and a `+` turned into a
/// space in a query.
fn url_unescape(s: &str, mode: Encoding) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut escapes = 0usize;
    let mut has_plus = false;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                escapes += 1;
                if i + 2 >= bytes.len() || !is_hex(bytes[i + 1]) || !is_hex(bytes[i + 2]) {
                    let end = (i + 3).min(bytes.len());

                    return Err(format!(
                        "invalid URL escape {}",
                        go_quote_bytes(&bytes[i..end])
                    ));
                }
                // In a host, `%XX` may only stand for a non-ASCII byte; RFC 6874's `%25` for
                // the percent of a zone identifier is the exception.
                if mode == Encoding::Host && unhex(bytes[i + 1]) < 8 && &bytes[i..i + 3] != b"%25" {
                    return Err(format!(
                        "invalid URL escape {}",
                        go_quote_bytes(&bytes[i..i + 3])
                    ));
                }
                if mode == Encoding::Zone {
                    let value = (unhex(bytes[i + 1]) << 4) | unhex(bytes[i + 2]);
                    if &bytes[i..i + 3] != b"%25"
                        && value != b' '
                        && should_escape(value, Encoding::Host)
                    {
                        return Err(format!(
                            "invalid URL escape {}",
                            go_quote_bytes(&bytes[i..i + 3])
                        ));
                    }
                }
                i += 3;
            }
            b'+' => {
                has_plus = mode == Encoding::QueryComponent;
                i += 1;
            }
            _ => {
                if matches!(mode, Encoding::Host | Encoding::Zone)
                    && bytes[i] < 0x80
                    && should_escape(bytes[i], mode)
                {
                    return Err(format!(
                        "invalid character {} in host name",
                        go_quote_bytes(&bytes[i..i + 1])
                    ));
                }
                i += 1;
            }
        }
    }

    if escapes == 0 && !has_plus {
        return Ok(s.to_string());
    }

    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() - 2 * escapes);
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                out.push((unhex(bytes[i + 1]) << 4) | unhex(bytes[i + 2]));
                i += 3;
            }
            b'+' => {
                out.push(if mode == Encoding::QueryComponent {
                    b' '
                } else {
                    b'+'
                });
                i += 1;
            }
            _ => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }

    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// `net/url`'s `validEncoded`: whether the string holds only bytes the mode may leave alone.
fn valid_encoded(s: &str, mode: Encoding) -> bool {
    for &c in s.as_bytes() {
        match c {
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':'
            | b'@' => {}
            b'[' | b']' => {}
            b'%' => {}
            _ => {
                if should_escape(c, mode) {
                    return false;
                }
            }
        }
    }

    true
}

/// The userinfo of a URL, as `net/url`'s `Userinfo` holds it.
struct GoUserinfo {
    username: String,
    password: Option<String>,
}

impl GoUserinfo {
    /// `(*Userinfo).String`: the userinfo as it is written in a URL.
    fn to_url_string(&self) -> String {
        let mut out = url_escape(&self.username, Encoding::UserPassword);
        if let Some(password) = &self.password {
            out.push(':');
            out.push_str(&url_escape(password, Encoding::UserPassword));
        }

        out
    }
}

/// A URL, as `net/url`'s `URL` holds it.
#[derive(Default)]
struct GoUrl {
    scheme: String,
    opaque: String,
    user: Option<GoUserinfo>,
    host: String,
    path: String,
    raw_path: String,
    omit_host: bool,
    force_query: bool,
    raw_query: String,
    fragment: String,
    raw_fragment: String,
}

impl GoUrl {
    /// `(*URL).EscapedPath`: the path as it is written in a URL.
    fn escaped_path(&self) -> String {
        if !self.raw_path.is_empty()
            && valid_encoded(&self.raw_path, Encoding::Path)
            && let Ok(path) = url_unescape(&self.raw_path, Encoding::Path)
            && path == self.path
        {
            return self.raw_path.clone();
        }
        if self.path == "*" {
            return "*".to_string();
        }

        url_escape(&self.path, Encoding::Path)
    }

    /// `(*URL).EscapedFragment`: the fragment as it is written in a URL.
    fn escaped_fragment(&self) -> String {
        if !self.raw_fragment.is_empty()
            && valid_encoded(&self.raw_fragment, Encoding::Fragment)
            && let Ok(fragment) = url_unescape(&self.raw_fragment, Encoding::Fragment)
            && fragment == self.fragment
        {
            return self.raw_fragment.clone();
        }
        if self.fragment == "*" {
            return "*".to_string();
        }

        url_escape(&self.fragment, Encoding::Fragment)
    }

    /// `(*URL).Hostname`: the host without its port and without the brackets of an IP literal.
    fn hostname(&self) -> String {
        split_host_port(&self.host).0
    }

    /// `(*URL).String`: the URL as it was written.
    fn to_url_string(&self) -> String {
        let mut buf = String::new();

        if !self.scheme.is_empty() {
            buf.push_str(&self.scheme);
            buf.push(':');
        }

        if !self.opaque.is_empty() {
            buf.push_str(&self.opaque);
        } else {
            if !self.scheme.is_empty() || !self.host.is_empty() || self.user.is_some() {
                if self.omit_host && self.host.is_empty() && self.user.is_none() {
                    // An empty host is left out.
                } else {
                    if !self.host.is_empty() || !self.path.is_empty() || self.user.is_some() {
                        buf.push_str("//");
                    }
                    if let Some(user) = &self.user {
                        buf.push_str(&user.to_url_string());
                        buf.push('@');
                    }
                    if !self.host.is_empty() {
                        buf.push_str(&url_escape(&self.host, Encoding::Host));
                    }
                }
            }

            let mut path = self.escaped_path();
            if self.omit_host
                && self.host.is_empty()
                && self.user.is_none()
                && path.starts_with("//")
            {
                // A path that starts with "//" and has no authority would be read back as one.
                buf.push_str("%2F");
                path = path[1..].to_string();
            }
            if !path.is_empty() && !path.starts_with('/') && !self.host.is_empty() {
                buf.push('/');
            }
            if buf.is_empty() {
                // A first segment with a colon in it would be read back as a scheme.
                let segment = path.split('/').next().unwrap_or("");
                if segment.contains(':') {
                    buf.push_str("./");
                }
            }
            buf.push_str(&path);
        }

        if self.force_query || !self.raw_query.is_empty() {
            buf.push('?');
            buf.push_str(&self.raw_query);
        }

        if !self.fragment.is_empty() {
            buf.push('#');
            buf.push_str(&self.escaped_fragment());
        }

        buf
    }
}

/// `net/url`'s `getScheme`: the scheme of the URL and the rest of it.
fn get_scheme(raw_url: &str) -> Result<(String, &str), String> {
    let bytes = raw_url.as_bytes();

    for (i, &c) in bytes.iter().enumerate() {
        if c.is_ascii_alphabetic() {
            continue;
        }
        if c.is_ascii_digit() || c == b'+' || c == b'-' || c == b'.' {
            if i == 0 {
                return Ok((String::new(), raw_url));
            }
            continue;
        }
        if c == b':' {
            if i == 0 {
                return Err("missing protocol scheme".to_string());
            }

            return Ok((raw_url[..i].to_string(), &raw_url[i + 1..]));
        }

        // Not a character a scheme may hold: there is no scheme.
        return Ok((String::new(), raw_url));
    }

    Ok((String::new(), raw_url))
}

/// `net/url`'s `validOptionalPort`: whether the text is a `:` and digits.
fn valid_optional_port(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    let bytes = port.as_bytes();
    if bytes[0] != b':' {
        return false;
    }

    bytes[1..].iter().all(u8::is_ascii_digit)
}

/// `net/url`'s `validUserinfo`: whether every rune of the userinfo is one it allows.
fn valid_userinfo(user: &str) -> bool {
    user.chars().all(|r| {
        if r.is_ascii_alphanumeric() {
            return true;
        }
        matches!(
            r,
            '-' | '.'
                | '_'
                | ':'
                | '~'
                | '!'
                | '$'
                | '&'
                | '\''
                | '('
                | ')'
                | '*'
                | '+'
                | ','
                | ';'
                | '='
                | '%'
                | '@'
        )
    })
}

/// `net/url`'s `parseHost`: the host of a URL, with its port and its escapes read.
fn parse_host(scheme: &str, host: &str) -> Result<String, String> {
    let open_bracket = host.rfind('[');
    if let Some(open_bracket) = open_bracket {
        if open_bracket > 0 {
            return Err("invalid IP-literal".to_string());
        }

        // An IP literal: `[fe80::1]`, `[fe80::1%25en0]`, `[fe80::1]:80`.
        let Some(close_bracket) = host.rfind(']') else {
            return Err("missing ']' in host".to_string());
        };
        let colon_port = &host[close_bracket + 1..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {} after host", go_quote(colon_port)));
        }
        let unescaped_colon_port = url_unescape(colon_port, Encoding::Host)?;

        let hostname = &host[open_bracket + 1..close_bracket];
        let unescaped_hostname = match hostname.find("%25") {
            Some(zone) => {
                let host_part = url_unescape(&hostname[..zone], Encoding::Host)?;
                let zone_part = url_unescape(&hostname[zone..], Encoding::Zone)?;
                host_part + &zone_part
            }
            None => url_unescape(hostname, Encoding::Host)?,
        };

        // Only an IPv6 address may be written in brackets.
        let address = unescaped_hostname
            .split('%')
            .next()
            .unwrap_or(&unescaped_hostname);
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("invalid host: {unescaped_hostname}"));
        }

        return Ok(format!("[{unescaped_hostname}]{unescaped_colon_port}"));
    }

    if let Some(i) = host.find(':') {
        let mut i = i;
        let last_colon = host.rfind(':').unwrap_or(i);
        if last_colon != i {
            // A host with more than one colon is only allowed for the schemes that need it.
            if scheme == "http" || scheme == "https" {
                if godebug_is("urlstrictcolons", "0") {
                    i = last_colon;
                }
            } else {
                i = last_colon;
            }
        }
        let colon_port = &host[i..];
        if !valid_optional_port(colon_port) {
            return Err(format!("invalid port {} after host", go_quote(colon_port)));
        }
    }

    url_unescape(host, Encoding::Host)
}

/// `net/url`'s `parseAuthority`: the userinfo and the host of a URL.
fn parse_authority(scheme: &str, authority: &str) -> Result<(Option<GoUserinfo>, String), String> {
    let at = authority.rfind('@');
    let host = match at {
        Some(at) => parse_host(scheme, &authority[at + 1..])?,
        None => parse_host(scheme, authority)?,
    };

    let Some(at) = at else {
        return Ok((None, host));
    };

    let userinfo = &authority[..at];
    if !valid_userinfo(userinfo) {
        return Err("net/url: invalid userinfo".to_string());
    }

    let user = match userinfo.split_once(':') {
        Some((username, password)) => GoUserinfo {
            username: url_unescape(username, Encoding::UserPassword)?,
            password: Some(url_unescape(password, Encoding::UserPassword)?),
        },
        None => GoUserinfo {
            username: url_unescape(userinfo, Encoding::UserPassword)?,
            password: None,
        },
    };

    Ok((Some(user), host))
}

/// `net/url`'s `setPath`: the path of a URL and the escapes it was written with.
fn set_path(url: &mut GoUrl, path: &str) -> Result<(), String> {
    let unescaped = url_unescape(path, Encoding::Path)?;
    let escaped = url_escape(&unescaped, Encoding::Path);

    url.path = unescaped;
    url.raw_path = if path == escaped {
        String::new()
    } else {
        path.to_string()
    };

    Ok(())
}

/// `net/url`'s `parse`: the URL without its fragment.
fn parse_url(raw_url: &str) -> Result<GoUrl, String> {
    if raw_url.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err("net/url: invalid control character in URL".to_string());
    }

    let mut url = GoUrl::default();

    if raw_url == "*" {
        url.path = "*".to_string();

        return Ok(url);
    }

    let (scheme, mut rest) = get_scheme(raw_url)?;
    url.scheme = scheme.to_lowercase();

    if rest.ends_with('?') && rest.matches('?').count() == 1 {
        url.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some(at) = rest.find('?') {
        url.raw_query = rest[at + 1..].to_string();
        rest = &rest[..at];
    }

    if !rest.starts_with('/') {
        if !url.scheme.is_empty() {
            // A rootless path with a scheme is opaque.
            url.opaque = rest.to_string();

            return Ok(url);
        }

        // The first segment of a relative path may not hold a colon: it would be read as a
        // scheme.
        let segment = rest.split('/').next().unwrap_or("");
        if segment.contains(':') {
            return Err("first path segment in URL cannot contain colon".to_string());
        }
    }

    if (!url.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
        let mut authority = &rest[2..];
        rest = "";
        if let Some(at) = authority.find('/') {
            rest = &authority[at..];
            authority = &authority[..at];
        }
        let (user, host) = parse_authority(&url.scheme, authority)?;
        url.user = user;
        url.host = host;
    } else if !url.scheme.is_empty() && rest.starts_with('/') {
        url.omit_host = true;
    }

    set_path(&mut url, rest)?;

    Ok(url)
}

/// `net/url`'s `Parse`: the URL as it was written.
fn parse_url_full(raw_url: &str) -> Result<GoUrl, String> {
    let (without_fragment, fragment) = match raw_url.find('#') {
        Some(at) => (&raw_url[..at], &raw_url[at + 1..]),
        None => (raw_url, ""),
    };

    let mut url = parse_url(without_fragment)?;

    if !fragment.is_empty() {
        url.fragment = url_unescape(fragment, Encoding::Fragment)?;
        url.raw_fragment = fragment.to_string();
    }

    Ok(url)
}

/// `net/url`'s `splitHostPort`: the host and the port of a host, without the brackets of an IP
/// literal.
fn split_host_port(host_port: &str) -> (String, String) {
    let mut host = host_port.to_string();
    let mut port = String::new();

    if let Some(colon) = host.rfind(':')
        && valid_optional_port(&host[colon..])
    {
        port = host[colon + 1..].to_string();
        host = host[..colon].to_string();
    }

    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        host = host[1..host.len() - 1].to_string();
    }

    (host, port)
}

/// `net/mail`'s `isVchar`: a visible character, or one above ASCII.
fn is_vchar(r: char) -> bool {
    ('!'..='~').contains(&r) || (r as u32) >= 0x80
}

/// `net/mail`'s `isAtext`: a character an atom may hold.
fn is_atext(r: char, dot: bool) -> bool {
    match r {
        '.' => dot,
        '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | '\\' | ',' | '"' => false,
        _ => is_vchar(r),
    }
}

/// `net/mail`'s `isDtext`: a character a domain literal may hold.
fn is_dtext(r: char) -> bool {
    if r == '[' || r == ']' || r == '\\' {
        return false;
    }

    is_vchar(r)
}

/// `net/mail`'s `consumeAtom` for a dot-atom: the atom and the rest of the text.
fn consume_dot_atom(s: &str) -> Option<(&str, &str)> {
    let mut end = 0usize;
    for (at, r) in s.char_indices() {
        if !is_atext(r, true) {
            break;
        }
        end = at + r.len_utf8();
    }

    if end == 0 {
        return None;
    }

    let atom = &s[..end];
    if atom.starts_with('.') || atom.contains("..") || atom.ends_with('.') {
        return None;
    }

    Some((atom, &s[end..]))
}

/// `net/mail`'s `consumeDomainLiteral`: the domain literal and the rest of the text.
fn consume_domain_literal(s: &str) -> Option<(&str, &str)> {
    let rest = s.strip_prefix('[')?;
    let end = rest.find(']')?;
    let dtext = &rest[..end];

    if !dtext.chars().all(is_dtext) {
        return None;
    }

    // The domain literal must hold an IP address.
    match dtext.strip_prefix("IPv6:") {
        Some(address) => {
            if address.parse::<std::net::Ipv6Addr>().is_err() {
                return None;
            }
        }
        None => {
            let is_ip = dtext.parse::<std::net::Ipv4Addr>().is_ok()
                || dtext
                    .parse::<std::net::Ipv6Addr>()
                    .ok()
                    .and_then(|address| address.to_ipv4_mapped())
                    .is_some();
            if !is_ip {
                return None;
            }
        }
    }

    Some((dtext, &rest[end + 1..]))
}

/// `net/mail`'s `consumeAddrSpec`, for the case where the whole text is an address: the address
/// as the parser reads it.
///
/// The parser also accepts a quoted string as the local part and a comment after the address,
/// but then the address it returns is not the text that was given, which is all
/// `ValidateEmail` looks at.
fn parse_addr_spec(s: &str) -> Option<String> {
    let (local, rest) = consume_dot_atom(s)?;
    let rest = rest.strip_prefix('@')?;

    if rest.starts_with('[') {
        let (dtext, tail) = consume_domain_literal(rest)?;
        if !tail.is_empty() {
            return None;
        }

        return Some(format!("{local}@[{dtext}]"));
    }

    let (domain, rest) = consume_dot_atom(rest)?;
    if !rest.is_empty() {
        return None;
    }

    Some(format!("{local}@{domain}"))
}

/// `net`'s `SplitHostPort`: the host and the port of an address, and the error of an address
/// that has none.
fn split_host_port_addr(host_port: &str) -> Result<(String, String), String> {
    const MISSING_PORT: &str = "missing port in address";
    const TOO_MANY_COLONS: &str = "too many colons in address";

    let err = |why: &str| format!("address {host_port}: {why}");

    let Some(i) = host_port.rfind(':') else {
        return Err(err(MISSING_PORT));
    };

    let mut j = 0usize;
    let mut k = 0usize;
    let host;

    if host_port.starts_with('[') {
        // The ']' has to be just before the last ':'.
        let Some(end) = host_port.find(']') else {
            return Err(err("missing ']' in address"));
        };
        match end + 1 {
            end if end == host_port.len() => return Err(err(MISSING_PORT)),
            end if end == i => {}
            _ => {
                if host_port.as_bytes().get(end + 1) == Some(&b':') {
                    return Err(err(TOO_MANY_COLONS));
                }

                return Err(err(MISSING_PORT));
            }
        }
        host = host_port[1..end].to_string();
        // There is no '[' or ']' before these positions.
        j = 1;
        k = end + 1;
    } else {
        host = host_port[..i].to_string();
        if host.contains(':') {
            return Err(err(TOO_MANY_COLONS));
        }
    }

    if host_port[j..].contains('[') {
        return Err(err("unexpected '[' in address"));
    }
    if host_port[k..].contains(']') {
        return Err(err("unexpected ']' in address"));
    }

    Ok((host, host_port[i + 1..].to_string()))
}

/// `strconv.ParseUint(s, 10, 16)`: the number and the error the original names.
fn parse_uint16(s: &str) -> Result<u16, String> {
    let syntax = || format!("strconv.ParseUint: parsing {}: invalid syntax", go_quote(s));
    let range = || {
        format!(
            "strconv.ParseUint: parsing {}: value out of range",
            go_quote(s)
        )
    };

    if s.is_empty() {
        return Err(syntax());
    }

    let mut value: u32 = 0;
    for byte in s.bytes() {
        if !byte.is_ascii_digit() {
            return Err(syntax());
        }
        value = value * 10 + u32::from(byte - b'0');
        if value > u32::from(u16::MAX) {
            return Err(range());
        }
    }

    Ok(value as u16)
}

/// `dnsname.ValidLabel`: a DNS label of at most 63 bytes that starts and ends with a letter or
/// a number and holds nothing but letters, numbers and hyphens in between.
fn valid_label(label: &str) -> Result<(), String> {
    let bytes = label.as_bytes();

    if bytes.is_empty() {
        return Err("empty DNS label".to_string());
    }
    if bytes.len() > MAX_LABEL_LENGTH {
        return Err(format!(
            "{} is too long, max length is {MAX_LABEL_LENGTH} bytes",
            go_quote(label)
        ));
    }
    if !is_alphanum(bytes[0]) {
        return Err(format!(
            "{} is not a valid DNS label: must start with a letter or number",
            go_quote(label)
        ));
    }
    if !is_alphanum(bytes[bytes.len() - 1]) {
        return Err(format!(
            "{} is not a valid DNS label: must end with a letter or number",
            go_quote(label)
        ));
    }
    if bytes.len() <= 2 {
        return Ok(());
    }

    for &byte in &bytes[1..bytes.len() - 1] {
        if !is_dns_char(byte) {
            return Err(format!(
                "{} is not a valid DNS label: contains invalid character {}",
                go_quote(label),
                go_quote_rune(byte as char)
            ));
        }
    }

    Ok(())
}

/// `dnsname`'s `isalphanum`: an ASCII letter or digit.
fn is_alphanum(c: u8) -> bool {
    c.is_ascii_alphabetic() || c.is_ascii_digit()
}

/// `dnsname`'s `isdnschar`: an ASCII letter, a digit or a hyphen.
fn is_dns_char(c: u8) -> bool {
    is_alphanum(c) || c == b'-'
}

/// The first index in `s` of one of the secret fronts, in any case, and that front.
fn secret_at(s: &str) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();

    for i in 0..bytes.len() {
        for front in SECRET_FRONTS {
            let length = front.len();
            if i + length <= bytes.len()
                && bytes[i..i + length].eq_ignore_ascii_case(front.as_bytes())
            {
                return Some((i, front));
            }
        }
    }

    None
}

/// `strings.Cut`: the text before the first `-` and the rest.
fn cut_dash(s: &str) -> &str {
    match s.find('-') {
        Some(at) => &s[..at],
        None => s,
    }
}

/// The length of the whitespace rune at the start of `bytes`, if there is one.
fn space_len(bytes: &[u8]) -> Option<usize> {
    GO_SPACES
        .iter()
        .find(|space| bytes.starts_with(space.as_bytes()))
        .map(|space| space.len())
}

/// The start of the last rune of `bytes`.
fn last_rune_start(bytes: &[u8]) -> usize {
    let mut at = bytes.len();
    while at > 0 && bytes[at - 1] & 0xC0 == 0x80 {
        at -= 1;
    }
    at.saturating_sub(1)
}

/// `strings.TrimSpace`: the text without the whitespace at its ends.
fn go_trim_space(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    while start < bytes.len() {
        match space_len(&bytes[start..]) {
            Some(length) => start += length,
            None => break,
        }
    }

    let mut end = bytes.len();
    while end > start {
        let at = last_rune_start(&bytes[..end]);
        match space_len(&bytes[at..end]) {
            Some(length) if at + length == end => end = at,
            _ => break,
        }
    }

    &bytes[start..end]
}

/// `os.ExpandEnv`: the text with `${VARIABLE}` and `$VARIABLE` replaced by the environment.
fn expand_env(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    // The text that has not been copied into the answer yet.
    let mut start = 0usize;
    let mut j = 0usize;
    // Whether the text held a '$' at all: Go keeps the text as it is when it did not.
    let mut seen = false;

    while j < bytes.len() {
        if bytes[j] == b'$' && j + 1 < bytes.len() {
            seen = true;
            out.extend_from_slice(&bytes[start..j]);

            let (name, width) = get_shell_name(&s[j + 1..]);
            if name.is_empty() && width > 0 {
                // The syntax is wrong: the characters are eaten.
            } else if name.is_empty() {
                // The syntax is right, but the '$' was not followed by a name: it stays.
                out.push(b'$');
            } else {
                out.extend_from_slice(env_var(name).as_bytes());
            }

            j += width;
            start = j + 1;
        }
        j += 1;
    }

    if !seen {
        return s.to_string();
    }
    out.extend_from_slice(&bytes[start..]);

    String::from_utf8_lossy(&out).into_owned()
}

/// `os`'s `getShellName`: the name that begins the text and the number of bytes it takes.
fn get_shell_name(s: &str) -> (&str, usize) {
    let bytes = s.as_bytes();

    if bytes[0] == b'{' {
        if bytes.len() > 2 && is_shell_special_var(bytes[1]) && bytes[2] == b'}' {
            return (&s[1..2], 3);
        }
        // Scan to the closing brace.
        for i in 1..bytes.len() {
            if bytes[i] == b'}' {
                if i == 1 {
                    return ("", 2);
                }

                return (&s[1..i], i + 1);
            }
        }

        return ("", 1);
    }

    if is_shell_special_var(bytes[0]) {
        return (&s[0..1], 1);
    }

    // Scan the letters, the digits and the underscores.
    let mut i = 0usize;
    while i < bytes.len() && is_alpha_num(bytes[i]) {
        i += 1;
    }

    (&s[..i], i)
}

/// `os`'s `isAlphaNum`: an ASCII letter, a digit or an underscore.
fn is_alpha_num(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

/// Whether the `GODEBUG` environment variable holds `name=value`, as Go's `godebug` reads it:
/// a list of `name=value` pairs, separated by commas.
fn godebug_is(name: &str, value: &str) -> bool {
    std::env::var("GODEBUG").is_ok_and(|settings| {
        settings
            .split(',')
            .any(|setting| setting == format!("{name}={value}"))
    })
}

/// `os`'s `isShellSpecialVar`: a character a `$NAME` may hold.
fn is_shell_special_var(c: u8) -> bool {
    matches!(c, b'*' | b'#' | b'$' | b'@' | b'!' | b'?' | b'-') || c.is_ascii_digit()
}

/// `os.Getenv`: the value of the variable, or nothing.
fn env_var(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

/// `syscall.Errno.Error()` for an OS error: the C library's message with its first letter
/// lowered, and `errno N` for a code the table does not list.
fn errno_text(err: &std::io::Error) -> String {
    let Some(code) = err.raw_os_error() else {
        return err.to_string();
    };

    let shown = std::io::Error::from_raw_os_error(code).to_string();
    let text = shown
        .strip_suffix(&format!(" (os error {code})"))
        .unwrap_or(shown.as_str());
    if text.starts_with("unknown error") {
        return format!("errno {code}");
    }

    let first_word = text.split_whitespace().next().unwrap_or_default();
    let letters = || first_word.chars().filter(|c| c.is_ascii_alphabetic());
    if letters().count() > 1 && letters().all(|c| c.is_ascii_uppercase()) {
        return text.to_string();
    }

    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// `os.ReadFile`: the bytes of the file, and the `*fs.PathError` of a file that cannot be read.
fn read_file(path: &str) -> Result<Vec<u8>, String> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) => return Err(format!("open {path}: {}", errno_text(&err))),
    };

    let mut bytes = Vec::new();
    match file.read_to_end(&mut bytes) {
        Ok(_) => Ok(bytes),
        Err(err) => Err(format!("read {path}: {}", errno_text(&err))),
    }
}

/// `Secret.Resolve`: the secret a setting holds, literal or in a file.
fn secret_resolve(value: &str) -> Result<String, String> {
    let Some(path) = value.strip_prefix("file:") else {
        return Ok(value.to_string());
    };

    let path = expand_env(path);
    let bytes = read_file(&path)?;
    let secret = go_trim_space(&bytes);

    if secret.is_empty() {
        return Err(format!("{path}: {ERR_SECRET_EMPTY}"));
    }

    Ok(String::from_utf8_lossy(secret).into_owned())
}

/// `strings.FieldsFunc(s, c == '/')` and the trimming of every part: the parts of a path that
/// hold something.
fn clean_slash_segments(s: &str) -> Vec<String> {
    s.split('/')
        .filter(|part| !part.is_empty())
        .map(|part| go_trim_space(part.as_bytes()))
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

/// Port of `DefaultBatcherWorkers` (`hscontrol/types/common.go:515`).
///
/// The number of workers is three quarters of the CPUs the process may run on, as Go's
/// `runtime.NumCPU` counts them.
pub fn default_batcher_workers() -> Result<i64, String> {
    // INFALLIBLE: Go's `runtime.NumCPU` answers a number and never fails; the port asks the
    // operating system the same way and falls back to the one CPU Go falls back to.
    let cpus = std::thread::available_parallelism()
        .map(|count| count.get() as i64)
        .unwrap_or(1);

    default_batcher_workers_for(cpus)
}

/// Port of `DefaultBatcherWorkersFor` (`hscontrol/types/common.go:521`).
///
/// Three quarters of the CPUs, at least one. Go's multiplication wraps around on overflow, and
/// its division truncates towards zero, as Rust's does.
pub fn default_batcher_workers_for(cpu_count: i64) -> Result<i64, String> {
    const WORKER_NUMERATOR: i64 = 3;
    const WORKER_DENOMINATOR: i64 = 4;

    let workers = cpu_count
        .wrapping_mul(WORKER_NUMERATOR)
        .checked_div(WORKER_DENOMINATOR)
        .unwrap_or(0)
        .max(1);

    Ok(workers)
}

/// Port of `DefaultChallengeResolvers` (`hscontrol/types/config.go:56`).
///
/// The public resolvers of a zone: the system resolver is left out, because on a host that
/// runs MagicDNS it answers for the base domain itself.
pub fn default_challenge_resolvers() -> Result<Vec<String>, String> {
    Ok(vec![
        "9.9.9.9:53".to_string(),
        "149.112.112.112:53".to_string(),
    ])
}

/// Port of `CredentialPrefixes` (`hscontrol/types/credential.go:53`).
///
/// Every spelling of every kind of credential that authentication accepts.
pub fn credential_prefixes() -> Result<Vec<String>, String> {
    Ok(CREDENTIAL_PREFIXES
        .iter()
        .map(|prefix| prefix.to_string())
        .collect())
}

/// Port of `SecretFronts` (`hscontrol/types/credential.go:68`).
///
/// The starts of a word that may be a secret of this server: `hskey-` and every credential
/// spelling that does not start with it.
pub fn secret_fronts() -> Result<Vec<String>, String> {
    Ok(SECRET_FRONTS
        .iter()
        .map(|front| front.to_string())
        .collect())
}

/// Port of `HideSecrets` (`hscontrol/types/credential.go:84`).
///
/// The path with every segment that holds a secret cut to its kind. The text behind a front
/// never comes back: the segment keeps what came before the front, the front itself and the
/// kind, and `***` for the rest.
pub fn hide_secrets(path: String) -> Result<String, String> {
    if secret_at(&path).is_none() {
        return Ok(path);
    }

    let mut segments: Vec<String> = path.split('/').map(str::to_string).collect();

    for segment in segments.iter_mut() {
        let Some((at, front)) = secret_at(segment) else {
            continue;
        };

        // Behind `hskey-` the kind is the next word; any other front names it.
        let mut kind = String::new();
        if front == SECRET_FRONT {
            kind = cut_dash(&segment[at + front.len()..]).to_string();
            kind.push('-');
        }

        *segment = format!("{}{}{}***", &segment[..at], front, kind);
    }

    Ok(segments.join("/"))
}

/// Port of `PortFromAddr` (`hscontrol/types/listener.go:38`).
///
/// The numeric port of a listen address: `host:port`, with the port a number from 0 to 65535
/// or one of the named services `http` and `https`.
pub fn port_from_addr(addr: String) -> Result<i64, String> {
    if addr.is_empty() {
        return Err(ERR_EMPTY_LISTEN_ADDR.to_string());
    }

    let (_, port) = match split_host_port_addr(&addr) {
        Ok(parts) => parts,
        Err(err) => return Err(format!("split host/port from {}: {err}", go_quote(&addr))),
    };

    match port.as_str() {
        "http" => return Ok(80),
        "https" => return Ok(443),
        _ => {}
    }

    match parse_uint16(&port) {
        Ok(port) => Ok(i64::from(port)),
        Err(err) => Err(format!("parse port from {}: {err}", go_quote(&addr))),
    }
}

/// Port of `ValidateGivenName` (`hscontrol/types/node.go:648`).
///
/// A name that is usable as a node's DNS label and whose FQDN under the base domain stays
/// within the length the mapper accepts.
pub fn validate_given_name(given_name: String, base_domain: String) -> Result<(), String> {
    if let Err(err) = valid_label(&given_name) {
        return Err(format!(
            "{} is not a valid DNS label: {err}",
            go_quote(&given_name)
        ));
    }

    // The FQDN the mapper builds: the name alone, or the name under the base domain.
    let hostname = if base_domain.is_empty() {
        given_name
    } else {
        format!("{given_name}.{base_domain}.")
    };

    if hostname.len() > MAX_HOSTNAME_LENGTH {
        return Err(format!(
            "creating valid FQDN ({hostname}): {ERR_HOSTNAME_TOO_LONG}"
        ));
    }

    Ok(())
}

/// Port of `ResolveSecret` (`hscontrol/types/secret.go:12`).
///
/// The secret a setting holds: a literal, or the contents of the file its `file:` prefix
/// names. The path may hold `${VARIABLES}`, which the environment fills in.
pub fn resolve_secret(key: String, value: String) -> Result<String, String> {
    match secret_resolve(&value) {
        Ok(secret) => Ok(secret),
        Err(err) => Err(format!(
            "{key}: {err}; ensure the file exists, is not empty and is readable by the user running headscale"
        )),
    }
}

/// Port of `ValidateUserText` (`hscontrol/types/users.go:188`).
///
/// A text of a user that could change how a terminal or a page shows what follows it: a
/// control character, and the bidirectional embedding, override and isolate characters.
pub fn validate_user_text(s: String) -> Result<(), String> {
    for r in s.chars() {
        if r.is_control()
            || ('\u{202a}'..='\u{202e}').contains(&r)
            || ('\u{2066}'..='\u{2069}').contains(&r)
        {
            return Err(ERR_USER_TEXT_INVALID.to_string());
        }
    }

    Ok(())
}

/// Port of `ValidateEmail` (`hscontrol/types/users.go:201`).
///
/// The email of a local user: empty, or one bare address. A name or a comment around it is
/// refused, because the policy matches the stored text.
pub fn validate_email(email: String) -> Result<(), String> {
    if email.is_empty() {
        return Ok(());
    }

    match parse_addr_spec(&email) {
        Some(address) if address == email => Ok(()),
        _ => Err(ERR_USER_EMAIL_INVALID.to_string()),
    }
}

/// Port of `ValidateProfilePicURL` (`hscontrol/types/users.go:219`).
///
/// The picture URL of a local user: empty, or an absolute http or https URL with a host and
/// no user info.
pub fn validate_profile_pic_url(raw: String) -> Result<(), String> {
    if raw.is_empty() {
        return Ok(());
    }

    let url = match parse_url_full(&raw) {
        Ok(url) => url,
        Err(_) => return Err(ERR_USER_PROFILE_PIC_URL_INVALID.to_string()),
    };

    if (url.scheme != "http" && url.scheme != "https")
        || url.hostname().is_empty()
        || url.user.is_some()
    {
        return Err(ERR_USER_PROFILE_PIC_URL_INVALID.to_string());
    }

    Ok(())
}

/// Port of `CleanIdentifier` (`hscontrol/types/users.go:441`).
///
/// An identifier of a user, cleaned: the whitespace gone, the empty path segments gone, and
/// the scheme of a URL in lower case.
pub fn clean_identifier(identifier: String) -> Result<String, String> {
    if identifier.is_empty() {
        return Ok(identifier);
    }

    let identifier = String::from_utf8_lossy(go_trim_space(identifier.as_bytes())).into_owned();

    // A URL keeps its scheme, its host and its query; only its path is cleaned.
    if let Ok(mut url) = parse_url_full(&identifier)
        && !url.scheme.is_empty()
    {
        let parts = clean_slash_segments(&url.path);
        url.path = if parts.is_empty() {
            String::new()
        } else {
            format!("/{}", parts.join("/"))
        };
        url.scheme = url.scheme.to_lowercase();

        return Ok(url.to_url_string());
    }

    let parts = clean_slash_segments(&identifier);
    if parts.is_empty() {
        return Ok(String::new());
    }

    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path of a file in the crate's `testdata` folder.
    fn testdata(name: &str) -> String {
        format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn the_printable_table_is_sorted_and_disjoint() {
        for pair in PRINTABLE.windows(2) {
            assert!(pair[0].0 <= pair[0].1, "{pair:?} is not a range");
            assert!(
                pair[0].1 < pair[1].0,
                "{pair:?} overlaps or is out of order"
            );
        }
    }

    #[test]
    fn printable_is_what_go_calls_printable() {
        // Letters, marks, numbers, punctuation and symbols are printable.
        assert!(is_print('a') && is_print('Z') && is_print('é') && is_print('日'));
        assert!(is_print(' ') && is_print('_') && is_print('€') && is_print('😀'));
        // Control characters, the format characters and the other spaces are not.
        assert!(!is_print('\n') && !is_print('\u{7f}') && !is_print('\u{85}'));
        assert!(!is_print('\u{a0}') && !is_print('\u{200b}') && !is_print('\u{feff}'));
        assert!(!is_print('\u{2028}') && !is_print('\u{3000}'));
        // The marks are printable even though they are not letters.
        assert!(is_print('\u{0301}') && is_print('\u{093f}'));
    }

    #[test]
    fn quotes_are_written_the_way_go_writes_them() {
        assert_eq!(go_quote(""), "\"\"");
        assert_eq!(go_quote("plain"), "\"plain\"");
        assert_eq!(go_quote("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(go_quote("back\\slash"), "\"back\\\\slash\"");
        assert_eq!(go_quote("a\nb"), "\"a\\nb\"");
        assert_eq!(go_quote("a\tb"), "\"a\\tb\"");
        assert_eq!(go_quote("a\u{7}b"), "\"a\\ab\"");
        assert_eq!(go_quote("a\u{1}b"), "\"a\\x01b\"");
        assert_eq!(go_quote("a\u{7f}b"), "\"a\\x7fb\"");
        // A rune above the ASCII is written as it is when Go can print it.
        assert_eq!(go_quote("é"), "\"é\"");
        assert_eq!(go_quote("😀"), "\"😀\"");
        // And as an escape when Go cannot.
        assert_eq!(go_quote("\u{feff}"), "\"\\ufeff\"");
        assert_eq!(go_quote("\u{85}"), "\"\\u0085\"");
        assert_eq!(go_quote("\u{2028}"), "\"\\u2028\"");
    }

    #[test]
    fn a_byte_is_quoted_as_go_quotes_it() {
        assert_eq!(go_quote_rune('a'), "'a'");
        assert_eq!(go_quote_rune(' '), "' '");
        assert_eq!(go_quote_rune('\n'), "'\\n'");
        assert_eq!(go_quote_rune('\t'), "'\\t'");
        assert_eq!(go_quote_rune('\u{7f}'), "'\\x7f'");
        // A byte of a UTF-8 sequence is the rune it stands for.
        assert_eq!(go_quote_rune('\u{c3}'), "'Ã'");
        assert_eq!(go_quote_rune('\u{80}'), "'\\u0080'");
        assert_eq!(go_quote_rune('\''), "'\\''");
    }

    #[test]
    fn the_batchers_workers_are_three_quarters_of_the_cpus() {
        // The table of `hscontrol/types/common_test.go`.
        for (cpus, want) in [
            (1, 1),
            (2, 1),
            (4, 3),
            (8, 6),
            (12, 9),
            (16, 12),
            (20, 15),
            (24, 18),
        ] {
            assert_eq!(
                default_batcher_workers_for(cpus).expect("no error"),
                want,
                "{cpus} CPUs"
            );
        }
    }

    #[test]
    fn the_batchers_workers_wrap_around_as_go_does() {
        // Go's multiplication of two ints wraps around; the division truncates towards zero.
        assert_eq!(
            default_batcher_workers_for(i64::MAX).expect("no error"),
            2305843009213693951
        );
        assert_eq!(
            default_batcher_workers_for(0).expect("no error"),
            1,
            "no CPU is still one worker"
        );
        assert_eq!(default_batcher_workers_for(-1).expect("no error"), 1);
        assert_eq!(
            default_batcher_workers_for(i64::MIN).expect("no error"),
            1,
            "the overflow lands on a negative number, and one worker is the minimum"
        );
    }

    #[test]
    fn there_is_at_least_one_worker() {
        assert!(default_batcher_workers().expect("no error") >= 1);
    }

    #[test]
    fn the_defaults_are_the_ones_the_original_lists() {
        assert_eq!(
            default_challenge_resolvers().expect("no error"),
            vec!["9.9.9.9:53", "149.112.112.112:53"]
        );
        assert_eq!(
            credential_prefixes().expect("no error"),
            vec![
                "hskey-api-",
                "hskey-auth-",
                "hskey-client-",
                "tskey-client-",
                "hskey-oauthtok-"
            ]
        );
        assert_eq!(
            secret_fronts().expect("no error"),
            vec!["hskey-", "tskey-client-"]
        );
    }

    #[test]
    fn a_secret_is_cut_to_its_kind() {
        // The paths of `hscontrol/router_test.go`.
        let secret = "0123456789ab-SECRETSECRETSECRETSECRETSECRETSECRETSECRET";
        assert_eq!(
            hide_secrets(format!("/api/v1/x/hskey-api-{secret}/y")).expect("no error"),
            "/api/v1/x/hskey-api-***/y"
        );
        assert_eq!(hide_secrets("/a/b".to_string()).expect("no error"), "/a/b");
        assert_eq!(
            hide_secrets(format!("/x/tskey-client-{secret}")).expect("no error"),
            "/x/tskey-client-***"
        );
    }

    #[test]
    fn every_spelling_of_a_credential_is_hidden() {
        let secret = "0123456789ab-SECRETSECRETSECRETSECRETSECRETSECRETSECRET";
        for prefix in credential_prefixes().expect("no error") {
            let hidden =
                hide_secrets(format!("/api/v1/oauth-clients/{prefix}{secret}")).expect("no error");
            assert!(!hidden.contains("SECRET"), "{hidden} holds the secret");
            assert!(hidden.ends_with("***"), "{hidden} is not cut");
        }
    }

    #[test]
    fn a_secret_is_hidden_in_any_case() {
        assert_eq!(
            hide_secrets("/api/v1/auth-keys/HSKey-Auth-0123456789ab".to_string())
                .expect("no error"),
            "/api/v1/auth-keys/hskey-Auth-***"
        );
        assert_eq!(
            hide_secrets("/TSKEY-CLIENT-abc".to_string()).expect("no error"),
            "/tskey-client-***"
        );
    }

    #[test]
    fn a_path_without_a_secret_is_left_alone() {
        for path in ["/a/b", "", "hello world", "src/a/b.ts", "日本語"] {
            assert_eq!(
                hide_secrets(path.to_string()).expect("no error"),
                path,
                "{path}"
            );
        }
    }

    #[test]
    fn a_secret_without_a_word_behind_its_front_is_cut_after_the_front() {
        // The original cuts after the front when there is no word behind it, and the text
        // behind the front stays in the answer. The port keeps that habit.
        assert_eq!(
            hide_secrets("/hskey-abcdef".to_string()).expect("no error"),
            "/hskey-abcdef-***"
        );
    }

    #[test]
    fn a_front_is_found_in_any_case_and_at_any_byte() {
        assert_eq!(secret_at("HSKEY-api-"), Some((0, "hskey-")));
        assert_eq!(secret_at("x/TSKEY-CLIENT-y"), Some((2, "tskey-client-")));
        // A front is ASCII, so it starts at a rune boundary; the scan is over bytes.
        assert_eq!(secret_at("é/hskey-"), Some((3, "hskey-")));
        assert_eq!(secret_at("no front here"), None);
        assert_eq!(secret_at(""), None);
    }

    #[test]
    fn the_kind_of_a_secret_is_the_word_behind_the_front() {
        // Behind `hskey-` the kind is the next word; the text behind it is gone.
        assert_eq!(
            hide_secrets("/hskey-authreq-0123456789ab".to_string()).expect("no error"),
            "/hskey-authreq-***"
        );
        assert_eq!(
            hide_secrets("/hskey-oauthtok-abc".to_string()).expect("no error"),
            "/hskey-oauthtok-***"
        );
    }

    #[test]
    fn a_listen_address_names_its_port() {
        // The table of `hscontrol/types/listener_test.go`.
        for (addr, want) in [
            (":http", 80),
            (":80", 80),
            ("0.0.0.0:80", 80),
            (":https", 443),
            ("0.0.0.0:443", 443),
            ("[::]:8080", 8080),
            ("192.168.1.1:8080", 8080),
            (":65535", 65535),
        ] {
            assert_eq!(
                port_from_addr(addr.to_string()).expect("no error"),
                want,
                "{addr}"
            );
        }
    }

    #[test]
    fn an_address_without_a_port_is_refused() {
        for (addr, want) in [
            ("", "address is empty"),
            (
                "0.0.0.0",
                "split host/port from \"0.0.0.0\": address 0.0.0.0: missing port in address",
            ),
        ] {
            assert_eq!(
                port_from_addr(addr.to_string()),
                Err(want.to_string()),
                "{addr}"
            );
        }
    }

    #[test]
    fn a_port_that_is_not_a_number_is_refused() {
        assert_eq!(
            port_from_addr(":bogus".to_string()),
            Err(
                "parse port from \":bogus\": strconv.ParseUint: parsing \"bogus\": invalid syntax"
                    .to_string()
            )
        );
        assert_eq!(
            port_from_addr(":65536".to_string()),
            Err("parse port from \":65536\": strconv.ParseUint: parsing \"65536\": value out of range"
                .to_string())
        );
        // A sign is not a digit.
        assert_eq!(
            port_from_addr(":+80".to_string()),
            Err(
                "parse port from \":+80\": strconv.ParseUint: parsing \"+80\": invalid syntax"
                    .to_string()
            )
        );
    }

    #[test]
    fn the_ports_of_the_boundaries_are_the_ones_go_reads() {
        assert_eq!(parse_uint16("0"), Ok(0));
        assert_eq!(parse_uint16("65535"), Ok(65535));
        assert_eq!(
            parse_uint16("65536"),
            Err("strconv.ParseUint: parsing \"65536\": value out of range".to_string())
        );
        assert_eq!(
            parse_uint16(""),
            Err("strconv.ParseUint: parsing \"\": invalid syntax".to_string())
        );
        // A leading zero is a digit, not an escape.
        assert_eq!(parse_uint16("0080"), Ok(80));
    }

    #[test]
    fn an_address_with_too_many_colons_is_refused() {
        assert_eq!(
            port_from_addr("::1:80".to_string()),
            Err(
                "split host/port from \"::1:80\": address ::1:80: too many colons in address"
                    .to_string()
            )
        );
        assert_eq!(
            port_from_addr("[::1]80".to_string()),
            Err(
                "split host/port from \"[::1]80\": address [::1]80: missing port in address"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_name_is_a_valid_dns_label() {
        // The table of `hscontrol/types/node_test.go`.
        assert_eq!(
            validate_given_name("test".to_string(), "example.com".to_string()),
            Ok(())
        );
        assert_eq!(
            validate_given_name("a".to_string(), "example.com".to_string()),
            Ok(())
        );
        assert_eq!(
            validate_given_name("a-b".to_string(), "example.com".to_string()),
            Ok(())
        );
    }

    #[test]
    fn a_name_that_is_not_a_label_is_refused() {
        assert_eq!(
            validate_given_name("".to_string(), "example.com".to_string()),
            Err("\"\" is not a valid DNS label: empty DNS label".to_string())
        );
        assert_eq!(
            validate_given_name("not valid".to_string(), "example.com".to_string()),
            Err("\"not valid\" is not a valid DNS label: \"not valid\" is not a valid DNS label: contains invalid character ' '".to_string())
        );
        assert_eq!(
            validate_given_name("a".repeat(64), "example.com".to_string()),
            Err(format!(
                "\"{}\" is not a valid DNS label: \"{}\" is too long, max length is 63 bytes",
                "a".repeat(64),
                "a".repeat(64)
            ))
        );
        // A label of 63 bytes is still a label.
        assert_eq!(
            validate_given_name("a".repeat(63), "example.com".to_string()),
            Ok(())
        );
    }

    #[test]
    fn a_name_whose_fqdn_is_too_long_is_refused() {
        let name = "a".repeat(63);
        let domain = format!("{}.example.com", "b".repeat(200));
        assert_eq!(
            validate_given_name(name.clone(), domain.clone()),
            Err(format!(
                "creating valid FQDN ({name}.{domain}.): hostname too long, cannot accept more than 255 ASCII chars"
            ))
        );
    }

    #[test]
    fn a_secret_is_a_literal_or_a_file() {
        assert_eq!(
            resolve_secret("oidc.client_secret".to_string(), "hunter2".to_string())
                .expect("no error"),
            "hunter2"
        );
        assert_eq!(
            resolve_secret("oidc.client_secret".to_string(), String::new()).expect("no error"),
            ""
        );
        assert_eq!(
            resolve_secret(
                "oidc.client_secret".to_string(),
                format!("file:{}", testdata("secret.txt"))
            )
            .expect("no error"),
            "from-file"
        );
    }

    #[test]
    fn a_secret_file_that_is_missing_names_the_key() {
        let err = resolve_secret(
            "oidc.client_secret".to_string(),
            format!("file:{}", testdata("missing.txt")),
        )
        .expect_err("the file is not there");
        assert!(err.contains("oidc.client_secret: "), "{err}");
        assert!(err.contains("no such file or directory"), "{err}");
        assert!(
            err.contains("readable by the user running headscale"),
            "{err}"
        );
    }

    #[test]
    fn a_secret_file_that_is_empty_is_refused() {
        let err = resolve_secret(
            "oidc.client_secret".to_string(),
            format!("file:{}", testdata("empty.txt")),
        )
        .expect_err("the file is empty");
        assert!(err.contains("file is empty"), "{err}");
        assert!(
            err.contains("readable by the user running headscale"),
            "{err}"
        );
    }

    #[test]
    fn a_variable_in_a_secret_path_is_expanded() {
        // The path of the environment variable is filled in, so the file is read.
        let home = std::env::var("HOME").unwrap_or_default();
        if !home.is_empty() {
            let err = resolve_secret(
                "oidc.client_secret".to_string(),
                "file:${HOME}/headscale-no-such-secret".to_string(),
            )
            .expect_err("the file is not there");
            assert!(err.contains(&home), "{err} does not hold the expanded path");
        }
    }

    #[test]
    fn a_variable_is_expanded_the_way_go_expands_it() {
        // A variable that is not set expands to nothing.
        assert_eq!(expand_env("${HEADSCALE_TYPES_RS_UNSET}"), "");
        assert_eq!(expand_env("a${HEADSCALE_TYPES_RS_UNSET}b"), "ab");
        // A name that is not closed is eaten, the '$' and the brace with it.
        assert_eq!(expand_env("${UNCLOSED"), "UNCLOSED");
        assert_eq!(expand_env("${}"), "");
        assert_eq!(expand_env("100$"), "100$");
        assert_eq!(expand_env("$ x"), "$ x");
        // The shell's own variables are looked up in the environment too, and hold their name
        // only when the environment has them.
        assert_eq!(expand_env("$?$#"), "");
        if let Ok(home) = std::env::var("HOME") {
            assert_eq!(expand_env("$HOME"), home);
            assert_eq!(expand_env("x${HOME}y"), format!("x{home}y"));
        }
    }

    #[test]
    fn the_space_at_the_ends_of_a_secret_is_trimmed() {
        assert_eq!(go_trim_space(b"  from-file\n"), b"from-file");
        assert_eq!(go_trim_space(b" \n\t"), b"");
        assert_eq!(go_trim_space(b"a b"), b"a b");
        // The other spaces Go trims are trimmed too.
        assert_eq!(go_trim_space("\u{a0}a\u{2028}".as_bytes()), b"a");
    }

    #[test]
    fn a_text_without_a_control_character_is_refused_nothing() {
        for text in ["", "Alice A.", "Åse Ødegård", "Ελένη", "Ирина"] {
            assert_eq!(validate_user_text(text.to_string()), Ok(()), "{text}");
        }
    }

    #[test]
    fn a_text_with_a_control_character_is_refused() {
        for text in [
            "a\u{0}b",
            "\u{1b}]0;pwn\u{7}",
            "a\nb",
            "a\u{7f}b",
            "a\u{85}b",
            "evil\u{202e}gnp.exe",
            "a\u{202a}b",
            "a\u{2066}b",
            "a\u{2069}b",
        ] {
            assert_eq!(
                validate_user_text(text.to_string()),
                Err(ERR_USER_TEXT_INVALID.to_string()),
                "{text:?}"
            );
        }
    }

    #[test]
    fn an_email_is_one_bare_address() {
        for email in ["", "dave@example.com", "a.b+c@sub.example.org"] {
            assert_eq!(validate_email(email.to_string()), Ok(()), "{email}");
        }
    }

    #[test]
    fn an_email_with_anything_around_it_is_refused() {
        for email in [
            "dave",
            "@example.com",
            "Dave <dave@example.com>",
            "dave@example.com (work)",
            " dave@example.com",
            "a@b@c",
            "dave@example.com ",
        ] {
            assert_eq!(
                validate_email(email.to_string()),
                Err(ERR_USER_EMAIL_INVALID.to_string()),
                "{email}"
            );
        }
    }

    #[test]
    fn a_picture_url_is_an_absolute_http_url() {
        for raw in [
            "",
            "https://example.com/a.png",
            "http://example.com:8080/a?b=c",
            "HTTPS://example.com/a.png",
            "http://192.0.2.1/a.png",
            "http://[2001:db8::1]/a.png",
        ] {
            assert_eq!(validate_profile_pic_url(raw.to_string()), Ok(()), "{raw}");
        }
    }

    #[test]
    fn a_picture_url_that_is_not_one_is_refused() {
        for raw in [
            "javascript:alert(1)",
            "/a.png",
            "a.png",
            "//example.com/a.png",
            "ftp://example.com/a.png",
            "data:image/png;base64,AAAA",
            "https://",
            "https:///a.png",
            "https://exa\nmple.com/",
            "https://user:pass@example.com/a.png",
            "https://user@example.com/a.png",
            "https://:443/a.png",
        ] {
            assert_eq!(
                validate_profile_pic_url(raw.to_string()),
                Err(ERR_USER_PROFILE_PIC_URL_INVALID.to_string()),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn an_identifier_is_cleaned_of_its_empty_segments() {
        // The table of `hscontrol/types/users_test.go`.
        for (identifier, want) in [
            ("", ""),
            ("oidc/sub", "oidc/sub"),
            ("oidc//sub", "oidc/sub"),
            ("oidc/sub/", "oidc/sub"),
            ("oidc//sub///id//", "oidc/sub/id"),
            ("http://example.com/path", "http://example.com/path"),
            (
                "http://example.com//path///resource",
                "http://example.com/path/resource",
            ),
            ("https://example.com///path//", "https://example.com/path"),
            (
                "https://login.microsoftonline.com//v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
                "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
            ),
            (
                "ftp://example.com//resource//",
                "ftp://example.com/resource",
            ),
            ("///", ""),
            ("/path//to///resource", "path/to/resource"),
            (
                "ldap://example.org//path//to//resource",
                "ldap://example.org/path/to/resource",
            ),
        ] {
            assert_eq!(
                clean_identifier(identifier.to_string()).expect("no error"),
                want,
                "{identifier}"
            );
        }
    }

    #[test]
    fn an_identifier_loses_its_whitespace() {
        assert_eq!(
            clean_identifier("  padded  ".to_string()).expect("no error"),
            "padded"
        );
        assert_eq!(
            clean_identifier("oidc / sub ".to_string()).expect("no error"),
            "oidc/sub"
        );
    }

    #[test]
    fn an_identifier_that_is_a_url_keeps_its_scheme_in_lower_case() {
        assert_eq!(
            clean_identifier("HTTP://example.com/path".to_string()).expect("no error"),
            "http://example.com/path"
        );
        // A scheme with a rootless path is opaque and stays as it is.
        assert_eq!(
            clean_identifier("a:b:c".to_string()).expect("no error"),
            "a:b:c"
        );
    }

    #[test]
    fn a_url_is_parsed_the_way_go_parses_it() {
        let url = parse_url_full("https://user:pass@example.com:8080/a/b?c=d#e").expect("a URL");
        assert_eq!(url.scheme, "https");
        assert_eq!(url.host, "example.com:8080");
        assert_eq!(url.path, "/a/b");
        assert_eq!(url.raw_query, "c=d");
        assert_eq!(url.fragment, "e");
        assert_eq!(url.hostname(), "example.com");
        assert!(url.user.is_some());
    }

    #[test]
    fn a_url_is_written_the_way_go_writes_it() {
        for (raw, want) in [
            ("https://example.com/a.png", "https://example.com/a.png"),
            (
                "http://example.com:8080/a?b=c",
                "http://example.com:8080/a?b=c",
            ),
            ("HTTPS://example.com/a.png", "https://example.com/a.png"),
            ("http://192.0.2.1/a.png", "http://192.0.2.1/a.png"),
            ("http://[2001:db8::1]/a.png", "http://[2001:db8::1]/a.png"),
            ("https://example.com/a%20b", "https://example.com/a%20b"),
        ] {
            let url = parse_url_full(raw).expect("a URL");
            assert_eq!(url.to_url_string(), want, "{raw}");
        }
    }

    #[test]
    fn a_url_with_a_control_character_is_refused() {
        assert!(parse_url_full("https://exa\nmple.com/").is_err());
        assert!(parse_url_full("https://exa\tmple.com/").is_err());
    }

    #[test]
    fn the_addresses_of_a_mail_are_the_ones_go_accepts() {
        for email in [
            "dave@example.com",
            "a.b+c@sub.example.org",
            "user@[192.168.1.1]",
            "üser@example.com",
        ] {
            assert_eq!(validate_email(email.to_string()), Ok(()), "{email}");
        }
    }
}
