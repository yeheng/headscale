//! The Rust port of `hscontrol/util/`.
//!
//! Four exports cross the bridge: `ValidateUsername` (`dns.go`), `AbsolutePath` and `EnsureDir`
//! (`file.go`) and `TailscaleVersionNewerOrEqual` (`util.go`). The rest of the package stays in Go
//! because it takes pointers, generics or types from other packages, or draws randomness (the
//! crate's README lists each one and why).
//!
//! Three of the five are defined by a library table rather than by the lines around them, so the
//! port carries the same rules: Unicode categories for the username check, `filepath.Clean` for
//! `AbsolutePath`, and `os.MkdirAll` with its `*fs.PathError` text for `EnsureDir`. The errors
//! come back as the sentinel texts the package declares, which the Go wrapper turns back into the
//! sentinel itself or into an error that wraps it.
//!
//! `GenerateRegistrationKey` stays in Go for this unit: it draws from the system CSPRNG, as
//! `crypto/rand` does, so every call answers a different key and no recorded case can pin its
//! value, and its signature returns an error it never returns. `generate_registration_key` below
//! is the Rust the app will use; its tests pin the shape and the entropy, not a recorded value.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fs;
use std::io::{self, Read};

/// `ErrUsernameTooShort` (`hscontrol/util/dns.go:20`).
const ERR_USERNAME_TOO_SHORT: &str = "username must be at least 2 characters long";
/// `ErrUsernameMustStartLetter` (`hscontrol/util/dns.go:21`).
const ERR_USERNAME_MUST_START_LETTER: &str = "username must start with a letter";
/// `ErrUsernameTooManyAt` (`hscontrol/util/dns.go:22`).
const ERR_USERNAME_TOO_MANY_AT: &str = "username cannot contain more than one '@'";
/// `ErrUsernameInvalidChar` (`hscontrol/util/dns.go:23`).
const ERR_USERNAME_INVALID_CHAR: &str = "username contains invalid character";
/// `ErrDirectoryPermission` (`hscontrol/util/file.go:29`).
const ERR_DIRECTORY_PERMISSION: &str = "creating directory failed with permission error";

/// `PermissionFallback` (`hscontrol/util/file.go:25`).
const PERMISSION_FALLBACK: u32 = 0o700;

/// `registerKeyPrefix` (`hscontrol/util/util.go:283`).
const REGISTER_KEY_PREFIX: &str = "hskey-reg-";
/// `registerKeyLength` (`hscontrol/util/util.go:284`).
const REGISTER_KEY_LENGTH: usize = 64;

/// The ranges of `unicode.IsLetter` (general category L), as Go 1.27's tables hold them
/// (Unicode 17.0.0). Sorted and disjoint; `letters_and_digits_are_sorted_and_disjoint` proves it.
const LETTERS: &[(u32, u32)] = &[
    (0x0041, 0x005A),
    (0x0061, 0x007A),
    (0x00AA, 0x00AA),
    (0x00B5, 0x00B5),
    (0x00BA, 0x00BA),
    (0x00C0, 0x00D6),
    (0x00D8, 0x00F6),
    (0x00F8, 0x02C1),
    (0x02C6, 0x02D1),
    (0x02E0, 0x02E4),
    (0x02EC, 0x02EC),
    (0x02EE, 0x02EE),
    (0x0370, 0x0374),
    (0x0376, 0x0377),
    (0x037A, 0x037D),
    (0x037F, 0x037F),
    (0x0386, 0x0386),
    (0x0388, 0x038A),
    (0x038C, 0x038C),
    (0x038E, 0x03A1),
    (0x03A3, 0x03F5),
    (0x03F7, 0x0481),
    (0x048A, 0x052F),
    (0x0531, 0x0556),
    (0x0559, 0x0559),
    (0x0560, 0x0588),
    (0x05D0, 0x05EA),
    (0x05EF, 0x05F2),
    (0x0620, 0x064A),
    (0x066E, 0x066F),
    (0x0671, 0x06D3),
    (0x06D5, 0x06D5),
    (0x06E5, 0x06E6),
    (0x06EE, 0x06EF),
    (0x06FA, 0x06FC),
    (0x06FF, 0x06FF),
    (0x0710, 0x0710),
    (0x0712, 0x072F),
    (0x074D, 0x07A5),
    (0x07B1, 0x07B1),
    (0x07CA, 0x07EA),
    (0x07F4, 0x07F5),
    (0x07FA, 0x07FA),
    (0x0800, 0x0815),
    (0x081A, 0x081A),
    (0x0824, 0x0824),
    (0x0828, 0x0828),
    (0x0840, 0x0858),
    (0x0860, 0x086A),
    (0x0870, 0x0887),
    (0x0889, 0x088F),
    (0x08A0, 0x08C9),
    (0x0904, 0x0939),
    (0x093D, 0x093D),
    (0x0950, 0x0950),
    (0x0958, 0x0961),
    (0x0971, 0x0980),
    (0x0985, 0x098C),
    (0x098F, 0x0990),
    (0x0993, 0x09A8),
    (0x09AA, 0x09B0),
    (0x09B2, 0x09B2),
    (0x09B6, 0x09B9),
    (0x09BD, 0x09BD),
    (0x09CE, 0x09CE),
    (0x09DC, 0x09DD),
    (0x09DF, 0x09E1),
    (0x09F0, 0x09F1),
    (0x09FC, 0x09FC),
    (0x0A05, 0x0A0A),
    (0x0A0F, 0x0A10),
    (0x0A13, 0x0A28),
    (0x0A2A, 0x0A30),
    (0x0A32, 0x0A33),
    (0x0A35, 0x0A36),
    (0x0A38, 0x0A39),
    (0x0A59, 0x0A5C),
    (0x0A5E, 0x0A5E),
    (0x0A72, 0x0A74),
    (0x0A85, 0x0A8D),
    (0x0A8F, 0x0A91),
    (0x0A93, 0x0AA8),
    (0x0AAA, 0x0AB0),
    (0x0AB2, 0x0AB3),
    (0x0AB5, 0x0AB9),
    (0x0ABD, 0x0ABD),
    (0x0AD0, 0x0AD0),
    (0x0AE0, 0x0AE1),
    (0x0AF9, 0x0AF9),
    (0x0B05, 0x0B0C),
    (0x0B0F, 0x0B10),
    (0x0B13, 0x0B28),
    (0x0B2A, 0x0B30),
    (0x0B32, 0x0B33),
    (0x0B35, 0x0B39),
    (0x0B3D, 0x0B3D),
    (0x0B5C, 0x0B5D),
    (0x0B5F, 0x0B61),
    (0x0B71, 0x0B71),
    (0x0B83, 0x0B83),
    (0x0B85, 0x0B8A),
    (0x0B8E, 0x0B90),
    (0x0B92, 0x0B95),
    (0x0B99, 0x0B9A),
    (0x0B9C, 0x0B9C),
    (0x0B9E, 0x0B9F),
    (0x0BA3, 0x0BA4),
    (0x0BA8, 0x0BAA),
    (0x0BAE, 0x0BB9),
    (0x0BD0, 0x0BD0),
    (0x0C05, 0x0C0C),
    (0x0C0E, 0x0C10),
    (0x0C12, 0x0C28),
    (0x0C2A, 0x0C39),
    (0x0C3D, 0x0C3D),
    (0x0C58, 0x0C5A),
    (0x0C5C, 0x0C5D),
    (0x0C60, 0x0C61),
    (0x0C80, 0x0C80),
    (0x0C85, 0x0C8C),
    (0x0C8E, 0x0C90),
    (0x0C92, 0x0CA8),
    (0x0CAA, 0x0CB3),
    (0x0CB5, 0x0CB9),
    (0x0CBD, 0x0CBD),
    (0x0CDC, 0x0CDE),
    (0x0CE0, 0x0CE1),
    (0x0CF1, 0x0CF2),
    (0x0D04, 0x0D0C),
    (0x0D0E, 0x0D10),
    (0x0D12, 0x0D3A),
    (0x0D3D, 0x0D3D),
    (0x0D4E, 0x0D4E),
    (0x0D54, 0x0D56),
    (0x0D5F, 0x0D61),
    (0x0D7A, 0x0D7F),
    (0x0D85, 0x0D96),
    (0x0D9A, 0x0DB1),
    (0x0DB3, 0x0DBB),
    (0x0DBD, 0x0DBD),
    (0x0DC0, 0x0DC6),
    (0x0E01, 0x0E30),
    (0x0E32, 0x0E33),
    (0x0E40, 0x0E46),
    (0x0E81, 0x0E82),
    (0x0E84, 0x0E84),
    (0x0E86, 0x0E8A),
    (0x0E8C, 0x0EA3),
    (0x0EA5, 0x0EA5),
    (0x0EA7, 0x0EB0),
    (0x0EB2, 0x0EB3),
    (0x0EBD, 0x0EBD),
    (0x0EC0, 0x0EC4),
    (0x0EC6, 0x0EC6),
    (0x0EDC, 0x0EDF),
    (0x0F00, 0x0F00),
    (0x0F40, 0x0F47),
    (0x0F49, 0x0F6C),
    (0x0F88, 0x0F8C),
    (0x1000, 0x102A),
    (0x103F, 0x103F),
    (0x1050, 0x1055),
    (0x105A, 0x105D),
    (0x1061, 0x1061),
    (0x1065, 0x1066),
    (0x106E, 0x1070),
    (0x1075, 0x1081),
    (0x108E, 0x108E),
    (0x10A0, 0x10C5),
    (0x10C7, 0x10C7),
    (0x10CD, 0x10CD),
    (0x10D0, 0x10FA),
    (0x10FC, 0x1248),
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
    (0x1380, 0x138F),
    (0x13A0, 0x13F5),
    (0x13F8, 0x13FD),
    (0x1401, 0x166C),
    (0x166F, 0x167F),
    (0x1681, 0x169A),
    (0x16A0, 0x16EA),
    (0x16F1, 0x16F8),
    (0x1700, 0x1711),
    (0x171F, 0x1731),
    (0x1740, 0x1751),
    (0x1760, 0x176C),
    (0x176E, 0x1770),
    (0x1780, 0x17B3),
    (0x17D7, 0x17D7),
    (0x17DC, 0x17DC),
    (0x1820, 0x1878),
    (0x1880, 0x1884),
    (0x1887, 0x18A8),
    (0x18AA, 0x18AA),
    (0x18B0, 0x18F5),
    (0x1900, 0x191E),
    (0x1950, 0x196D),
    (0x1970, 0x1974),
    (0x1980, 0x19AB),
    (0x19B0, 0x19C9),
    (0x1A00, 0x1A16),
    (0x1A20, 0x1A54),
    (0x1AA7, 0x1AA7),
    (0x1B05, 0x1B33),
    (0x1B45, 0x1B4C),
    (0x1B83, 0x1BA0),
    (0x1BAE, 0x1BAF),
    (0x1BBA, 0x1BE5),
    (0x1C00, 0x1C23),
    (0x1C4D, 0x1C4F),
    (0x1C5A, 0x1C7D),
    (0x1C80, 0x1C8A),
    (0x1C90, 0x1CBA),
    (0x1CBD, 0x1CBF),
    (0x1CE9, 0x1CEC),
    (0x1CEE, 0x1CF3),
    (0x1CF5, 0x1CF6),
    (0x1CFA, 0x1CFA),
    (0x1D00, 0x1DBF),
    (0x1E00, 0x1F15),
    (0x1F18, 0x1F1D),
    (0x1F20, 0x1F45),
    (0x1F48, 0x1F4D),
    (0x1F50, 0x1F57),
    (0x1F59, 0x1F59),
    (0x1F5B, 0x1F5B),
    (0x1F5D, 0x1F5D),
    (0x1F5F, 0x1F7D),
    (0x1F80, 0x1FB4),
    (0x1FB6, 0x1FBC),
    (0x1FBE, 0x1FBE),
    (0x1FC2, 0x1FC4),
    (0x1FC6, 0x1FCC),
    (0x1FD0, 0x1FD3),
    (0x1FD6, 0x1FDB),
    (0x1FE0, 0x1FEC),
    (0x1FF2, 0x1FF4),
    (0x1FF6, 0x1FFC),
    (0x2071, 0x2071),
    (0x207F, 0x207F),
    (0x2090, 0x209C),
    (0x2102, 0x2102),
    (0x2107, 0x2107),
    (0x210A, 0x2113),
    (0x2115, 0x2115),
    (0x2119, 0x211D),
    (0x2124, 0x2124),
    (0x2126, 0x2126),
    (0x2128, 0x2128),
    (0x212A, 0x212D),
    (0x212F, 0x2139),
    (0x213C, 0x213F),
    (0x2145, 0x2149),
    (0x214E, 0x214E),
    (0x2183, 0x2184),
    (0x2C00, 0x2CE4),
    (0x2CEB, 0x2CEE),
    (0x2CF2, 0x2CF3),
    (0x2D00, 0x2D25),
    (0x2D27, 0x2D27),
    (0x2D2D, 0x2D2D),
    (0x2D30, 0x2D67),
    (0x2D6F, 0x2D6F),
    (0x2D80, 0x2D96),
    (0x2DA0, 0x2DA6),
    (0x2DA8, 0x2DAE),
    (0x2DB0, 0x2DB6),
    (0x2DB8, 0x2DBE),
    (0x2DC0, 0x2DC6),
    (0x2DC8, 0x2DCE),
    (0x2DD0, 0x2DD6),
    (0x2DD8, 0x2DDE),
    (0x2E2F, 0x2E2F),
    (0x3005, 0x3006),
    (0x3031, 0x3035),
    (0x303B, 0x303C),
    (0x3041, 0x3096),
    (0x309D, 0x309F),
    (0x30A1, 0x30FA),
    (0x30FC, 0x30FF),
    (0x3105, 0x312F),
    (0x3131, 0x318E),
    (0x31A0, 0x31BF),
    (0x31F0, 0x31FF),
    (0x3400, 0x4DBF),
    (0x4E00, 0xA48C),
    (0xA4D0, 0xA4FD),
    (0xA500, 0xA60C),
    (0xA610, 0xA61F),
    (0xA62A, 0xA62B),
    (0xA640, 0xA66E),
    (0xA67F, 0xA69D),
    (0xA6A0, 0xA6E5),
    (0xA717, 0xA71F),
    (0xA722, 0xA788),
    (0xA78B, 0xA7DC),
    (0xA7F1, 0xA801),
    (0xA803, 0xA805),
    (0xA807, 0xA80A),
    (0xA80C, 0xA822),
    (0xA840, 0xA873),
    (0xA882, 0xA8B3),
    (0xA8F2, 0xA8F7),
    (0xA8FB, 0xA8FB),
    (0xA8FD, 0xA8FE),
    (0xA90A, 0xA925),
    (0xA930, 0xA946),
    (0xA960, 0xA97C),
    (0xA984, 0xA9B2),
    (0xA9CF, 0xA9CF),
    (0xA9E0, 0xA9E4),
    (0xA9E6, 0xA9EF),
    (0xA9FA, 0xA9FE),
    (0xAA00, 0xAA28),
    (0xAA40, 0xAA42),
    (0xAA44, 0xAA4B),
    (0xAA60, 0xAA76),
    (0xAA7A, 0xAA7A),
    (0xAA7E, 0xAAAF),
    (0xAAB1, 0xAAB1),
    (0xAAB5, 0xAAB6),
    (0xAAB9, 0xAABD),
    (0xAAC0, 0xAAC0),
    (0xAAC2, 0xAAC2),
    (0xAADB, 0xAADD),
    (0xAAE0, 0xAAEA),
    (0xAAF2, 0xAAF4),
    (0xAB01, 0xAB06),
    (0xAB09, 0xAB0E),
    (0xAB11, 0xAB16),
    (0xAB20, 0xAB26),
    (0xAB28, 0xAB2E),
    (0xAB30, 0xAB5A),
    (0xAB5C, 0xAB69),
    (0xAB70, 0xABE2),
    (0xAC00, 0xD7A3),
    (0xD7B0, 0xD7C6),
    (0xD7CB, 0xD7FB),
    (0xF900, 0xFA6D),
    (0xFA70, 0xFAD9),
    (0xFB00, 0xFB06),
    (0xFB13, 0xFB17),
    (0xFB1D, 0xFB1D),
    (0xFB1F, 0xFB28),
    (0xFB2A, 0xFB36),
    (0xFB38, 0xFB3C),
    (0xFB3E, 0xFB3E),
    (0xFB40, 0xFB41),
    (0xFB43, 0xFB44),
    (0xFB46, 0xFBB1),
    (0xFBD3, 0xFD3D),
    (0xFD50, 0xFD8F),
    (0xFD92, 0xFDC7),
    (0xFDF0, 0xFDFB),
    (0xFE70, 0xFE74),
    (0xFE76, 0xFEFC),
    (0xFF21, 0xFF3A),
    (0xFF41, 0xFF5A),
    (0xFF66, 0xFFBE),
    (0xFFC2, 0xFFC7),
    (0xFFCA, 0xFFCF),
    (0xFFD2, 0xFFD7),
    (0xFFDA, 0xFFDC),
    (0x10000, 0x1000B),
    (0x1000D, 0x10026),
    (0x10028, 0x1003A),
    (0x1003C, 0x1003D),
    (0x1003F, 0x1004D),
    (0x10050, 0x1005D),
    (0x10080, 0x100FA),
    (0x10280, 0x1029C),
    (0x102A0, 0x102D0),
    (0x10300, 0x1031F),
    (0x1032D, 0x10340),
    (0x10342, 0x10349),
    (0x10350, 0x10375),
    (0x10380, 0x1039D),
    (0x103A0, 0x103C3),
    (0x103C8, 0x103CF),
    (0x10400, 0x1049D),
    (0x104B0, 0x104D3),
    (0x104D8, 0x104FB),
    (0x10500, 0x10527),
    (0x10530, 0x10563),
    (0x10570, 0x1057A),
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
    (0x10860, 0x10876),
    (0x10880, 0x1089E),
    (0x108E0, 0x108F2),
    (0x108F4, 0x108F5),
    (0x10900, 0x10915),
    (0x10920, 0x10939),
    (0x10940, 0x10959),
    (0x10980, 0x109B7),
    (0x109BE, 0x109BF),
    (0x10A00, 0x10A00),
    (0x10A10, 0x10A13),
    (0x10A15, 0x10A17),
    (0x10A19, 0x10A35),
    (0x10A60, 0x10A7C),
    (0x10A80, 0x10A9C),
    (0x10AC0, 0x10AC7),
    (0x10AC9, 0x10AE4),
    (0x10B00, 0x10B35),
    (0x10B40, 0x10B55),
    (0x10B60, 0x10B72),
    (0x10B80, 0x10B91),
    (0x10C00, 0x10C48),
    (0x10C80, 0x10CB2),
    (0x10CC0, 0x10CF2),
    (0x10D00, 0x10D23),
    (0x10D4A, 0x10D65),
    (0x10D6F, 0x10D85),
    (0x10E80, 0x10EA9),
    (0x10EB0, 0x10EB1),
    (0x10EC2, 0x10EC7),
    (0x10F00, 0x10F1C),
    (0x10F27, 0x10F27),
    (0x10F30, 0x10F45),
    (0x10F70, 0x10F81),
    (0x10FB0, 0x10FC4),
    (0x10FE0, 0x10FF6),
    (0x11003, 0x11037),
    (0x11071, 0x11072),
    (0x11075, 0x11075),
    (0x11083, 0x110AF),
    (0x110D0, 0x110E8),
    (0x11103, 0x11126),
    (0x11144, 0x11144),
    (0x11147, 0x11147),
    (0x11150, 0x11172),
    (0x11176, 0x11176),
    (0x11183, 0x111B2),
    (0x111C1, 0x111C4),
    (0x111DA, 0x111DA),
    (0x111DC, 0x111DC),
    (0x11200, 0x11211),
    (0x11213, 0x1122B),
    (0x1123F, 0x11240),
    (0x11280, 0x11286),
    (0x11288, 0x11288),
    (0x1128A, 0x1128D),
    (0x1128F, 0x1129D),
    (0x1129F, 0x112A8),
    (0x112B0, 0x112DE),
    (0x11305, 0x1130C),
    (0x1130F, 0x11310),
    (0x11313, 0x11328),
    (0x1132A, 0x11330),
    (0x11332, 0x11333),
    (0x11335, 0x11339),
    (0x1133D, 0x1133D),
    (0x11350, 0x11350),
    (0x1135D, 0x11361),
    (0x11380, 0x11389),
    (0x1138B, 0x1138B),
    (0x1138E, 0x1138E),
    (0x11390, 0x113B5),
    (0x113B7, 0x113B7),
    (0x113D1, 0x113D1),
    (0x113D3, 0x113D3),
    (0x11400, 0x11434),
    (0x11447, 0x1144A),
    (0x1145F, 0x11461),
    (0x11480, 0x114AF),
    (0x114C4, 0x114C5),
    (0x114C7, 0x114C7),
    (0x11580, 0x115AE),
    (0x115D8, 0x115DB),
    (0x11600, 0x1162F),
    (0x11644, 0x11644),
    (0x11680, 0x116AA),
    (0x116B8, 0x116B8),
    (0x11700, 0x1171A),
    (0x11740, 0x11746),
    (0x11800, 0x1182B),
    (0x118A0, 0x118DF),
    (0x118FF, 0x11906),
    (0x11909, 0x11909),
    (0x1190C, 0x11913),
    (0x11915, 0x11916),
    (0x11918, 0x1192F),
    (0x1193F, 0x1193F),
    (0x11941, 0x11941),
    (0x119A0, 0x119A7),
    (0x119AA, 0x119D0),
    (0x119E1, 0x119E1),
    (0x119E3, 0x119E3),
    (0x11A00, 0x11A00),
    (0x11A0B, 0x11A32),
    (0x11A3A, 0x11A3A),
    (0x11A50, 0x11A50),
    (0x11A5C, 0x11A89),
    (0x11A9D, 0x11A9D),
    (0x11AB0, 0x11AF8),
    (0x11BC0, 0x11BE0),
    (0x11C00, 0x11C08),
    (0x11C0A, 0x11C2E),
    (0x11C40, 0x11C40),
    (0x11C72, 0x11C8F),
    (0x11D00, 0x11D06),
    (0x11D08, 0x11D09),
    (0x11D0B, 0x11D30),
    (0x11D46, 0x11D46),
    (0x11D60, 0x11D65),
    (0x11D67, 0x11D68),
    (0x11D6A, 0x11D89),
    (0x11D98, 0x11D98),
    (0x11DB0, 0x11DDB),
    (0x11EE0, 0x11EF2),
    (0x11F02, 0x11F02),
    (0x11F04, 0x11F10),
    (0x11F12, 0x11F33),
    (0x11FB0, 0x11FB0),
    (0x12000, 0x12399),
    (0x12480, 0x12543),
    (0x12F90, 0x12FF0),
    (0x13000, 0x1342F),
    (0x13441, 0x13446),
    (0x13460, 0x143FA),
    (0x14400, 0x14646),
    (0x16100, 0x1611D),
    (0x16800, 0x16A38),
    (0x16A40, 0x16A5E),
    (0x16A70, 0x16ABE),
    (0x16AD0, 0x16AED),
    (0x16B00, 0x16B2F),
    (0x16B40, 0x16B43),
    (0x16B63, 0x16B77),
    (0x16B7D, 0x16B8F),
    (0x16D40, 0x16D6C),
    (0x16E40, 0x16E7F),
    (0x16EA0, 0x16EB8),
    (0x16EBB, 0x16ED3),
    (0x16F00, 0x16F4A),
    (0x16F50, 0x16F50),
    (0x16F93, 0x16F9F),
    (0x16FE0, 0x16FE1),
    (0x16FE3, 0x16FE3),
    (0x16FF2, 0x16FF3),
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
    (0x1D6A8, 0x1D6C0),
    (0x1D6C2, 0x1D6DA),
    (0x1D6DC, 0x1D6FA),
    (0x1D6FC, 0x1D714),
    (0x1D716, 0x1D734),
    (0x1D736, 0x1D74E),
    (0x1D750, 0x1D76E),
    (0x1D770, 0x1D788),
    (0x1D78A, 0x1D7A8),
    (0x1D7AA, 0x1D7C2),
    (0x1D7C4, 0x1D7CB),
    (0x1DF00, 0x1DF1E),
    (0x1DF25, 0x1DF2A),
    (0x1E030, 0x1E06D),
    (0x1E100, 0x1E12C),
    (0x1E137, 0x1E13D),
    (0x1E14E, 0x1E14E),
    (0x1E290, 0x1E2AD),
    (0x1E2C0, 0x1E2EB),
    (0x1E4D0, 0x1E4EB),
    (0x1E5D0, 0x1E5ED),
    (0x1E5F0, 0x1E5F0),
    (0x1E6C0, 0x1E6DE),
    (0x1E6E0, 0x1E6E2),
    (0x1E6E4, 0x1E6E5),
    (0x1E6E7, 0x1E6ED),
    (0x1E6F0, 0x1E6F4),
    (0x1E6FE, 0x1E6FF),
    (0x1E7E0, 0x1E7E6),
    (0x1E7E8, 0x1E7EB),
    (0x1E7ED, 0x1E7EE),
    (0x1E7F0, 0x1E7FE),
    (0x1E800, 0x1E8C4),
    (0x1E900, 0x1E943),
    (0x1E94B, 0x1E94B),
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
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2B81D),
    (0x2B820, 0x2CEAD),
    (0x2CEB0, 0x2EBE0),
    (0x2EBF0, 0x2EE5D),
    (0x2F800, 0x2FA1D),
    (0x30000, 0x3134A),
    (0x31350, 0x33479),
];
/// The ranges of `unicode.IsDigit` (general category Nd), from the same tables.
const DIGITS: &[(u32, u32)] = &[
    (0x0030, 0x0039),
    (0x0660, 0x0669),
    (0x06F0, 0x06F9),
    (0x07C0, 0x07C9),
    (0x0966, 0x096F),
    (0x09E6, 0x09EF),
    (0x0A66, 0x0A6F),
    (0x0AE6, 0x0AEF),
    (0x0B66, 0x0B6F),
    (0x0BE6, 0x0BEF),
    (0x0C66, 0x0C6F),
    (0x0CE6, 0x0CEF),
    (0x0D66, 0x0D6F),
    (0x0DE6, 0x0DEF),
    (0x0E50, 0x0E59),
    (0x0ED0, 0x0ED9),
    (0x0F20, 0x0F29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x17E0, 0x17E9),
    (0x1810, 0x1819),
    (0x1946, 0x194F),
    (0x19D0, 0x19D9),
    (0x1A80, 0x1A89),
    (0x1A90, 0x1A99),
    (0x1B50, 0x1B59),
    (0x1BB0, 0x1BB9),
    (0x1C40, 0x1C49),
    (0x1C50, 0x1C59),
    (0xA620, 0xA629),
    (0xA8D0, 0xA8D9),
    (0xA900, 0xA909),
    (0xA9D0, 0xA9D9),
    (0xA9F0, 0xA9F9),
    (0xAA50, 0xAA59),
    (0xABF0, 0xABF9),
    (0xFF10, 0xFF19),
    (0x104A0, 0x104A9),
    (0x10D30, 0x10D39),
    (0x10D40, 0x10D49),
    (0x11066, 0x1106F),
    (0x110F0, 0x110F9),
    (0x11136, 0x1113F),
    (0x111D0, 0x111D9),
    (0x112F0, 0x112F9),
    (0x11450, 0x11459),
    (0x114D0, 0x114D9),
    (0x11650, 0x11659),
    (0x116C0, 0x116C9),
    (0x116D0, 0x116E3),
    (0x11730, 0x11739),
    (0x118E0, 0x118E9),
    (0x11950, 0x11959),
    (0x11BF0, 0x11BF9),
    (0x11C50, 0x11C59),
    (0x11D50, 0x11D59),
    (0x11DA0, 0x11DA9),
    (0x11DE0, 0x11DE9),
    (0x11F50, 0x11F59),
    (0x16130, 0x16139),
    (0x16A60, 0x16A69),
    (0x16AC0, 0x16AC9),
    (0x16B50, 0x16B59),
    (0x16D70, 0x16D79),
    (0x1CCF0, 0x1CCF9),
    (0x1D7CE, 0x1D7FF),
    (0x1E140, 0x1E149),
    (0x1E2F0, 0x1E2F9),
    (0x1E4F0, 0x1E4F9),
    (0x1E5F1, 0x1E5FA),
    (0x1E950, 0x1E959),
    (0x1FBF0, 0x1FBF9),
];

/// Whether `c` lies in one of `table`'s ranges, which are sorted and disjoint.
fn in_ranges(table: &[(u32, u32)], c: char) -> bool {
    let code = c as u32;
    let after = table.partition_point(|&(first, _)| first <= code);
    after > 0 && code <= table[after - 1].1
}

/// `unicode.IsLetter`: the general category L.
fn is_letter(c: char) -> bool {
    in_ranges(LETTERS, c)
}

/// `unicode.IsDigit`: the general category Nd.
fn is_digit(c: char) -> bool {
    in_ranges(DIGITS, c)
}

/// Port of `ValidateUsername` (`hscontrol/util/dns.go:31`).
///
/// The length test is `utf8.DecodeRuneInString`'s width against the string's length in bytes, so
/// it counts runes, not bytes: one rune of any width is too short.
pub fn validate_username(username: String) -> Result<(), String> {
    let first = username.chars().next();
    let width = first.map_or(0, char::len_utf8);
    if width == username.len() {
        return Err(ERR_USERNAME_TOO_SHORT.to_string());
    }

    if !first.is_some_and(is_letter) {
        return Err(ERR_USERNAME_MUST_START_LETTER.to_string());
    }

    let mut at_count = 0usize;
    for c in username.chars() {
        if is_letter(c) || is_digit(c) || matches!(c, '-' | '.' | '_') {
            continue;
        }
        if c == '@' {
            at_count += 1;
            if at_count > 1 {
                return Err(ERR_USERNAME_TOO_MANY_AT.to_string());
            }
            continue;
        }
        return Err(format!("{ERR_USERNAME_INVALID_CHAR}: '{c}'"));
    }

    Ok(())
}

/// `filepath.IsAbs` on the systems headscale ships on (ADR-006): a path that starts with the
/// separator. Go's Windows rule, which also accepts a volume name, is not ported.
fn is_abs(path: &str) -> bool {
    path.starts_with('/')
}

/// `filepath.Join` for two elements: the elements from the first non-empty one, joined with a
/// separator and cleaned; nothing at all when both are empty.
fn go_join(left: &str, right: &str) -> String {
    let joined = match (left.is_empty(), right.is_empty()) {
        (true, true) => return String::new(),
        (true, false) => right.to_string(),
        (false, true) => left.to_string(),
        (false, false) => format!("{left}/{right}"),
    };
    go_clean(&joined)
}

/// Writes `byte` at `w` in `buf` and moves `w` on: a `..` may have moved `w` back over bytes
/// `buf` still holds.
fn append(buf: &mut Vec<u8>, w: &mut usize, byte: u8) {
    if *w == buf.len() {
        buf.push(byte);
    } else {
        buf[*w] = byte;
    }
    *w += 1;
}

/// `filepath.Clean` on a system whose only separator is `/`: `.` elements dropped, `..` elements
/// removed against the element before them (or kept when there is none and the path is relative),
/// empty elements and a trailing separator dropped, and an empty result spelled `.`.
fn go_clean(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }

    let bytes = path.as_bytes();
    let n = bytes.len();
    let rooted = bytes[0] == b'/';

    // `buf` holds what has been written and `w` how much of it is still the answer, because a
    // `..` moves `w` back over the element it removes.
    let mut buf: Vec<u8> = Vec::with_capacity(n);
    let mut w = 0usize;
    // The next byte of `path` to read.
    let mut r = 0usize;
    // Where a `..` must stop: the leading separator of a rooted path, or the last `..` kept.
    let mut dotdot = 0usize;
    if rooted {
        append(&mut buf, &mut w, b'/');
        r = 1;
        dotdot = 1;
    }

    while r < n {
        if bytes[r] == b'/' {
            // An empty element.
            r += 1;
        } else if bytes[r] == b'.' && (r + 1 == n || bytes[r + 1] == b'/') {
            // A `.` element.
            r += 1;
        } else if bytes[r] == b'.'
            && bytes.get(r + 1) == Some(&b'.')
            && (r + 2 == n || bytes.get(r + 2) == Some(&b'/'))
        {
            // A `..` element: back to the separator before the element it removes, which stays
            // out of the answer.
            r += 2;
            if w > dotdot {
                w -= 1;
                while w > dotdot && buf.get(w).copied() != Some(b'/') {
                    w -= 1;
                }
            } else if !rooted {
                if w > 0 {
                    append(&mut buf, &mut w, b'/');
                }
                append(&mut buf, &mut w, b'.');
                append(&mut buf, &mut w, b'.');
                dotdot = w;
            }
        } else {
            // A real element, with the separator it needs.
            if (rooted && w != 1) || (!rooted && w != 0) {
                append(&mut buf, &mut w, b'/');
            }
            while r < n && bytes[r] != b'/' {
                append(&mut buf, &mut w, bytes[r]);
                r += 1;
            }
        }
    }

    if w == 0 {
        append(&mut buf, &mut w, b'.');
    }

    // Every byte comes from `path` and every cut is at a separator, so this is UTF-8.
    String::from_utf8_lossy(&buf[..w]).into_owned()
}

/// Port of `AbsolutePath` (`hscontrol/util/file.go:106`).
pub fn absolute_path(config_dir: String, path: String) -> Result<String, String> {
    if !path.is_empty() && !config_dir.is_empty() && !is_abs(&path) {
        return Ok(go_join(&config_dir, &path));
    }

    Ok(path)
}

/// A Go `*fs.PathError`, as the port reports it: `op path: errno text`.
struct GoPathError {
    op: &'static str,
    path: String,
    /// What `syscall.Errno.Error()` says for the error.
    reason: String,
    /// Whether `errors.Is(err, os.ErrPermission)` holds for it.
    permission: bool,
}

impl GoPathError {
    fn from_io(op: &'static str, path: &str, err: &io::Error) -> Self {
        Self {
            op,
            path: path.to_string(),
            reason: errno_text(err),
            permission: err.kind() == io::ErrorKind::PermissionDenied,
        }
    }

    /// The text `(*fs.PathError).Error()` builds.
    fn text(&self) -> String {
        format!("{} {}: {}", self.op, self.path, self.reason)
    }
}

/// `syscall.Errno.Error()` for an OS error: the C library's message with its first letter
/// lowered, which is how Go's generated tables spell it, and `errno N` for a code they do not
/// list. The acronyms some messages start with (`RPC struct is bad`) stay as they are.
fn errno_text(err: &io::Error) -> String {
    let Some(code) = err.raw_os_error() else {
        return err.to_string();
    };

    let shown = io::Error::from_raw_os_error(code).to_string();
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

/// `os.Mkdir` for one directory, with `mode` as its permission bits.
#[cfg(unix)]
fn mkdir(path: &str, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    let mut builder = fs::DirBuilder::new();
    builder.recursive(false).mode(mode);
    builder.create(path)
}

/// `os.Mkdir` for one directory; the permission bits do not exist outside unix.
#[cfg(not(unix))]
fn mkdir(path: &str, _mode: u32) -> io::Result<()> {
    fs::create_dir(path)
}

/// `os.MkdirAll` (`os/path.go`): a path that is already a directory is left alone, a path that
/// is something else is `ENOTDIR`, and otherwise the parent is made first and the path after it.
fn go_mkdir_all(path: &str, mode: u32) -> Result<(), GoPathError> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(GoPathError {
                op: "mkdir",
                path: path.to_string(),
                reason: "not a directory".to_string(),
                permission: false,
            });
        }
        Err(_) => {}
    }

    // The parent: everything before the last separator, with trailing separators skipped. A path
    // with no separator in it has none.
    let bytes = path.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    while end > 0 && bytes[end - 1] != b'/' {
        end -= 1;
    }
    let parent = path.get(..end.saturating_sub(1)).unwrap_or_default();
    if !parent.is_empty() {
        go_mkdir_all(parent, mode)?;
    }

    match mkdir(path, mode) {
        Ok(()) => Ok(()),
        Err(err) => {
            // `foo/.` and the like: the directory may be there after all.
            if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()) {
                return Ok(());
            }
            Err(GoPathError::from_io("mkdir", path, &err))
        }
    }
}

/// Port of `EnsureDir` (`hscontrol/util/file.go:126`).
///
/// Only "no such file or directory" from `os.Stat` leads to a `MkdirAll`: a path that exists, or
/// one whose stat fails for any other reason, is left exactly as it is.
pub fn ensure_dir(dir: String) -> Result<(), String> {
    match fs::metadata(&dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        _ => return Ok(()),
    }

    match go_mkdir_all(&dir, PERMISSION_FALLBACK) {
        Ok(()) => Ok(()),
        Err(err) if err.permission => Err(format!("{ERR_DIRECTORY_PERMISSION}: {dir}")),
        Err(err) => Err(format!("creating directory {dir}: {}", err.text())),
    }
}

/// `tailscale.com/util/cmpver.Compare`: alternating non-numeric and numeric fields, compared
/// lexicographically and numerically.
fn cmpver_compare(a: &str, b: &str) -> Ordering {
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
fn compare_digits(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');

    match a.len().cmp(&b.len()) {
        Ordering::Equal => a.cmp(b),
        other => other,
    }
}

/// Port of `TailscaleVersionNewerOrEqual` (`hscontrol/util/util.go:28`).
pub fn tailscale_version_newer_or_equal(minimum: String, to_check: String) -> Result<bool, String> {
    Ok(cmpver_compare(&minimum, &to_check) != Ordering::Greater
        || to_check == "unstable"
        || to_check == "head")
}

/// `crypto/rand.Read`: the system CSPRNG.
fn fill_random(buf: &mut [u8]) {
    // INFALLIBLE: `rands.HexString` throws away the error `crypto/rand.Read` returns, so a system
    // with no random device leaves the zero bytes it was given, and Go 1.24 and later never fail
    // here at all.
    if let Ok(mut file) = fs::File::open("/dev/urandom") {
        let _ = file.read_exact(buf);
    }
}

/// Port of `GenerateRegistrationKey` (`hscontrol/util/util.go:281`), not bridged.
///
/// A vanity key for correlating log lines, not a credential: 64 lowercase hex characters of
/// randomness behind the `hskey-reg-` prefix.
pub fn generate_registration_key() -> Result<String, String> {
    let mut bytes = [0u8; REGISTER_KEY_LENGTH / 2];
    fill_random(&mut bytes);

    let mut key = String::with_capacity(REGISTER_KEY_PREFIX.len() + REGISTER_KEY_LENGTH);
    key.push_str(REGISTER_KEY_PREFIX);
    for byte in bytes {
        let high = char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0');
        let low = char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0');
        key.push(high);
        key.push(low);
    }

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory under the system temp dir, removed first if an earlier run left it.
    fn temp_dir(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("util-rs-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("the system temp dir");
        dir.to_string_lossy().into_owned()
    }

    #[test]
    fn letters_and_digits_are_sorted_and_disjoint() {
        for table in [LETTERS, DIGITS] {
            for pair in table.windows(2) {
                assert!(pair[0].0 <= pair[0].1, "{pair:?} is not a range");
                assert!(
                    pair[0].1 < pair[1].0,
                    "{pair:?} overlaps or is out of order"
                );
            }
        }
    }

    #[test]
    fn the_categories_are_the_ones_go_uses() {
        // Nl and No are not letters and not digits, though `char::is_alphabetic` says yes for Nl.
        assert!(!is_letter('\u{2160}'));
        assert!(!is_letter('\u{00B2}'));
        assert!(!is_digit('\u{00B2}'));
        // Mn and Mc are not letters either.
        assert!(!is_letter('\u{0301}'));
        assert!(!is_letter('\u{093F}'));
        // Letters of every width, and decimal digits of every script.
        assert!(is_letter('a') && is_letter('Å') && is_letter('ש'));
        assert!(is_letter('李') && is_letter('\u{10400}') && is_letter('\u{1D400}'));
        assert!(is_digit('0') && is_digit('\u{0660}') && is_digit('\u{06F1}'));
        assert!(is_digit('\u{0967}') && is_digit('\u{1D7CE}'));
        assert!(!is_digit('\u{2160}'));
    }

    #[test]
    fn the_length_test_counts_runes_not_bytes() {
        assert_eq!(
            validate_username(String::new()),
            Err(ERR_USERNAME_TOO_SHORT.to_string())
        );
        assert_eq!(
            validate_username("a".to_string()),
            Err(ERR_USERNAME_TOO_SHORT.to_string())
        );
        // Two bytes, one rune.
        assert_eq!(
            validate_username("Å".to_string()),
            Err(ERR_USERNAME_TOO_SHORT.to_string())
        );
        // Four bytes, one rune.
        assert_eq!(
            validate_username("𐐀".to_string()),
            Err(ERR_USERNAME_TOO_SHORT.to_string())
        );
    }

    #[test]
    fn letters_of_any_script_make_a_name() {
        for name in [
            "ab",
            "øyvind",
            "אב",
            "𐐀𐐀",
            "李李",
            "aÅש李",
            "a𐐀",
            "straße",
            "İstanbul",
            "ΣΊΣΥΦΟΣ",
        ] {
            assert_eq!(validate_username(name.to_string()), Ok(()), "{name}");
        }
    }

    #[test]
    fn digits_and_the_punctuation_follow_the_initial() {
        for name in [
            "a1",
            "a-b.c_d",
            "a@b",
            "a٠",
            "a۱۲",
            "a१२३",
            "a𝟎𝟏",
            "trailing.",
            "a..b",
            "key_name-1",
        ] {
            assert_eq!(validate_username(name.to_string()), Ok(()), "{name}");
        }
    }

    #[test]
    fn only_a_letter_may_be_the_initial() {
        for name in [
            "0x",
            "٠x",
            "𝟎a",
            "  padded  ",
            ".leading",
            "-ab",
            "_ab",
            "@ab",
        ] {
            assert_eq!(
                validate_username(name.to_string()),
                Err(ERR_USERNAME_MUST_START_LETTER.to_string()),
                "{name}"
            );
        }
    }

    #[test]
    fn a_second_at_sign_is_refused() {
        assert_eq!(
            validate_username("a@b@c".to_string()),
            Err(ERR_USERNAME_TOO_MANY_AT.to_string())
        );
    }

    #[test]
    fn an_invalid_character_is_named() {
        assert_eq!(
            validate_username("a:b:c".to_string()),
            Err("username contains invalid character: ':'".to_string())
        );
        assert_eq!(
            validate_username("a😀b".to_string()),
            Err("username contains invalid character: '😀'".to_string())
        );
        // The combining mark of a decomposed letter is not a letter.
        assert_eq!(
            validate_username("e\u{301}".to_string()),
            Err("username contains invalid character: '\u{301}'".to_string())
        );
    }

    #[test]
    fn a_relative_path_is_resolved_against_the_config_dir() {
        let got = absolute_path("/etc/headscale".to_string(), "policy.hujson".to_string());
        assert_eq!(got, Ok("/etc/headscale/policy.hujson".to_string()));
        // The answer for a relative path under an absolute directory is absolute.
        assert!(got.expect("a path").starts_with('/'));

        assert_eq!(
            absolute_path("etc/headscale".to_string(), "./policy.hujson".to_string()),
            Ok("etc/headscale/policy.hujson".to_string())
        );
        assert_eq!(
            absolute_path(
                "/etc/headscale/".to_string(),
                "../headscale/policy.hujson".to_string()
            ),
            Ok("/etc/headscale/policy.hujson".to_string())
        );
        assert_eq!(
            absolute_path("/etc/headscale".to_string(), "derp/".to_string()),
            Ok("/etc/headscale/derp".to_string())
        );
    }

    #[test]
    fn an_absolute_or_empty_path_is_returned_as_it_is() {
        assert_eq!(
            absolute_path(
                "/etc/headscale".to_string(),
                "/var/lib/headscale/db.sqlite".to_string()
            ),
            Ok("/var/lib/headscale/db.sqlite".to_string())
        );
        assert_eq!(
            absolute_path(String::new(), "policy.hujson".to_string()),
            Ok("policy.hujson".to_string())
        );
        assert_eq!(
            absolute_path("/etc/headscale".to_string(), String::new()),
            Ok(String::new())
        );
        // A relative path is joined and cleaned even when it climbs out of the directory.
        assert_eq!(
            absolute_path("/etc/headscale".to_string(), "..".to_string()),
            Ok("/etc".to_string())
        );
    }

    #[test]
    fn clean_drops_dot_elements_and_resolves_dot_dot() {
        assert_eq!(go_clean(""), ".");
        assert_eq!(go_clean("."), ".");
        assert_eq!(go_clean("a/./b/../c"), "a/c");
        assert_eq!(go_clean("a//b"), "a/b");
        assert_eq!(go_clean("/a/b/"), "/a/b");
        assert_eq!(go_clean("/"), "/");
        assert_eq!(go_clean("/.."), "/");
        assert_eq!(go_clean("/../a"), "/a");
        assert_eq!(go_clean("a/../.."), "..");
        assert_eq!(go_clean("../../a"), "../../a");
        assert_eq!(go_clean("a/.."), ".");
        assert_eq!(go_clean("./a/."), "a");
        assert_eq!(go_clean("a/.../b"), "a/.../b");
        assert_eq!(go_clean("日本語/./x"), "日本語/x");
    }

    #[test]
    fn join_skips_empty_elements_and_cleans() {
        assert_eq!(
            go_join("/etc/headscale", "policy.hujson"),
            "/etc/headscale/policy.hujson"
        );
        assert_eq!(go_join("", "policy.hujson"), "policy.hujson");
        assert_eq!(go_join("/etc/headscale", ""), "/etc/headscale");
        assert_eq!(go_join("", ""), "");
    }

    #[test]
    fn ensure_dir_creates_the_directory() {
        let root = temp_dir("ensure-dir");
        let dir = format!("{root}/var/lib/headscale");

        assert_eq!(ensure_dir(dir.clone()), Ok(()));

        let meta = fs::metadata(&dir).expect("the directory the call made");
        assert!(meta.is_dir(), "{dir} is not a directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, PERMISSION_FALLBACK);
        }

        // A second call finds it there and does nothing.
        assert_eq!(ensure_dir(dir.clone()), Ok(()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_dir_leaves_what_is_already_there_alone() {
        let root = temp_dir("ensure-dir-existing");
        let file = format!("{root}/db.sqlite");
        fs::write(&file, b"x").expect("a file to stand in the way");

        // The path is there: `os.Stat` succeeds, so no `MkdirAll` runs.
        assert_eq!(ensure_dir(file.clone()), Ok(()));
        assert!(fs::metadata(&file).expect("the file").is_file());

        // Under a file, `os.Stat` fails with ENOTDIR, which is not "no such file": Go returns nil.
        let under = format!("{file}/sub");
        assert_eq!(ensure_dir(under.clone()), Ok(()));
        assert!(!fs::metadata(&under).is_ok());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_dir_of_the_empty_path_fails_as_go_does() {
        assert_eq!(
            ensure_dir(String::new()),
            Err("creating directory : mkdir : no such file or directory".to_string())
        );
    }

    #[test]
    fn mkdir_all_answers_a_path_error_for_a_path_that_is_a_file() {
        let root = temp_dir("mkdir-all");
        let file = format!("{root}/db.sqlite");
        fs::write(&file, b"x").expect("a file to stand in the way");

        let err = go_mkdir_all(&file, PERMISSION_FALLBACK).expect_err("a file is not a directory");
        assert_eq!(err.text(), format!("mkdir {file}: not a directory"));
        assert!(!err.permission);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn errno_text_reads_like_go() {
        let not_found = io::Error::from_raw_os_error(2);
        assert_eq!(errno_text(&not_found), "no such file or directory");
        let exists = io::Error::from_raw_os_error(17);
        assert_eq!(errno_text(&exists), "file exists");
        assert_eq!(
            errno_text(&io::Error::from_raw_os_error(13)),
            "permission denied"
        );
    }

    #[test]
    fn versions_compare_as_the_go_table_says() {
        for (minimum, to_check, want) in [
            ("1.56", "1.56", true),
            ("1.56", "head", true),
            ("1.56", "unstable", true),
            ("1.56.1", "1.56.1", true),
            ("1.56.1", "1.56.0", false),
            ("1.56", "1.55", false),
            ("1.56", "1.54", false),
            ("1.56", "1.46", false),
            ("1.56", "1.48.1", false),
        ] {
            assert_eq!(
                tailscale_version_newer_or_equal(minimum.to_string(), to_check.to_string()),
                Ok(want),
                "{minimum} vs {to_check}"
            );
        }
    }

    #[test]
    fn head_and_unstable_are_newer_than_anything() {
        for to_check in ["head", "unstable"] {
            for minimum in ["1.56", "999.0", "1.105.0-pre", ""] {
                assert_eq!(
                    tailscale_version_newer_or_equal(minimum.to_string(), to_check.to_string()),
                    Ok(true),
                    "{minimum} vs {to_check}"
                );
            }
        }
        // Only those two words: "HEAD" is an ordinary version string, and a minimum that sorts
        // after it is newer.
        assert_eq!(
            tailscale_version_newer_or_equal("z9".to_string(), "HEAD".to_string()),
            Ok(false)
        );
    }

    #[test]
    fn cmpver_orders_numbers_by_value_and_text_by_bytes() {
        assert_eq!(cmpver_compare("1.98", "1.102"), Ordering::Less);
        assert_eq!(cmpver_compare("1.102", "1.98"), Ordering::Greater);
        assert_eq!(cmpver_compare("1.0007.00", "1.7.0"), Ordering::Equal);
        // An empty numeric run is zero, so "12" is less than "12.0".
        assert_eq!(cmpver_compare("12", "12.0"), Ordering::Less);
        // Numbers too long for a machine word still compare by value.
        assert_eq!(
            cmpver_compare("1.18446744073709551616", "1.18446744073709551615"),
            Ordering::Greater
        );
        // Only ASCII digits are numbers; the others are text.
        assert_eq!(cmpver_compare("۱۱", "۲"), Ordering::Less);
        assert_eq!(cmpver_compare("", ""), Ordering::Equal);
        assert_eq!(cmpver_compare("", "1.2.3"), Ordering::Less);
    }

    #[test]
    fn a_registration_key_is_the_prefix_and_64_hex_characters() {
        let key = generate_registration_key().expect("no error");
        let random = key.strip_prefix("hskey-reg-").expect("the prefix");

        assert_eq!(key.len(), 74);
        assert_eq!(random.len(), 64);
        assert!(
            random
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "{key} holds something but lowercase hex"
        );
    }

    #[test]
    fn two_registration_keys_differ() {
        let first = generate_registration_key().expect("no error");
        let second = generate_registration_key().expect("no error");
        assert_ne!(first, second);
    }
}
