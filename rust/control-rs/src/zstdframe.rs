//! The framing of a map response.
//!
//! A map response message is a little-endian `u32` length followed by that
//! many bytes (`hscontrol/poll.go:426-456`, `writeMapResponse`). The body is
//! one zstd frame when the client asked for compression.
//!
//! The compression is not optional: the client sets
//! `MapRequest.Compress = "zstd"` unconditionally
//! (`control/controlclient/direct.go:1146`) and decodes every frame with
//! `zstdframe.AppendDecode` (`direct.go:1504`).
//!
//! The encoder must be **deterministic**: the client memoises the compressed
//! bytes of the keep-alive and compares every later frame with them
//! (`control/controlclient/direct.go:1461`, `mapSession.keepAliveZ`).

use crate::error::{Error, Result};

/// `hscontrol/util/key.go:9`: the name of the compression the client asks for.
pub const ZSTD_COMPRESSION: &str = "zstd";

/// The compression level.
///
/// Go writes the map response with `zstdframe.FastestCompression`, which is
/// `zstd.SpeedFastest`, the level 1 (`hscontrol/poll.go:437`).
const ZSTD_LEVEL: i32 = 1;

/// The size of the length prefix (`hscontrol/handlers.go:26`,
/// `reservedResponseHeaderSize`).
pub const LENGTH_PREFIX_LEN: usize = 4;

/// Exactly one zstd frame holding `src`.
///
/// The frame carries the size of its content and a CRC32 of it, like the one
/// the Go original writes (`zstdframe`'s encoder: a single segment, a
/// checksum and the fastest level).
pub fn encode_one_frame(src: &[u8]) -> Result<Vec<u8>> {
    let mut compressor =
        zstd::bulk::Compressor::new(ZSTD_LEVEL).map_err(|error| Error::Zstd(error.to_string()))?;
    compressor
        .context_mut()
        .set_parameter(zstd_safe::CParameter::ChecksumFlag(true))
        .map_err(|error| Error::Zstd(error.to_string()))?;
    compressor
        .compress(src)
        .map_err(|error| Error::Zstd(error.to_string()))
}

/// A complete map response message: the length prefix and the body.
///
/// The body is one zstd frame when `compress` is `"zstd"`, and the plain
/// JSON otherwise.
pub fn frame(json: &[u8], compress: &str) -> Result<Vec<u8>> {
    let body = if compress == ZSTD_COMPRESSION {
        encode_one_frame(json)?
    } else {
        json.to_vec()
    };
    let mut out = Vec::with_capacity(LENGTH_PREFIX_LEN + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// The length of the body of a framed message.
#[must_use]
pub fn body_len(frame: &[u8]) -> Option<usize> {
    if frame.len() < LENGTH_PREFIX_LEN {
        return None;
    }
    Some(u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_frame_is_a_little_endian_length_and_one_zstd_frame() {
        let json = br#"{"KeepAlive":true}"#;
        let framed = frame(json, ZSTD_COMPRESSION).expect("the frame is built");
        let len = body_len(&framed).expect("the prefix is there");
        assert_eq!(len + LENGTH_PREFIX_LEN, framed.len());
        // The zstd magic.
        assert_eq!(
            &framed[LENGTH_PREFIX_LEN..LENGTH_PREFIX_LEN + 4],
            &[0x28, 0xb5, 0x2f, 0xfd]
        );
        let back =
            zstd::stream::decode_all(&framed[LENGTH_PREFIX_LEN..]).expect("the frame decodes");
        assert_eq!(back, json);
    }

    #[test]
    fn the_encoding_is_stable() {
        // The client memoises the compressed bytes of the keep-alive, so the
        // encoder has to be deterministic.
        let first = encode_one_frame(br#"{"KeepAlive":true}"#).expect("the frame is built");
        let second = encode_one_frame(br#"{"KeepAlive":true}"#).expect("the frame is built");
        assert_eq!(first, second);
    }

    #[test]
    fn the_body_is_the_json_when_no_compression_was_asked_for() {
        let json = br#"{"a":1}"#;
        let framed = frame(json, "").expect("the frame is built");
        assert_eq!(
            body_len(&framed),
            Some(json.len()),
            "the prefix is the length of the body"
        );
        assert_eq!(&framed[LENGTH_PREFIX_LEN..], json);
    }
}
