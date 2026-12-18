//! Map-response framing: `[u32 LE length][body]`, body = one zstd frame when the
//! client asked for compression.
//!
//! `hscontrol/poll.go:426-456` (`writeMapResponse`) and
//! `tailscale.com/util/zstdframe`. The client reads the prefix with
//! `readMapResponseMessage` (`control/controlclient/direct.go:1479`) and
//! *always* decodes the body with `zstdframe.AppendDecode` — and it sets
//! `MapRequest.Compress = "zstd"` unconditionally (`direct.go:1146`), so the
//! compression step is not optional.

/// `hscontrol/util/key.go:9`
pub const ZSTD_COMPRESSION: &str = "zstd";

/// `zstdframe.FastestCompression` == `zstd.SpeedFastest` (level 1).
const ZSTD_LEVEL: i32 = 1;

/// Exactly one zstd frame containing `src`.
pub fn encode_one_frame(src: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(src, ZSTD_LEVEL).expect("zstd encode of an in-memory buffer")
}

/// A complete map-response message: LE u32 length prefix + body.
pub fn frame(json: &[u8], compress: &str) -> Vec<u8> {
    let body = if compress == ZSTD_COMPRESSION {
        encode_one_frame(json)
    } else {
        json.to_vec()
    };
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_is_le_u32_prefixed_and_round_trips() {
        let json = br#"{"KeepAlive":true}"#;
        let f = frame(json, ZSTD_COMPRESSION);
        let n = u32::from_le_bytes([f[0], f[1], f[2], f[3]]) as usize;
        assert_eq!(n + 4, f.len());
        // zstd magic
        assert_eq!(&f[4..8], &[0x28, 0xb5, 0x2f, 0xfd]);
        let back = zstd::stream::decode_all(&f[4..]).unwrap();
        assert_eq!(back, json);
    }

    #[test]
    fn keepalive_encoding_is_stable() {
        // The client memoises the compressed bytes of `{"KeepAlive":true}`
        // (`mapSession.keepAliveZ`, controlclient/direct.go:1461). The encoding
        // must therefore be deterministic for the fast path to hit.
        let a = encode_one_frame(br#"{"KeepAlive":true}"#);
        let b = encode_one_frame(br#"{"KeepAlive":true}"#);
        assert_eq!(a, b);
    }

    #[test]
    fn uncompressed_when_not_requested() {
        let json = br#"{"a":1}"#;
        let f = frame(json, "");
        assert_eq!(u32::from_le_bytes([f[0], f[1], f[2], f[3]]) as usize, json.len());
        assert_eq!(&f[4..], json);
    }
}
