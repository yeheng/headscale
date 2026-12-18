//! Server side of `tailscale.com/control/controlbase` (Noise IK) plus the
//! record layer, on top of the `tailscale-rs` primitives.
//!
//! Reused from tailscale-rs:
//!   * `ts_noise::ik::ReceivedHandshake` — the Noise IK *responder*.
//!   * `ts_noise::core::Session`         — the two directional ChaChaPoly keys.
//!   * `ts_control_noise::BiCodec`       — record framing + nonces, already
//!     wired for `Role::Responder` (`tx = responder_to_initiator`).
//!
//! Written here (ts_control_noise has no server-side API for these):
//!   * parsing the 101-byte cleartext initiation (ts_control_noise's
//!     `Initiation` derives only `IntoBytes`, not `TryFromBytes`),
//!   * emitting unauthenticated `MessageType::Error` frames,
//!   * the `AsyncRead`/`AsyncWrite` adapter the tunnel HTTP/2 server needs
//!     (ts_control_noise's `FramedIo` is a private module).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::codec::{Decoder, Encoder};
use ts_control_noise::BiCodec;
use ts_keys::X25519KeyPair;
use ts_noise::core::Session;
use ts_noise::ik::ReceivedHandshake;

/// `control/controlbase/messages.go:11-27`
pub const MSG_TYPE_INITIATION: u8 = 1;
pub const MSG_TYPE_RESPONSE: u8 = 2;
pub const MSG_TYPE_ERROR: u8 = 3;
pub const MSG_TYPE_RECORD: u8 = 4;

/// `control/controlbase/messages.go:29-33`
pub const HEADER_LEN: usize = 3;
pub const INITIATION_HEADER_LEN: usize = 5;
/// `control/controlbase/messages.go:44-49` — `initiationMessage [101]byte`
pub const INITIATION_LEN: usize = 101;
/// `Init<()>` in ts_noise: 32 (e) + 32 (s) + 16 (s tag) + 0 (payload) + 16 (payload tag)
pub const INITIATION_PAYLOAD_LEN: usize = 96;
/// `Resp` in ts_noise: 32 (e) + 16 (tag)
pub const RESPONSE_PAYLOAD_LEN: usize = 48;
pub const RESPONSE_LEN: usize = HEADER_LEN + RESPONSE_PAYLOAD_LEN;

/// `control/controlbase/handshake.go:26-29` — the Noise protocol name.
pub const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// `control/controlbase/handshake.go:36-42` — `protocolVersionPrologue`.
pub const PROLOGUE_PREFIX: &str = "Tailscale Control Protocol v";

/// `hscontrol/noise.go:72` / `control/ts2021/conn.go:91`
pub const EARLY_PAYLOAD_MAGIC: &[u8; 5] = b"\xff\xff\xffTS";

/// The prologue the *client* mixes in, from the cleartext version field of its
/// initiation. `strconv.AppendUint(ret, uint64(version), 10)`.
pub fn prologue(version: u16) -> Vec<u8> {
    format!("{PROLOGUE_PREFIX}{version}").into_bytes()
}

#[derive(Debug, Clone)]
pub struct Initiation {
    /// The capability version the client advertised in the cleartext header.
    /// headscale calls this `ns.conn.ProtocolVersion()`.
    pub version: u16,
    /// The 96-byte Noise IK initiation message.
    pub payload: [u8; INITIATION_PAYLOAD_LEN],
}

/// Parse the 101-byte cleartext initiation.
/// Mirrors the checks in `controlbase.Server` (`handshake.go:233-248`).
pub fn parse_initiation(buf: &[u8]) -> Result<Initiation, String> {
    if buf.len() != INITIATION_LEN {
        return Err("wrong handshake initiation size".to_string());
    }
    let version = u16::from_be_bytes([buf[0], buf[1]]);
    if buf[2] != MSG_TYPE_INITIATION {
        return Err("unexpected handshake message type".to_string());
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if len != INITIATION_PAYLOAD_LEN {
        return Err("wrong handshake initiation length".to_string());
    }
    let mut payload = [0u8; INITIATION_PAYLOAD_LEN];
    payload.copy_from_slice(&buf[INITIATION_HEADER_LEN..]);
    Ok(Initiation { version, payload })
}

/// An unauthenticated, unencrypted error frame: 1-byte type + BE u16 length +
/// the message. `controlbase.Server`'s `sendErr` (`handshake.go:212-226`).
/// The Go client surfaces it as `server error: %q`.
pub fn error_frame(msg: &str) -> Vec<u8> {
    let msg = if msg.len() >= 1 << 16 {
        &msg[..1 << 16]
    } else {
        msg
    };
    let mut out = Vec::with_capacity(HEADER_LEN + msg.len());
    out.push(MSG_TYPE_ERROR);
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg.as_bytes());
    out
}

pub struct HandshakeResult {
    /// The 51-byte cleartext response message to write to the socket.
    pub response: Vec<u8>,
    pub session: Session,
    /// The client's `key.MachinePublic` (raw 32 bytes).
    pub peer_machine_pub: [u8; 32],
}

/// Run the Noise IK responder. `control` is the server's control/machine key
/// pair — the same key `/key` advertises.
pub fn responder_handshake(
    init: &Initiation,
    control: &X25519KeyPair,
) -> Result<HandshakeResult, String> {
    let mut payload = init.payload;
    let pro = prologue(init.version);

    let hs = ReceivedHandshake::new(&mut payload, &pro, control)
        .ok_or_else(|| "noise handshake initiation failed to decrypt".to_string())?;
    // `peer_static_pub` is the client's machine key, decrypted in place by
    // `ReceivedHandshake::new`.
    let peer_machine_pub = hs.peer_static_pub.to_bytes();

    let mut resp_payload = [0u8; ReceivedHandshake::RESP_SIZE];
    let session = hs.finish(&mut resp_payload);

    let mut response = Vec::with_capacity(RESPONSE_LEN);
    response.push(MSG_TYPE_RESPONSE);
    response.extend_from_slice(&(RESPONSE_PAYLOAD_LEN as u16).to_be_bytes());
    response.extend_from_slice(&resp_payload);

    Ok(HandshakeResult {
        response,
        session,
        peer_machine_pub,
    })
}

/// A Noise record-layer connection: `AsyncRead` + `AsyncWrite` over the raw
/// socket, using `ts_control_noise::BiCodec` for framing and crypto.
///
/// `leftover` carries any bytes the outer HTTP/1.1 parser already buffered
/// past the request head — Go's `netutil.NewDrainBufConn` equivalent.
pub struct NoiseIo<T> {
    io: T,
    codec: BiCodec,
    /// Raw (still encrypted) bytes read from the socket.
    rx_raw: BytesMut,
    /// Decrypted bytes ready to hand to the caller.
    rx_plain: BytesMut,
    rx_eof: bool,
    /// Encrypted bytes not yet written to the socket.
    tx_raw: BytesMut,
}

impl<T> NoiseIo<T> {
    pub fn new(io: T, session: Session, leftover: &[u8]) -> Self {
        let mut rx_raw = BytesMut::with_capacity(16 * 1024);
        rx_raw.extend_from_slice(leftover);
        Self {
            io,
            codec: BiCodec::from(session),
            rx_raw,
            rx_plain: BytesMut::new(),
            rx_eof: false,
            tx_raw: BytesMut::new(),
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> NoiseIo<T> {
    fn drain_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_raw.is_empty() {
            match Pin::new(&mut self.io).poll_write(cx, &self.tx_raw) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "noise: underlying write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_raw.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for NoiseIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.rx_plain.is_empty() {
                let n = std::cmp::min(this.rx_plain.len(), buf.remaining());
                buf.put_slice(&this.rx_plain[..n]);
                this.rx_plain.advance(n);
                return Poll::Ready(Ok(()));
            }

            // Split one whole frame off `rx_raw` ourselves so that a non-Record
            // frame from the client surfaces as an error. (BiCodec's Decoder
            // swallows `MessageType::Error` by returning `Ok(None)`, which is
            // right for a client and wrong for a server.)
            if this.rx_raw.len() >= HEADER_LEN {
                let typ = this.rx_raw[0];
                let len = u16::from_be_bytes([this.rx_raw[1], this.rx_raw[2]]) as usize;
                if this.rx_raw.len() >= HEADER_LEN + len {
                    if typ != MSG_TYPE_RECORD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("noise: unexpected frame type {typ} from client"),
                        )));
                    }
                    match this.codec.decode(&mut this.rx_raw) {
                        Ok(Some(plain)) => {
                            this.rx_plain = plain;
                            continue;
                        }
                        Ok(None) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "noise: decoder returned no frame for a complete record",
                            )));
                        }
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
            }

            if this.rx_eof {
                if this.rx_raw.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "noise: truncated frame at EOF",
                )));
            }

            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.io).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        this.rx_eof = true;
                    } else {
                        this.rx_raw.extend_from_slice(filled);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for NoiseIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Never consume new input while a previous write is still buffered:
        // returning Pending here is safe because nothing was encoded yet.
        if !this.tx_raw.is_empty() {
            ready!(this.drain_tx(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.codec
            .encode(buf, &mut this.tx_raw)
            .map_err(|e| io::Error::other(format!("noise: encode: {e}")))?;
        // Best effort: whatever does not fit stays in `tx_raw` and is pushed by
        // the next poll_write/poll_flush. Returning Ok(n) after buffering is
        // correct — the bytes are already encrypted and nonce-ordered.
        let _ = this.drain_tx(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain_tx(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain_tx(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// `"\xff\xff\xffTS"` + BE u32 length + JSON `tailcfg.EarlyNoise`.
/// `hscontrol/noise.go:249-268`.
pub fn early_payload(json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + json.len());
    out.extend_from_slice(EARLY_PAYLOAD_MAGIC);
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(json);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prologue_matches_go() {
        assert_eq!(prologue(150), b"Tailscale Control Protocol v150".to_vec());
        assert_eq!(prologue(1), b"Tailscale Control Protocol v1".to_vec());
    }

    #[test]
    fn initiation_parsing() {
        let mut buf = vec![0u8; INITIATION_LEN];
        buf[0..2].copy_from_slice(&150u16.to_be_bytes());
        buf[2] = MSG_TYPE_INITIATION;
        buf[3..5].copy_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());
        let init = parse_initiation(&buf).unwrap();
        assert_eq!(init.version, 150);
        assert_eq!(init.payload.len(), 96);

        assert!(parse_initiation(&buf[..100]).is_err());
        let mut bad = buf.clone();
        bad[2] = MSG_TYPE_RESPONSE;
        assert!(parse_initiation(&bad).is_err());
        let mut bad2 = buf.clone();
        bad2[3..5].copy_from_slice(&95u16.to_be_bytes());
        assert!(parse_initiation(&bad2).is_err());
    }

    #[test]
    fn error_frame_shape() {
        let f = error_frame("nope");
        assert_eq!(f[0], MSG_TYPE_ERROR);
        assert_eq!(u16::from_be_bytes([f[1], f[2]]) as usize, 4);
        assert_eq!(&f[3..], b"nope");
    }

    #[test]
    fn early_payload_shape() {
        let p = early_payload(b"{}");
        assert_eq!(&p[..5], b"\xff\xff\xffTS");
        assert_eq!(u32::from_be_bytes([p[5], p[6], p[7], p[8]]), 2);
        assert_eq!(&p[9..], b"{}");
    }

    /// Full IK round trip: our responder against ts_noise's own initiator.
    /// Proves the responder produces a response the ts_noise initiator accepts
    /// and that both sides derive the same directional keys.
    #[test]
    fn responder_completes_against_ts_noise_initiator() {
        use ts_noise::ik::SentHandshake;

        let control = X25519KeyPair::random();
        let client = X25519KeyPair::random();
        let version = 150u16;

        let mut init_payload = [0u8; SentHandshake::INIT_SIZE];
        let sent = SentHandshake::new(
            client.clone(),
            control.public,
            &prologue(version),
            &mut init_payload,
        );

        // Wrap in the cleartext 101-byte initiation, exactly as controlhttp does.
        let mut wire = Vec::with_capacity(INITIATION_LEN);
        wire.extend_from_slice(&version.to_be_bytes());
        wire.push(MSG_TYPE_INITIATION);
        wire.extend_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());
        wire.extend_from_slice(&init_payload);

        let parsed = parse_initiation(&wire).unwrap();
        let res = responder_handshake(&parsed, &control).unwrap();
        assert_eq!(res.response.len(), RESPONSE_LEN);
        assert_eq!(res.response[0], MSG_TYPE_RESPONSE);
        assert_eq!(
            u16::from_be_bytes([res.response[1], res.response[2]]) as usize,
            RESPONSE_PAYLOAD_LEN
        );
        assert_eq!(res.peer_machine_pub, client.public.to_bytes());

        let mut resp_payload = res.response[HEADER_LEN..].to_vec();
        let client_session = match sent.try_finish(&mut resp_payload, client) {
            Ok(s) => s,
            Err(_) => panic!("initiator must accept our response"),
        };
        assert_eq!(
            client_session.initiator_to_responder.as_slice(),
            res.session.initiator_to_responder.as_slice()
        );
        assert_eq!(
            client_session.responder_to_initiator.as_slice(),
            res.session.responder_to_initiator.as_slice()
        );
    }
}
