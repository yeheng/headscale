//! The server side of the Tailscale control protocol's Noise layer.
//!
//! Reused from tailscale-rs (ADR-009, ADR-018):
//!
//! * [`ts_noise::ik::ReceivedHandshake`] — the Noise IK **responder**;
//! * [`ts_noise::core::Session`] — the two directional `ChaChaPoly` keys;
//! * [`ts_control_noise::BiCodec`] — the record framing and the nonces,
//!   already wired for `Role::Responder`.
//!
//! Written here, because tailscale-rs has no server-side API for them:
//!
//! * the parsing of the 101-byte cleartext initiation
//!   (`ts_control_noise::Initiation` derives `IntoBytes` only, so the buffer
//!   cannot be cast from it);
//! * the unauthenticated `MessageType::Error` frame
//!   (`BiCodec::encode` only ever emits a record);
//! * the `AsyncRead`/`AsyncWrite` adapter over the record layer
//!   (`ts_control_noise`'s `FramedIo` is a private module).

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

use crate::error::{Error, Result};

/// `control/controlbase/messages.go:11-27`.
pub const MSG_TYPE_INITIATION: u8 = 1;
/// `control/controlbase/messages.go:11-27`.
pub const MSG_TYPE_RESPONSE: u8 = 2;
/// `control/controlbase/messages.go:11-27`.
pub const MSG_TYPE_ERROR: u8 = 3;
/// `control/controlbase/messages.go:11-27`.
pub const MSG_TYPE_RECORD: u8 = 4;

/// `control/controlbase/messages.go:29-33`: the header of every message but
/// the initiation.
pub const HEADER_LEN: usize = 3;
/// `control/controlbase/messages.go:29-33`: the header of the initiation.
pub const INITIATION_HEADER_LEN: usize = 5;
/// `control/controlbase/messages.go:44-49`: `initiationMessage [101]byte`.
pub const INITIATION_LEN: usize = 101;
/// The size of the Noise IK initiation payload: 32 (e) + 32 (s) + 16 (s tag)
/// + 0 (payload) + 16 (payload tag).
pub const INITIATION_PAYLOAD_LEN: usize = 96;
/// The size of the Noise IK response payload: 32 (e) + 16 (tag).
pub const RESPONSE_PAYLOAD_LEN: usize = 48;
/// The size of the whole response message: the header and the payload.
pub const RESPONSE_LEN: usize = HEADER_LEN + RESPONSE_PAYLOAD_LEN;

/// `control/controlbase/handshake.go:26-29`: the name of the Noise instance.
pub const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// `control/controlbase/handshake.go:36-42`: the prologue's prefix.
pub const PROLOGUE_PREFIX: &str = "Tailscale Control Protocol v";

/// `hscontrol/noise.go:72` / `control/ts2021/conn.go:91`: the magic that
/// starts the early payload.
///
/// The five bytes must not look like an HTTP/2 frame
/// (<https://httpwg.org/specs/rfc7540.html#rfc.section.4.1>): an HTTP/2
/// settings frame is not of type 'T'.
pub const EARLY_PAYLOAD_MAGIC: &[u8; 5] = b"\xff\xff\xffTS";

/// The prologue the *client* mixes in, from the cleartext version field of
/// its initiation (`controlbase.protocolVersionPrologue`).
///
/// A wrong prologue makes the initiation fail to decrypt, with no other
/// symptom.
#[must_use]
pub fn prologue(version: u16) -> Vec<u8> {
    format!("{PROLOGUE_PREFIX}{version}").into_bytes()
}

/// The cleartext initiation of a client.
#[derive(Clone, Debug)]
pub struct Initiation {
    /// The capability version the client advertised in the cleartext header.
    ///
    /// headscale calls this `ns.conn.ProtocolVersion()`.
    pub version: u16,
    /// The 96-byte Noise IK initiation message.
    pub payload: [u8; INITIATION_PAYLOAD_LEN],
}

/// Parses the 101-byte cleartext initiation.
///
/// The checks mirror `controlbase.Server` (`control/controlbase/handshake.go:233-248`).
pub fn parse_initiation(buf: &[u8]) -> Result<Initiation> {
    if buf.len() != INITIATION_LEN {
        return Err(Error::Handshake(
            "wrong handshake initiation size".to_owned(),
        ));
    }
    let version = u16::from_be_bytes([buf[0], buf[1]]);
    if buf[2] != MSG_TYPE_INITIATION {
        return Err(Error::Handshake(
            "unexpected handshake message type".to_owned(),
        ));
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if len != INITIATION_PAYLOAD_LEN {
        return Err(Error::Handshake(
            "wrong handshake initiation length".to_owned(),
        ));
    }
    let mut payload = [0u8; INITIATION_PAYLOAD_LEN];
    payload.copy_from_slice(&buf[INITIATION_HEADER_LEN..]);
    Ok(Initiation { version, payload })
}

/// An unauthenticated, unencrypted error frame: a one-byte type, a big-endian
/// u16 length and the message.
///
/// This is what `controlbase.Server`'s `sendErr` writes
/// (`control/controlbase/handshake.go:212-226`); the Go client reads it and
/// reports `server error: %q`.
#[must_use]
pub fn error_frame(message: &str) -> Vec<u8> {
    let message = if message.len() >= 1 << 16 {
        &message[..1 << 16]
    } else {
        message
    };
    let mut out = Vec::with_capacity(HEADER_LEN + message.len());
    out.push(MSG_TYPE_ERROR);
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(message.as_bytes());
    out
}

/// The result of the Noise IK handshake.
pub struct Handshake {
    /// The 51-byte cleartext response message to write to the socket.
    pub response: Vec<u8>,
    /// The two directional keys of the session.
    pub session: Session,
    /// The client's `key.MachinePublic`, the raw 32 bytes.
    pub peer_machine_pub: [u8; 32],
}

/// Runs the Noise IK responder.
///
/// `control` is the server's control (machine) key pair: the same key `/key`
/// advertises.
pub fn responder_handshake(init: &Initiation, control: &X25519KeyPair) -> Result<Handshake> {
    let mut payload = init.payload;
    let pro = prologue(init.version);

    let hs = ReceivedHandshake::new(&mut payload, &pro, control).ok_or_else(|| {
        Error::Handshake("noise handshake initiation failed to decrypt".to_owned())
    })?;
    // `peer_static_pub` is the client's machine key, decrypted in place by
    // `ReceivedHandshake::new`.
    let peer_machine_pub = hs.peer_static_pub.to_bytes();

    let mut response_payload = [0u8; ReceivedHandshake::RESP_SIZE];
    let session = hs.finish(&mut response_payload);

    let mut response = Vec::with_capacity(RESPONSE_LEN);
    response.push(MSG_TYPE_RESPONSE);
    response.extend_from_slice(&(RESPONSE_PAYLOAD_LEN as u16).to_be_bytes());
    response.extend_from_slice(&response_payload);

    Ok(Handshake {
        response,
        session,
        peer_machine_pub,
    })
}

/// The early payload: the magic, a big-endian u32 length and the JSON of a
/// `tailcfg.EarlyNoise` (`hscontrol/noise.go:249-268`).
#[must_use]
pub fn early_payload(json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + json.len());
    out.extend_from_slice(EARLY_PAYLOAD_MAGIC);
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(json);
    out
}

/// A Noise record-layer connection: `AsyncRead` and `AsyncWrite` over the raw
/// socket, with `ts_control_noise::BiCodec` doing the framing and the crypto.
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
    /// Wraps a connection in the record layer.
    ///
    /// `leftover` carries the bytes the outer HTTP parser already buffered
    /// past the request head; Go's equivalent is
    /// `netutil.NewDrainBufConn` (`controlhttpserver.go:100`).
    #[must_use]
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
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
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

            // Split one whole frame off `rx_raw` first, so that a frame that
            // is not a record surfaces as an error. `BiCodec`'s decoder
            // swallows an `Error` frame by returning `Ok(None)`, which is
            // right for a client and wrong for a server.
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
                        Err(error) => return Poll::Ready(Err(error)),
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
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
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
        // returning `Pending` here is safe because nothing was encoded yet.
        if !this.tx_raw.is_empty() {
            ready!(this.drain_tx(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.codec
            .encode(buf, &mut this.tx_raw)
            .map_err(|error| io::Error::other(format!("noise: encode: {error}")))?;
        // Best effort: whatever does not fit stays in `tx_raw` and is pushed by
        // the next poll_write or poll_flush. Returning `Ok(n)` after buffering
        // is correct: the bytes are already encrypted and nonce-ordered.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prologue_is_the_one_the_client_mixes_in() {
        assert_eq!(prologue(150), b"Tailscale Control Protocol v150".to_vec());
        assert_eq!(prologue(1), b"Tailscale Control Protocol v1".to_vec());
    }

    #[test]
    fn the_initiation_is_parsed() {
        let mut buf = vec![0u8; INITIATION_LEN];
        buf[0..2].copy_from_slice(&150u16.to_be_bytes());
        buf[2] = MSG_TYPE_INITIATION;
        buf[3..5].copy_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());
        let init = parse_initiation(&buf).expect("a well formed initiation");
        assert_eq!(init.version, 150);
        assert_eq!(init.payload.len(), INITIATION_PAYLOAD_LEN);
    }

    #[test]
    fn a_malformed_initiation_is_refused() {
        let mut buf = vec![0u8; INITIATION_LEN];
        buf[0..2].copy_from_slice(&150u16.to_be_bytes());
        buf[2] = MSG_TYPE_INITIATION;
        buf[3..5].copy_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());

        assert!(parse_initiation(&buf[..100]).is_err());
        assert!(parse_initiation(&[0u8; 102]).is_err());

        let mut wrong_type = buf.clone();
        wrong_type[2] = MSG_TYPE_RESPONSE;
        assert!(parse_initiation(&wrong_type).is_err());

        let mut wrong_len = buf.clone();
        wrong_len[3..5].copy_from_slice(&95u16.to_be_bytes());
        assert!(parse_initiation(&wrong_len).is_err());
    }

    #[test]
    fn the_error_frame_has_go_s_shape() {
        let frame = error_frame("nope");
        assert_eq!(frame[0], MSG_TYPE_ERROR);
        assert_eq!(u16::from_be_bytes([frame[1], frame[2]]) as usize, 4);
        assert_eq!(&frame[3..], b"nope");
    }

    #[test]
    fn the_early_payload_has_go_s_shape() {
        let payload = early_payload(b"{}");
        assert_eq!(&payload[..5], b"\xff\xff\xffTS");
        assert_eq!(
            u32::from_be_bytes([payload[5], payload[6], payload[7], payload[8]]),
            2
        );
        assert_eq!(&payload[9..], b"{}");
    }

    /// The full IK round trip: our responder against tailscale-rs' own
    /// initiator. It proves that the responder produces a response the
    /// initiator accepts and that both sides derive the same keys.
    #[test]
    fn the_responder_completes_against_the_tailscale_rs_initiator() {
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

        // Wrap it in the cleartext 101-byte initiation, as controlhttp does.
        let mut wire = Vec::with_capacity(INITIATION_LEN);
        wire.extend_from_slice(&version.to_be_bytes());
        wire.push(MSG_TYPE_INITIATION);
        wire.extend_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());
        wire.extend_from_slice(&init_payload);

        let parsed = parse_initiation(&wire).expect("a well formed initiation");
        let handshake = responder_handshake(&parsed, &control).expect("the handshake completes");
        assert_eq!(handshake.response.len(), RESPONSE_LEN);
        assert_eq!(handshake.response[0], MSG_TYPE_RESPONSE);
        assert_eq!(
            u16::from_be_bytes([handshake.response[1], handshake.response[2]]) as usize,
            RESPONSE_PAYLOAD_LEN
        );
        assert_eq!(handshake.peer_machine_pub, client.public.to_bytes());

        let mut response_payload = handshake.response[HEADER_LEN..].to_vec();
        let client_session = sent
            .try_finish(&mut response_payload, client)
            .map_err(|_| "the initiator refused our response")
            .expect("the initiator accepts our response");
        assert_eq!(
            client_session.initiator_to_responder.as_slice(),
            handshake.session.initiator_to_responder.as_slice()
        );
        assert_eq!(
            client_session.responder_to_initiator.as_slice(),
            handshake.session.responder_to_initiator.as_slice()
        );
    }

    /// The record layer carries bytes both ways.
    #[tokio::test]
    async fn the_record_layer_carries_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_util::codec::{Decoder, Encoder};

        let control = X25519KeyPair::random();
        let client = X25519KeyPair::random();
        let version = 150u16;

        let mut init_payload = [0u8; ts_noise::ik::SentHandshake::INIT_SIZE];
        let sent = ts_noise::ik::SentHandshake::new(
            client.clone(),
            control.public,
            &prologue(version),
            &mut init_payload,
        );

        let mut wire = Vec::with_capacity(INITIATION_LEN);
        wire.extend_from_slice(&version.to_be_bytes());
        wire.push(MSG_TYPE_INITIATION);
        wire.extend_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());
        wire.extend_from_slice(&init_payload);
        let parsed = parse_initiation(&wire).expect("a well formed initiation");
        let handshake = responder_handshake(&parsed, &control).expect("the handshake completes");

        let mut response_payload = handshake.response[HEADER_LEN..].to_vec();
        let client_session = sent
            .try_finish(&mut response_payload, client)
            .map_err(|_| "the initiator refused the response")
            .expect("the initiator accepts the response");

        let (server_end, mut client_end) = tokio::io::duplex(64 * 1024);
        let mut server = NoiseIo::new(server_end, handshake.session, &[]);
        let mut client_codec = BiCodec::from(client_session);

        // The client writes a record; the server reads the plaintext.
        let mut encoded = BytesMut::new();
        client_codec
            .encode(b"hello", &mut encoded)
            .expect("the client encodes");
        client_end
            .write_all(&encoded)
            .await
            .expect("the client writes");

        let mut buf = [0u8; 5];
        server.read_exact(&mut buf).await.expect("the server reads");
        assert_eq!(&buf, b"hello");

        // And the other way round.
        server.write_all(b"world").await.expect("the server writes");
        server.flush().await.expect("the server flushes");

        let mut raw = vec![0u8; HEADER_LEN + 16 + 5];
        client_end
            .read_exact(&mut raw)
            .await
            .expect("the client reads");
        let mut raw = BytesMut::from(&raw[..]);
        let plain = client_codec
            .decode(&mut raw)
            .expect("the client decodes")
            .expect("a record");
        assert_eq!(plain.as_ref(), b"world");
    }
}
