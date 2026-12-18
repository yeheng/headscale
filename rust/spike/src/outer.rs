//! The public, plain-HTTP front door: `GET /key` and the `POST /ts2021`
//! protocol switch.
//!
//! Hand-rolled HTTP/1.1 on purpose: the only thing this listener does is answer
//! one tiny JSON GET and then *hijack* the connection, and a hand-rolled reader
//! gives exact control over (a) not consuming a single byte past the request
//! head and (b) carrying any already-buffered bytes into the Noise stream
//! (Go's `netutil.NewDrainBufConn`, `controlhttpserver.go:100`).
//!
//! The Go control client dials plain HTTP first
//! (`control/controlhttp/client.go` `dialHostOpt` -> `u80`), so no TLS is
//! needed as long as this listener answers on the port in the login-server URL.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use ts_keys::X25519KeyPair;

use crate::log;
use crate::noise;
use crate::state::State;
use crate::tailcfg::{
    self, MIN_SUPPORTED_CAPABILITY_VERSION, OverTlsPublicKeyResponse, key_string, zero_key,
};
use crate::tunnel::{self, TunnelCtx};

/// `hscontrol/noise.go:65`
pub const TS2021_UPGRADE_PATH: &str = "/ts2021";
/// `controlhttpcommon.UpgradeHeaderValue`
pub const UPGRADE_HEADER_VALUE: &str = "tailscale-control-protocol";
/// `controlhttpcommon.HandshakeHeaderName`
pub const HANDSHAKE_HEADER_NAME: &str = "x-tailscale-handshake";

const MAX_HEAD_BYTES: usize = 64 * 1024;

pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or(&self.target)
    }

    /// `req.URL.Query().Get(key)` — no percent-decoding beyond the basics.
    pub fn query(&self, key: &str) -> Option<String> {
        let q = self.target.split_once('?').map(|(_, q)| q)?;
        for pair in q.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == key {
                return Some(v.to_string());
            }
        }
        None
    }
}

/// Read until `\r\n\r\n`; return the head (without the terminator) plus any
/// bytes already read past it.
async fn read_head(sock: &mut TcpStream) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            let head = buf[..pos].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head too large",
            ));
        }
        // A DERP client dialing the advertised DERP port lands here: it speaks
        // TLS, not HTTP. Say so once instead of waiting for a head that will
        // never arrive. (The spike runs no DERP server.)
        if let Some(&first) = buf.first() {
            if !first.is_ascii_uppercase() {
                let hint = if first == 0x16 { " = TLS ClientHello" } else { "" };
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "not an HTTP request (first byte 0x{first:02x}{hint}); \
                         looks like a TLS/DERP probe of the advertised DERP port"
                    ),
                ));
            }
        }
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                if buf.is_empty() {
                    "connection closed without sending a request head"
                } else {
                    "connection closed before the request head was complete"
                },
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub fn parse_head(head: &[u8]) -> Result<Request, String> {
    let s = std::str::from_utf8(head).map_err(|e| format!("request head is not UTF-8: {e}"))?;
    let mut lines = s.split("\r\n");
    let request_line = lines.next().ok_or("empty request")?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or("no method")?.to_string();
    let target = parts.next().ok_or("no target")?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| format!("malformed header line {line:?}"))?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(Request {
        method,
        target,
        headers,
    })
}

async fn write_response(
    sock: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    out.push_str("Connection: close\r\n\r\n");
    sock.write_all(out.as_bytes()).await?;
    sock.write_all(body).await?;
    sock.flush().await
}

pub async fn serve(listener: TcpListener, st: Arc<State>, control: Arc<X25519KeyPair>) {
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                log!("outer: accept failed: {e}");
                continue;
            }
        };
        let st = Arc::clone(&st);
        let control = Arc::clone(&control);
        tokio::spawn(async move {
            if let Err(e) = handle_conn(sock, peer, st, control).await {
                log!("outer: connection from {peer} ended: {e}");
            }
        });
    }
}

async fn handle_conn(
    mut sock: TcpStream,
    peer: SocketAddr,
    st: Arc<State>,
    control: Arc<X25519KeyPair>,
) -> io::Result<()> {
    let _ = sock.set_nodelay(true);
    let (head, leftover) = read_head(&mut sock).await?;
    let req = match parse_head(&head) {
        Ok(r) => r,
        Err(e) => {
            log!("outer: {peer}: bad request: {e}");
            write_response(&mut sock, 400, "Bad Request", &[], b"bad request\n").await?;
            return Ok(());
        }
    };

    log!(
        "outer: {peer} -> {} {} (upgrade={:?})",
        req.method,
        req.target,
        req.header("upgrade")
    );

    match (req.method.as_str(), req.path()) {
        ("GET", "/key") => key_handler(&mut sock, &req).await,
        ("POST" | "GET", TS2021_UPGRADE_PATH) => {
            upgrade(sock, peer, &req, leftover, st, control).await
        }
        _ => {
            write_response(
                &mut sock,
                404,
                "Not Found",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"not found\n",
            )
            .await
        }
    }
}

/// `hscontrol/handlers.go:220-268` (`KeyHandler`).
async fn key_handler(sock: &mut TcpStream, req: &Request) -> io::Result<()> {
    // headscale sets this unconditionally: browser clients read /key cross-origin.
    let cors = ("Access-Control-Allow-Origin", "*");

    // `parseCapabilityVersion` (`handlers.go:145-158`).
    let Some(v) = req.query("v") else {
        return write_response(
            sock,
            400,
            "Bad Request",
            &[cors, ("Content-Type", "text/plain; charset=utf-8")],
            b"capability version must be set\n",
        )
        .await;
    };
    let Ok(capver) = v.parse::<i64>() else {
        return write_response(
            sock,
            400,
            "Bad Request",
            &[cors, ("Content-Type", "text/plain; charset=utf-8")],
            b"invalid capability version\n",
        )
        .await;
    };

    // `handlers.go:250-262` — refuse to disclose the Noise key to a client this
    // server could not complete a handshake with (issue #3380).
    if capver < MIN_SUPPORTED_CAPABILITY_VERSION {
        log!(
            "outer: /key rejected capver={capver} (floor {MIN_SUPPORTED_CAPABILITY_VERSION})"
        );
        return write_response(
            sock,
            400,
            "Bad Request",
            &[cors, ("Content-Type", "text/plain; charset=utf-8")],
            format!(
                "unsupported client version: client capability version {capver} is below the minimum {MIN_SUPPORTED_CAPABILITY_VERSION}\n"
            )
            .as_bytes(),
        )
        .await;
    }

    let pubkey = control_public_key();
    log!("outer: /key?v={capver} -> publicKey={pubkey}");
    let body = serde_json::to_vec(&OverTlsPublicKeyResponse {
        legacy_public_key: zero_key(tailcfg::MKEY),
        public_key: pubkey,
    })
    .expect("encode /key response");
    write_response(
        sock,
        200,
        "OK",
        &[cors, ("Content-Type", "application/json")],
        &body,
    )
    .await
}

/// The control key's `mkey:` text form. Set by `main` before the listener starts.
static CONTROL_PUBKEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_control_public_key(kp: &X25519KeyPair) {
    let _ = CONTROL_PUBKEY.set(key_string(tailcfg::MKEY, &kp.public.to_bytes()));
}

fn control_public_key() -> String {
    CONTROL_PUBKEY
        .get()
        .cloned()
        .unwrap_or_else(|| zero_key(tailcfg::MKEY))
}

/// `controlhttpserver.AcceptHTTP` (`controlhttpserver.go:38-128`) minus the
/// WebSocket branch.
async fn upgrade(
    mut sock: TcpStream,
    peer: SocketAddr,
    req: &Request,
    leftover: Vec<u8>,
    st: Arc<State>,
    control: Arc<X25519KeyPair>,
) -> io::Result<()> {
    let next = req.header("upgrade").unwrap_or("").to_ascii_lowercase();
    if next.is_empty() {
        // headscale/noise.go:104-112
        log!("outer: {peer}: /ts2021 without an Upgrade header");
        return write_response(
            &mut sock,
            500,
            "Internal Server Error",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"Internal error\n",
        )
        .await;
    }
    if next == "websocket" {
        // The WebSocket variant is only used by the browser/WASM client; native
        // tailscaled uses the plain POST upgrade. Not implemented in the spike.
        log!("outer: {peer}: /ts2021 WebSocket upgrade is not implemented in the spike");
        return write_response(
            &mut sock,
            501,
            "Not Implemented",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"websocket ts2021 upgrade not implemented in the spike\n",
        )
        .await;
    }
    if next != UPGRADE_HEADER_VALUE {
        return write_response(
            &mut sock,
            400,
            "Bad Request",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"unknown next protocol\n",
        )
        .await;
    }

    let Some(init_b64) = req.header(HANDSHAKE_HEADER_NAME) else {
        return write_response(
            &mut sock,
            400,
            "Bad Request",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"missing Tailscale handshake header\n",
        )
        .await;
    };
    let init = match base64::engine::general_purpose::STANDARD.decode(init_b64.trim()) {
        Ok(b) => b,
        Err(e) => {
            log!("outer: {peer}: bad base64 in {HANDSHAKE_HEADER_NAME}: {e}");
            return write_response(
                &mut sock,
                400,
                "Bad Request",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"invalid tailscale handshake header\n",
            )
            .await;
        }
    };

    // From here on the connection is hijacked: `w.WriteHeader(101)` then
    // `hijacker.Hijack()` (`controlhttpserver.go:88-99`).
    let mut resp = String::from("HTTP/1.1 101 Switching Protocols\r\n");
    resp.push_str(&format!("Upgrade: {UPGRADE_HEADER_VALUE}\r\n"));
    resp.push_str("Connection: upgrade\r\n\r\n");
    sock.write_all(resp.as_bytes()).await?;
    sock.flush().await?;
    log!("outer: {peer}: /ts2021 -> 101 Switching Protocols");

    let parsed = match noise::parse_initiation(&init) {
        Ok(p) => p,
        Err(e) => {
            log!("outer: {peer}: refusing handshake: {e}");
            sock.write_all(&noise::error_frame(&e)).await?;
            sock.flush().await?;
            return Ok(());
        }
    };
    log!(
        "outer: {peer}: initiation ok: {} bytes, type=1, len=96, client capability version (protocol version) = {}",
        init.len(),
        parsed.version
    );

    // Version floor. headscale enforces it in `earlyNoise` (noise.go:249-252),
    // i.e. *after* the handshake, and then closes the hijacked connection
    // without flushing the corked response, so the client only sees a reset.
    // The spike enforces it *before* the handshake and answers with an
    // unauthenticated `MessageType::Error` frame — the mechanism
    // `controlbase.Server`'s `sendErr` exists for — which the Go client reports
    // as `server error: %q`. Strictly better diagnostics, same policy.
    if i64::from(parsed.version) < MIN_SUPPORTED_CAPABILITY_VERSION {
        let msg = format!(
            "unsupported client version: capability version {} is below the minimum {}",
            parsed.version, MIN_SUPPORTED_CAPABILITY_VERSION
        );
        log!("outer: {peer}: {msg}");
        sock.write_all(&noise::error_frame(&msg)).await?;
        sock.flush().await?;
        return Ok(());
    }

    let hs = match noise::responder_handshake(&parsed, &control) {
        Ok(h) => h,
        Err(e) => {
            log!("outer: {peer}: noise handshake failed: {e}");
            sock.write_all(&noise::error_frame(&e)).await?;
            sock.flush().await?;
            return Ok(());
        }
    };

    let machine_key = key_string(tailcfg::MKEY, &hs.peer_machine_pub);
    log!(
        "outer: {peer}: noise handshake complete: protocol={} peer machine key={machine_key}",
        String::from_utf8_lossy(noise::PROTOCOL_NAME)
    );
    log!(
        "outer: {peer}: writing {} byte response message (type=2, len=48)",
        hs.response.len()
    );
    sock.write_all(&hs.response).await?;
    sock.flush().await?;

    let mut io = noise::NoiseIo::new(sock, hs.session, &leftover);

    // Early payload, inside the Noise tunnel, before HTTP/2 starts.
    // `hscontrol/noise.go:249-268`.
    let early_json = serde_json::to_vec(&tailcfg::EarlyNoise {
        node_key_challenge: key_string(tailcfg::CHALPUB, &challenge_public_key()),
    })
    .expect("encode EarlyNoise");
    let early = noise::early_payload(&early_json);
    log!(
        "outer: {peer}: early payload ({} bytes): {}",
        early.len(),
        String::from_utf8_lossy(&early_json)
    );
    io.write_all(&early).await?;
    io.flush().await?;

    let ctx = TunnelCtx {
        machine_key,
        peer,
        cap_version: parsed.version,
    };
    tunnel::serve(io, ctx, st).await;
    Ok(())
}

/// `key.NewChallenge()` (`hscontrol/noise.go:107`) — a fresh per-connection
/// challenge public key. `ts_keys` deliberately has no `ChallengePrivateKey`
/// ("the client never handles challenge private keys", `ts_keys/src/lib.rs:128`),
/// and the client never uses `EarlyNoise.NodeKeyChallenge` at all, so a random
/// public key is byte-identical to what headscale sends.
fn challenge_public_key() -> [u8; 32] {
    use ts_keys::ChallengePublicKey;
    // `ChallengePublicKey::random()` derives and discards the private half.
    let k = ChallengePublicKey::random();
    let mut out = [0u8; 32];
    let s = k.to_string();
    let hex = s.split_once(':').map(|(_, h)| h).unwrap_or("");
    for (i, c) in hex.as_bytes().chunks(2).enumerate().take(32) {
        let hi = (c[0] as char).to_digit(16).unwrap_or(0);
        let lo = (c[1] as char).to_digit(16).unwrap_or(0);
        out[i] = ((hi << 4) | lo) as u8;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_get_key_request() {
        let head = b"GET /key?v=150 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\n";
        let r = parse_head(head).unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.path(), "/key");
        assert_eq!(r.query("v").as_deref(), Some("150"));
        assert_eq!(r.header("host"), Some("127.0.0.1:8080"));
        assert_eq!(r.header("HOST"), Some("127.0.0.1:8080"));
        assert_eq!(r.header("upgrade"), None);
    }

    #[test]
    fn parses_the_ts2021_upgrade_request() {
        let head = b"POST /ts2021 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: AAAA\r\nContent-Length: 0\r\n";
        let r = parse_head(head).unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.path(), "/ts2021");
        assert_eq!(r.header("Upgrade"), Some("tailscale-control-protocol"));
        assert_eq!(r.header(HANDSHAKE_HEADER_NAME), Some("AAAA"));
    }

    #[test]
    fn find_helper() {
        assert_eq!(find(b"abc\r\n\r\ndef", b"\r\n\r\n"), Some(3));
        assert_eq!(find(b"abc", b"\r\n\r\n"), None);
    }

    #[test]
    fn challenge_public_key_is_32_bytes() {
        let k = challenge_public_key();
        assert_eq!(k.len(), 32);
        assert_ne!(k, [0u8; 32]);
    }
}
