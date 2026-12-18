//! The outer HTTP server: the two routes the control client uses before it
//! has a Noise tunnel.
//!
//! | route | what it does |
//! | --- | --- |
//! | `GET /key?v=<capver>` | the control plane's public key (`KeyHandler`) |
//! | `POST /ts2021` | the upgrade to the Noise tunnel (`NoiseUpgradeHandler`) |
//! | `HEAD /machine/ping-response` | the answer to a ping the server asked for |
//!
//! The Go original serves them on the same router as the HTTP APIs
//! (`hscontrol/router.go:73-122`); the APIs themselves belong to the app.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tailcfg_rs::{
    CapabilityVersion, ChallengeKey, EarlyNoise, MIN_SUPPORTED_CAPABILITY_VERSION, MachineKey,
    OverTLSPublicKeyResponse,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use ts_keys::X25519KeyPair;

use crate::compat::HyperIo;
use crate::error::Result;
use crate::noise::{self, NoiseIo};
use crate::routes::{self, RespBody, TunnelCtx};
use crate::state::ControlState;
use crate::tunnel;

/// `hscontrol/noise.go:65`: the path the control protocol switches on.
pub const TS2021_UPGRADE_PATH: &str = "/ts2021";
/// `controlhttpcommon.UpgradeHeaderValue`: the value of the `Upgrade` header.
pub const UPGRADE_HEADER_VALUE: &str = "tailscale-control-protocol";
/// `controlhttpcommon.HandshakeHeaderName`: the header that carries the
/// initiation.
pub const HANDSHAKE_HEADER_NAME: &str = "x-tailscale-handshake";

/// The control server: the outer HTTP server and everything behind it.
pub struct ControlServer {
    state: Arc<dyn ControlState>,
    control: X25519KeyPair,
}

impl ControlServer {
    /// A server with the given state and control key.
    #[must_use]
    pub fn new(state: Arc<dyn ControlState>, control: X25519KeyPair) -> Self {
        Self { state, control }
    }

    /// The control key's public key, the one `/key` hands out.
    #[must_use]
    pub fn public_key(&self) -> MachineKey {
        MachineKey(self.control.public.to_bytes())
    }

    /// Serves the outer HTTP server until the listener fails.
    ///
    /// Each connection is served on its own task; the `/ts2021` upgrade
    /// hijacks its connection and serves HTTP/2 over the Noise tunnel.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(%error, "the outer listener could not accept");
                    continue;
                }
            };
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |request: Request<Incoming>| {
                    let server = Arc::clone(&server);
                    async move { Ok::<_, Infallible>(server.route(request, peer)) }
                });
                // `with_upgrades`: the connection has to let the `/ts2021`
                // request take it over once the 101 is written.
                if let Err(error) = http1::Builder::new()
                    .serve_connection(io, service)
                    .with_upgrades()
                    .await
                {
                    tracing::debug!(%peer, %error, "the outer connection ended");
                }
            });
        }
    }

    /// The routes of the outer server.
    fn route(&self, request: Request<Incoming>, peer: SocketAddr) -> Response<RespBody> {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        tracing::debug!(%method, %path, %peer, "a request on the outer server");

        match (method.as_str(), path.as_str()) {
            ("GET", "/key") => self.key(&request),
            ("POST", TS2021_UPGRADE_PATH) => self.upgrade(request, peer),
            ("GET", TS2021_UPGRADE_PATH) => {
                // The WebSocket variant of the upgrade is the browser
                // client's; the native client uses the POST above.
                routes::go_http_error(
                    StatusCode::NOT_IMPLEMENTED,
                    "the WebSocket ts2021 upgrade is not implemented",
                )
            }
            ("HEAD", "/machine/ping-response") => routes::ping_response(
                request.method(),
                request.uri(),
                &self.ping_ctx(),
                self.state.as_ref(),
            ),
            _ => routes::go_http_error(StatusCode::NOT_FOUND, "not found"),
        }
    }

    /// `GET /key?v=<capver>`: the control plane's public key.
    ///
    /// Go's `KeyHandler` (`hscontrol/handlers.go:220-268`): the key is only
    /// disclosed to a client this server could complete a handshake with, so
    /// a capability version below the floor is refused.
    fn key(&self, request: &Request<Incoming>) -> Response<RespBody> {
        // A browser client reads `/key` from another origin. The key is
        // public and no credential is involved.
        let version = match parse_capability_version(request.uri().query()) {
            Ok(version) => version,
            Err(message) => {
                return with_cors(routes::go_http_error(StatusCode::BAD_REQUEST, &message));
            }
        };
        if version < MIN_SUPPORTED_CAPABILITY_VERSION {
            tracing::warn!(
                version = version.as_i64(),
                "the key is not disclosed: the client is too old"
            );
            return with_cors(routes::go_http_error(
                StatusCode::BAD_REQUEST,
                "unsupported client version",
            ));
        }

        let response = OverTLSPublicKeyResponse {
            legacy_public_key: MachineKey::default(),
            public_key: self.public_key(),
        };
        let mut body = tailcfg_rs::go_json::to_vec(&response).unwrap_or_default();
        // Go's `json.NewEncoder(writer).Encode` writes a newline behind the
        // document.
        body.push(b'\n');
        with_cors(routes::json_response(StatusCode::OK, body))
    }

    /// `POST /ts2021`: the upgrade to the Noise tunnel.
    ///
    /// Go's `NoiseUpgradeHandler` (`hscontrol/noise.go:98-160`) and
    /// `controlhttpserver.AcceptHTTP`
    /// (`control/controlhttp/controlhttpserver/controlhttpserver.go:38-128`).
    fn upgrade(&self, mut request: Request<Incoming>, peer: SocketAddr) -> Response<RespBody> {
        let upgrade = header(&request, "upgrade")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if upgrade.is_empty() {
            // This probably means the server runs behind a reverse proxy that
            // does not pass the upgrade through.
            tracing::warn!("the ts2021 request has no upgrade header");
            return routes::go_http_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error");
        }
        if upgrade == "websocket" {
            return routes::go_http_error(
                StatusCode::NOT_IMPLEMENTED,
                "the WebSocket ts2021 upgrade is not implemented",
            );
        }
        if upgrade != UPGRADE_HEADER_VALUE {
            return routes::go_http_error(StatusCode::BAD_REQUEST, "unknown next protocol");
        }

        let Some(handshake) = header(&request, HANDSHAKE_HEADER_NAME) else {
            return routes::go_http_error(
                StatusCode::BAD_REQUEST,
                "missing Tailscale handshake header",
            );
        };
        let Ok(initiation) = base64::engine::general_purpose::STANDARD.decode(handshake.trim())
        else {
            return routes::go_http_error(
                StatusCode::BAD_REQUEST,
                "invalid tailscale handshake header",
            );
        };

        // From here on the connection is hijacked: the response is a 101 and
        // the connection becomes a Noise session
        // (`controlhttpserver.go:88-99`).
        let on_upgrade = hyper::upgrade::on(&mut request);
        let control = self.control.clone();
        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            let upgraded = match on_upgrade.await {
                Ok(upgraded) => upgraded,
                Err(error) => {
                    tracing::warn!(%peer, %error, "the connection could not be upgraded");
                    return;
                }
            };
            if let Err(error) =
                noise_session(HyperIo::new(upgraded), initiation, control, state, peer).await
            {
                tracing::debug!(%peer, %error, "the noise session ended");
            }
        });

        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("Upgrade", UPGRADE_HEADER_VALUE)
            .header("Connection", "upgrade")
            .body(routes::empty_body())
            .unwrap_or_else(|_| Response::new(routes::empty_body()))
    }

    /// The context of the ping route, which the outer server serves without
    /// a Noise session.
    fn ping_ctx(&self) -> TunnelCtx {
        TunnelCtx {
            machine_key: MachineKey::default(),
            peer: SocketAddr::from(([0, 0, 0, 0], 0)),
            cap_version: CapabilityVersion::default(),
        }
    }
}

/// Writes an unauthenticated error frame to a connection that has not
/// become a Noise session, as Go's `sendErr` does, and closes it.
async fn send_error_frame<T>(io: &mut T, message: &str) -> Result<()>
where
    T: tokio::io::AsyncWrite + Unpin,
{
    io.write_all(&noise::error_frame(message)).await?;
    io.flush().await?;
    let _ = io.shutdown().await;
    Ok(())
}

/// The Noise session of one upgraded connection: the handshake, the early
/// payload and then the HTTP/2 server of the tunnel.
async fn noise_session<T>(
    mut upgraded: T,
    initiation: Vec<u8>,
    control: X25519KeyPair,
    state: Arc<dyn ControlState>,
    peer: SocketAddr,
) -> Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // Everything that goes wrong before the session exists is told to the
    // client in a cleartext error frame, the mechanism `controlbase.Server`'s
    // `sendErr` exists for (`control/controlbase/handshake.go`): the client
    // reports it as `server error: %q` instead of a reset.
    let parsed = match noise::parse_initiation(&initiation) {
        Ok(parsed) => parsed,
        Err(error) => {
            send_error_frame(&mut upgraded, &error.message()).await?;
            return Ok(());
        }
    };

    // The version floor. headscale enforces it in `earlyNoise`
    // (`hscontrol/noise.go:249-252`), that is *after* the handshake, and
    // then drops the hijacked connection without uncorking, so the client
    // only sees a reset. This port enforces it *before* the handshake and
    // answers with an unauthenticated error frame: same policy, better
    // diagnostics.
    if CapabilityVersion(i64::from(parsed.version)) < MIN_SUPPORTED_CAPABILITY_VERSION {
        let message = format!(
            "unsupported client version: client capability version {} is below the minimum {}",
            parsed.version,
            MIN_SUPPORTED_CAPABILITY_VERSION.as_i64()
        );
        tracing::warn!(%peer, %message, "the handshake is refused");
        send_error_frame(&mut upgraded, &message).await?;
        return Ok(());
    }

    let handshake = match noise::responder_handshake(&parsed, &control) {
        Ok(handshake) => handshake,
        Err(error) => {
            tracing::warn!(%peer, %error, "the handshake is refused");
            send_error_frame(&mut upgraded, &error.message()).await?;
            return Ok(());
        }
    };

    // The response message of the handshake goes on the wire *in the clear*,
    // before the session exists: the client reads its 51 bytes and only then
    // does every later byte become a record.
    upgraded.write_all(&handshake.response).await?;
    upgraded.flush().await?;

    let mut io = NoiseIo::new(upgraded, handshake.session, &[]);

    // The early payload, inside the Noise session, before the HTTP/2
    // handshake (`hscontrol/noise.go:249-268`).
    let early = tailcfg_rs::go_json::to_vec(&EarlyNoise {
        node_key_challenge: ChallengeKey(
            ts_keys::ChallengePublicKey::random()
                .to_x25519_dalek()
                .to_bytes(),
        ),
    })?;
    io.write_all(&noise::early_payload(&early)).await?;
    io.flush().await?;

    let ctx = TunnelCtx {
        machine_key: MachineKey(handshake.peer_machine_pub),
        peer,
        cap_version: CapabilityVersion(i64::from(parsed.version)),
    };
    tunnel::serve(io, ctx, state).await;
    Ok(())
}

/// The capability version of a `/key` request.
///
/// Go's `parseCapabilityVersion` (`hscontrol/handlers.go:145-158`).
fn parse_capability_version(query: Option<&str>) -> std::result::Result<CapabilityVersion, String> {
    let Some(query) = query else {
        return Err("capability version must be set".to_owned());
    };
    let mut value: Option<&str> = None;
    for pair in query.split('&') {
        let (key, val) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "v" {
            value = Some(val);
            break;
        }
    }
    let Some(value) = value else {
        return Err("capability version must be set".to_owned());
    };
    if value.is_empty() {
        return Err("capability version must be set".to_owned());
    }
    value
        .parse::<i64>()
        .map(CapabilityVersion)
        .map_err(|_| "invalid capability version".to_owned())
}

/// The value of a header, if it is there and it is text.
fn header(request: &Request<Incoming>, name: &str) -> Option<String> {
    request
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// Adds the CORS header the Go original sets on `/key`.
fn with_cors(mut response: Response<RespBody>) -> Response<RespBody> {
    response.headers_mut().insert(
        "Access-Control-Allow-Origin",
        hyper::header::HeaderValue::from_static("*"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capability_version_is_parsed() {
        assert_eq!(
            parse_capability_version(Some("v=150")),
            Ok(CapabilityVersion(150))
        );
        assert_eq!(
            parse_capability_version(Some("v=150&x=1")),
            Ok(CapabilityVersion(150))
        );
        assert_eq!(
            parse_capability_version(Some("v=")),
            Err("capability version must be set".to_owned())
        );
        assert_eq!(
            parse_capability_version(Some("x=1")),
            Err("capability version must be set".to_owned())
        );
        assert_eq!(
            parse_capability_version(None),
            Err("capability version must be set".to_owned())
        );
        assert_eq!(
            parse_capability_version(Some("v=abc")),
            Err("invalid capability version".to_owned())
        );
    }
}
