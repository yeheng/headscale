//! The HTTP/2 server that runs *inside* one Noise tunnel, plus the two
//! `/machine/*` handlers a real client needs.
//!
//! `hscontrol/noise.go:139-243`: a private router served over a one-connection
//! listener with unencrypted HTTP/2 (`Protocols.SetUnencryptedHTTP2(true)`),
//! because Noise already encrypts. The Go client mirrors it with
//! `tr.Protocols.SetUnencryptedHTTP2(true)` and `DialTLSContext` returning the
//! Noise conn (`control/ts2021/client.go:161-176`).

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::log;
use crate::mapper;
use crate::noise::NoiseIo;
use crate::state::State;
use crate::tailcfg::{
    Login, MapRequest, MIN_SUPPORTED_CAPABILITY_VERSION, RegisterRequest, RegisterResponse, User,
};
use crate::zstdframe;

/// `hscontrol/noise.go:78`
const NOISE_BODY_LIMIT: usize = 1024 * 1024;

pub type RespBody = BoxBody<Bytes, io::Error>;

#[derive(Clone, Debug)]
pub struct TunnelCtx {
    /// The Noise session's peer `key.MachinePublic`, as `mkey:<hex>`.
    pub machine_key: String,
    pub peer: SocketAddr,
    /// The capability version from the cleartext initiation header.
    pub cap_version: u16,
}

/// Serve HTTP/2 over one Noise tunnel. Returns when the connection ends.
pub async fn serve(io: NoiseIo<TcpStream>, ctx: TunnelCtx, st: Arc<State>) {
    let io = TokioIo::new(io);
    let peer = ctx.peer;
    let svc = service_fn(move |req: Request<Incoming>| {
        let ctx = ctx.clone();
        let st = Arc::clone(&st);
        async move { Ok::<_, Infallible>(handle(req, ctx, st).await) }
    });
    let mut builder = http2::Builder::new(TokioExecutor::new());
    // The long-poll map stream must not be cut; hyper's defaults are fine
    // because no header-read timeout is configured.
    builder.max_concurrent_streams(None);
    if let Err(e) = builder.serve_connection(io, svc).await {
        log!("tunnel: http2 connection from {peer} ended: {e}");
    }
}

async fn handle(
    req: Request<Incoming>,
    ctx: TunnelCtx,
    st: Arc<State>,
) -> Response<RespBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    log!(
        "tunnel: {} {} (machine={} capver={})",
        method,
        path,
        ctx.machine_key,
        ctx.cap_version
    );

    match (method.as_str(), path.as_str()) {
        ("POST", "/machine/register") => register(req, ctx, st).await,
        ("POST", "/machine/map") => map(req, ctx, st).await,
        _ => {
            // `hscontrol/noise.go:206-219` — everything else is a 501.
            text_response(
                StatusCode::NOT_IMPLEMENTED,
                "Not implemented yet".to_string(),
            )
        }
    }
}

async fn read_body(body: Incoming) -> Result<Bytes, String> {
    Limited::new(body, NOISE_BODY_LIMIT)
        .collect()
        .await
        .map(|c| c.to_bytes())
        .map_err(|e| format!("reading request body: {e}"))
}

fn full(body: Bytes) -> RespBody {
    Full::new(body).map_err(|e| match e {}).boxed()
}

fn text_response(status: StatusCode, msg: String) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(full(Bytes::from(msg)))
        .expect("build response")
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(full(Bytes::from(body)))
        .expect("build response")
}

// ---------------------------------------------------------------------------
// POST /machine/register
// ---------------------------------------------------------------------------

async fn register(
    req: Request<Incoming>,
    ctx: TunnelCtx,
    st: Arc<State>,
) -> Response<RespBody> {
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return text_response(StatusCode::BAD_REQUEST, e),
    };
    log!(
        "tunnel: register request ({} bytes): {}",
        body.len(),
        String::from_utf8_lossy(&body)
    );

    let rr: RegisterRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            // headscale keeps decode errors in an HTTP 200 with
            // `RegisterResponse.Error` so controlclient surfaces the text.
            log!("tunnel: register decode failed: {e}");
            return json_response(
                StatusCode::OK,
                serde_json::to_vec(&RegisterResponse {
                    error: format!("decoding RegisterRequest: {e}"),
                    ..Default::default()
                })
                .expect("encode"),
            );
        }
    };

    // `rejectUnsupported` (`hscontrol/noise.go:293-313`) — before anything is
    // written or stored.
    if rr.version < MIN_SUPPORTED_CAPABILITY_VERSION {
        let msg = format!(
            "unsupported client version: client capability version {} is below the minimum {}",
            rr.version, MIN_SUPPORTED_CAPABILITY_VERSION
        );
        log!("tunnel: register rejected: {msg}");
        return text_response(StatusCode::BAD_REQUEST, msg);
    }

    let auth_key = rr.auth.as_ref().map(|a| a.auth_key.as_str()).unwrap_or("");
    let hostname = rr
        .hostinfo
        .as_ref()
        .map(|h| h.hostname.clone())
        .unwrap_or_default();

    // Logout: a past expiry wins even when an auth key is present
    // (`hscontrol/auth.go:64-100`). Not exercised by the spike's happy path.
    if let Some(exp) = rr.expiry.as_deref() {
        if !exp.starts_with("0001-01-01") && !exp.is_empty() {
            log!("tunnel: register carries Expiry={exp} (logout path is not implemented)");
        }
    }

    let node = if auth_key.is_empty() {
        // `Auth == nil` + known NodeKey: a restarting tailscaled
        // (`hscontrol/auth.go:102-152`).
        match st.get_and_validate(&rr.node_key, &ctx.machine_key) {
            Some(n) => {
                log!(
                    "tunnel: register without auth for existing node {} (restart)",
                    n.id
                );
                n
            }
            None => {
                let msg =
                    "received register request with no auth, and no existing node".to_string();
                log!("tunnel: register refused: {msg}");
                return json_response(StatusCode::OK, reg_err(&msg));
            }
        }
    } else if auth_key != st.cfg.auth_key {
        // `handleRegisterWithAuthKey` -> 401 -> HTTP 200 + RegisterResponse.Error
        // (`hscontrol/auth.go:508-535`, `hscontrol/noise.go:1085-1113`).
        let msg = "invalid pre auth key".to_string();
        log!("tunnel: register refused: {msg}");
        return json_response(StatusCode::OK, reg_err(&msg));
    } else {
        match st.register(&rr.node_key, &ctx.machine_key, &hostname, rr.hostinfo.clone()) {
            Ok(n) => {
                log!(
                    "tunnel: registered node id={} node_key={} machine_key={} hostname={} addrs={:?} (spike now knows {} node(s))",
                    n.id,
                    n.node_key,
                    n.machine_key,
                    n.hostname,
                    n.addresses(),
                    st.count()
                );
                n
            }
            Err(e) => {
                log!("tunnel: register refused: {e}");
                return json_response(StatusCode::OK, reg_err(&e));
            }
        }
    };

    let resp = RegisterResponse {
        user: User {
            id: node.user_id,
            display_name: st.cfg.user_display.clone(),
            profile_pic_url: String::new(),
            created: Some(mapper::go_time(node.created)),
        },
        login: Login {
            id: node.user_id,
            provider: String::new(),
            login_name: st.cfg.user_login.clone(),
            display_name: st.cfg.user_display.clone(),
            profile_pic_url: String::new(),
        },
        node_key_expired: false,
        machine_authorized: true,
        auth_url: String::new(),
        node_key_signature: None,
        error: String::new(),
    };
    let body = serde_json::to_vec(&resp).expect("encode RegisterResponse");
    log!(
        "tunnel: register response ({} bytes): {}",
        body.len(),
        String::from_utf8_lossy(&body)
    );
    json_response(StatusCode::OK, body)
}

fn reg_err(msg: &str) -> Vec<u8> {
    serde_json::to_vec(&RegisterResponse {
        error: msg.to_string(),
        ..Default::default()
    })
    .expect("encode")
}

// ---------------------------------------------------------------------------
// POST /machine/map
// ---------------------------------------------------------------------------

async fn map(req: Request<Incoming>, ctx: TunnelCtx, st: Arc<State>) -> Response<RespBody> {
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return text_response(StatusCode::BAD_REQUEST, e),
    };
    log!(
        "tunnel: map request ({} bytes): {}",
        body.len(),
        String::from_utf8_lossy(&body)
    );

    let mr: MapRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return text_response(StatusCode::BAD_REQUEST, format!("decoding: {e}")),
    };

    if mr.version < MIN_SUPPORTED_CAPABILITY_VERSION {
        let msg = format!(
            "unsupported client version: client capability version {} is below the minimum {}",
            mr.version, MIN_SUPPORTED_CAPABILITY_VERSION
        );
        log!("tunnel: map rejected: {msg}");
        return text_response(StatusCode::BAD_REQUEST, msg);
    }

    // `getAndValidateNode` — a 404 is read by clients >= 1.106 as removal from
    // the tailnet (`hscontrol/noise.go:826-840`).
    let Some(_node) = st.get_and_validate(&mr.node_key, &ctx.machine_key) else {
        log!(
            "tunnel: map 404: node_key={} machine_key={}",
            mr.node_key,
            ctx.machine_key
        );
        return text_response(StatusCode::NOT_FOUND, "node not found".to_string());
    };
    let node = st
        .update_from_map_request(
            &mr.node_key,
            &mr.disco_key,
            mr.endpoints.clone(),
            mr.hostinfo.clone(),
        )
        .expect("node was just validated");
    log!(
        "tunnel: map for node id={} disco={} endpoints={:?} stream={} omit_peers={} compress={:?} keepalive={}",
        node.id,
        node.disco_key,
        node.endpoints,
        mr.stream,
        mr.omit_peers,
        mr.compress,
        mr.keep_alive
    );

    // Lite/endpoint update: `!Stream && OmitPeers` -> a bare 200
    // (`hscontrol/poll.go:141-168`).
    if !mr.stream && mr.omit_peers {
        log!("tunnel: map lite endpoint update -> bare 200");
        return Response::builder()
            .status(StatusCode::OK)
            .body(full(Bytes::new()))
            .expect("build response");
    }

    let (tx, rx) = mpsc::channel::<Bytes>(8);
    let compress = mr.compress.clone();
    let st2 = Arc::clone(&st);
    tokio::spawn(async move {
        map_stream(tx, node, st2, compress).await;
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(ChanBody { rx }.boxed())
        .expect("build response")
}

/// `mapSession.serveLongPoll` reduced to its essence: one full map response,
/// then keep-alives until the client goes away.
async fn map_stream(
    tx: mpsc::Sender<Bytes>,
    node: crate::state::Node,
    st: Arc<State>,
    compress: String,
) {
    let resp = mapper::full_map_response(&node, &st.cfg, Utc::now());
    let json = serde_json::to_vec(&resp).expect("encode MapResponse");
    log!(
        "tunnel: map response #1 ({} bytes json): {}",
        json.len(),
        String::from_utf8_lossy(&json)
    );
    let frame = zstdframe::frame(&json, &compress);
    log!(
        "tunnel: map response #1 framed: {} bytes ({} prefix + {} body, compress={:?})",
        frame.len(),
        4,
        frame.len() - 4,
        compress
    );
    if tx.send(Bytes::from(frame)).await.is_err() {
        log!("tunnel: client closed the map stream before the first response");
        return;
    }

    // `{"KeepAlive":true}` — the client memoises its compressed bytes
    // (`controlclient/direct.go:1461`), so the encoding must be stable.
    let ka_json = br#"{"KeepAlive":true}"#;
    let ka = zstdframe::frame(ka_json, &compress);
    let period = Duration::from_secs(st.cfg.keepalive_secs);
    let mut n: u64 = 0;
    loop {
        tokio::time::sleep(period).await;
        n += 1;
        if tx.send(Bytes::from(ka.clone())).await.is_err() {
            log!("tunnel: map stream for node {} ended after {n} keep-alives", node.id);
            return;
        }
        log!("tunnel: map keep-alive #{n} sent to node {}", node.id);
    }
}

/// A body that emits one DATA frame per chunk, so each map response frame is
/// flushed on its own instead of being coalesced.
struct ChanBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChanBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}
