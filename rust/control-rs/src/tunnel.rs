//! The HTTP/2 server that runs *inside* one Noise tunnel, and the machine
//! routes it serves.
//!
//! Go's `hscontrol/noise.go:139-243` serves a private router over the
//! hijacked connection, with unencrypted HTTP/2 (`Protocols.SetUnencryptedHTTP2(true)`),
//! because Noise already encrypts. The Go client mirrors it with
//! `tr.Protocols.SetUnencryptedHTTP2(true)` and a `DialTLSContext` that
//! returns the Noise connection (`control/ts2021/client.go:161-176`).

use std::collections::hash_map::RandomState;
use std::convert::Infallible;
use std::hash::{BuildHasher, Hasher};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use chrono::Local;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tailcfg_rs::{MapRequest, MapResponse};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::mapper;
use crate::noise::NoiseIo;
use crate::routes::{self, RespBody, TunnelCtx};
use crate::state::{Change, ControlState, MapKind, NodeView};
use crate::zstdframe;

/// Serves HTTP/2 over one Noise tunnel. Returns when the connection ends.
pub async fn serve<T>(io: NoiseIo<T>, ctx: TunnelCtx, state: Arc<dyn ControlState>)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(io);
    let service = service_fn(move |request: Request<Incoming>| {
        let ctx = ctx.clone();
        let state = Arc::clone(&state);
        async move { Ok::<_, Infallible>(handle(request, ctx, state).await) }
    });
    let mut builder = http2::Builder::new(TokioExecutor::new());
    // The long poll must not be cut: no header read timeout is configured,
    // and the defaults of hyper do not have one.
    builder.max_concurrent_streams(None);
    if let Err(error) = builder.serve_connection(io, service).await {
        tracing::debug!(error = ?error, "the HTTP/2 connection of the tunnel ended");
    }
}

/// The routes of the tunnel, as Go mounts them (`hscontrol/noise.go:163-187`)
/// with the answers of its router, chi: a path it knows with a method it does
/// not is a 405 with no body, a path it does not know is a 404.
async fn handle<B>(
    request: Request<B>,
    ctx: TunnelCtx,
    state: Arc<dyn ControlState>,
) -> Response<RespBody>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    tracing::debug!(
        %method,
        %path,
        machine = %ctx.machine_key,
        "a request on the tunnel"
    );

    match path.as_str() {
        "/machine/register" => post(&method, || register(request, ctx, state)).await,
        "/machine/map" => post(&method, || map(request, ctx, state)).await,
        "/machine/set-dns" => post(&method, || set_dns(request, &ctx, state.as_ref())).await,
        "/machine/c2n-response" => {
            post(&method, || c2n_response(request, &ctx, state.as_ref())).await
        }
        p if p.starts_with("/machine/ssh/action/") => {
            // `SSHActionHandler`: the SSH policy check. It needs the policy,
            // which is not ported yet; the client reads this as a refusal.
            tracing::warn!(%path, "the SSH action check is not ported yet");
            routes::go_http_error(StatusCode::NOT_IMPLEMENTED, "Not implemented yet")
        }
        "/machine/whoami" => get(&method, not_implemented),
        "/machine/set-device-attr" => patch(&method, not_implemented),
        "/machine/audit-log"
        | "/machine/id-token"
        | "/machine/feature/query"
        | "/machine/update-health"
        | "/machine/c2n" => {
            if method == "POST" {
                not_implemented()
            } else {
                method_not_allowed()
            }
        }
        p if p.starts_with("/machine/webclient") => {
            // An empty sub-router in Go: nothing below it.
            not_found()
        }
        _ => not_found(),
    }
}

/// The answer of a route the Go original has not implemented.
fn not_implemented() -> Response<RespBody> {
    tracing::trace!("not implemented handler hit");
    routes::go_http_error(StatusCode::NOT_IMPLEMENTED, "Not implemented yet")
}

/// chi's 404: `http.NotFound`.
fn not_found() -> Response<RespBody> {
    routes::go_http_error(StatusCode::NOT_FOUND, "404 page not found")
}

/// chi's 405: the status, and no body.
fn method_not_allowed() -> Response<RespBody> {
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .body(routes::empty_body())
        .unwrap_or_else(|_| Response::new(routes::empty_body()))
}

async fn post<F, Fut>(method: &str, handler: F) -> Response<RespBody>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Response<RespBody>>,
{
    if method == "POST" {
        handler().await
    } else {
        method_not_allowed()
    }
}

fn get(method: &str, handler: fn() -> Response<RespBody>) -> Response<RespBody> {
    if method == "GET" {
        handler()
    } else {
        method_not_allowed()
    }
}

fn patch(method: &str, handler: fn() -> Response<RespBody>) -> Response<RespBody> {
    if method == "PATCH" {
        handler()
    } else {
        method_not_allowed()
    }
}

/// Reads a request body, with the limit the Go original sets, and answers a
/// body that does not fit the way it does.
async fn body_of<B>(request: Request<B>) -> std::result::Result<Bytes, Response<RespBody>>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let body = request.into_body().map_err(std::io::Error::other).boxed();
    match routes::read_body(body).await {
        Ok(body) => Ok(body),
        Err(error) => Err(routes::go_http_error(
            StatusCode::BAD_REQUEST,
            &error.to_string(),
        )),
    }
}

/// `POST /machine/c2n-response?id=<c2n id>`: the answer of a node to a c2n
/// request the server sent it.
///
/// Go's `C2NResponseHandler` (`hscontrol/noise.go`): the request must be open,
/// its target must be the node of this session, the body may be 64 KiB, and
/// the answer is a 204.
async fn c2n_response<B>(
    request: Request<B>,
    ctx: &TunnelCtx,
    state: &dyn ControlState,
) -> Response<RespBody>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let Some(c2n_id) = query_param(request.uri(), "id") else {
        return routes::go_http_error(StatusCode::BAD_REQUEST, "missing c2n ID");
    };
    let Some(node_id) = state.c2n_target(&c2n_id) else {
        return routes::go_http_error(StatusCode::NOT_FOUND, "unknown or expired c2n request");
    };
    let Some(node) = state.node_by_id(node_id) else {
        return routes::go_http_error(StatusCode::NOT_FOUND, "node not found");
    };
    if node.machine_key != ctx.machine_key {
        return routes::go_http_error(
            StatusCode::UNAUTHORIZED,
            "node exists with a different machine key",
        );
    }
    let body = request.into_body().map_err(std::io::Error::other).boxed();
    let bytes = match http_body_util::Limited::new(body, MAX_C2N_RESPONSE_BYTES)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(error) => {
            // `http.MaxBytesError` is a 413 in Go.
            let status = if error.to_string().contains("length limit") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            return routes::go_http_error(status, "reading c2n response");
        }
    };
    if !state.complete_c2n(&c2n_id, &bytes) {
        return routes::go_http_error(StatusCode::NOT_FOUND, "unknown or expired c2n request");
    }
    routes::empty_response(StatusCode::NO_CONTENT)
}

/// The value of a query parameter.
fn query_param(uri: &hyper::Uri, name: &str) -> Option<String> {
    uri.query()?.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| value.to_owned())
    })
}

/// `POST /machine/set-dns`: the ACME DNS-01 challenge record.
async fn set_dns<B>(
    request: Request<B>,
    ctx: &TunnelCtx,
    state: &dyn ControlState,
) -> Response<RespBody>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let body = match body_of(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    routes::set_dns(body, ctx, state)
}

/// `POST /machine/register`.
async fn register<B>(
    request: Request<B>,
    ctx: TunnelCtx,
    state: Arc<dyn ControlState>,
) -> Response<RespBody>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let body = match body_of(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    routes::register(body, &ctx, state.as_ref())
}

/// `hscontrol/types/const.go:34`: the most endpoints a client may report.
pub const MAX_ENDPOINTS: usize = 256;

/// `hscontrol/noise.go:336`: the largest answer a node may give to a c2n request.
pub const MAX_C2N_RESPONSE_BYTES: usize = 64 << 10;

/// `POST /machine/map`: the netmap.
///
/// Go's `PollNetMapHandler` (`hscontrol/noise.go:830-905`).
///
/// The node is looked up by the node key of the request, and the machine key
/// of the Noise session has to be the one the node registered with. A 404
/// ends the client's session — clients read a map 404 as removal from the
/// tailnet — so a node that still exists must never be answered with one.
///
/// A request that does not stream is the "lite" update the client sends to
/// report its endpoints without breaking the long poll it holds
/// (`mapSession.serve`, `hscontrol/poll.go:161-170`): the node is updated
/// and the answer is a bare 200.
pub(crate) async fn map<B>(
    request: Request<B>,
    ctx: TunnelCtx,
    state: Arc<dyn ControlState>,
) -> Response<RespBody>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let body = match body_of(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };

    let mut map_request: MapRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => {
            tracing::warn!(%error, "the map request could not be decoded");
            return routes::go_http_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal server error",
            );
        }
    };

    if !routes::is_supported_version(map_request.version) {
        tracing::warn!(
            version = map_request.version.as_i64(),
            machine = %ctx.machine_key,
            "unsupported client connected"
        );
        return routes::go_http_error(
            StatusCode::BAD_REQUEST,
            &routes::unsupported_version_message(map_request.version),
        );
    }

    // Go's `getAndValidateNode` (`hscontrol/noise.go:1119-1136`).
    let Some(node) = state.node_by_node_key(&map_request.node_key) else {
        tracing::warn!(node_key = %map_request.node_key, "the map request names an unknown node");
        return routes::go_http_error(StatusCode::NOT_FOUND, "node not found");
    };
    if node.machine_key != ctx.machine_key {
        tracing::warn!(
            node = node.id.as_i64(),
            "the map request's node key belongs to another machine key"
        );
        return routes::go_http_error(
            StatusCode::NOT_FOUND,
            "node key in request does not match the one associated with this machine key",
        );
    }

    // The endpoints, the routes and the host information are cut to size.
    if let Some(endpoints) = map_request.endpoints.as_mut() {
        endpoints.truncate(MAX_ENDPOINTS);
    }
    if let Some(types) = map_request.endpoint_types.as_mut() {
        types.truncate(MAX_ENDPOINTS);
    }
    for endpoint in map_request.endpoints.iter().flatten() {
        // An address with a zone cannot be dialled by a peer.
        if endpoint.contains('%') {
            return routes::go_http_error(
                StatusCode::BAD_REQUEST,
                "endpoint must not include an IPv6 zone",
            );
        }
    }
    if let Some(hostinfo) = map_request.hostinfo.as_mut() {
        if let Some(ips) = hostinfo.routable_ips.as_mut()
            && ips.len() > routes::MAX_ROUTABLE_IPS
        {
            tracing::warn!(
                node = node.id.as_i64(),
                count = ips.len(),
                "client announced too many routes, keeping the first {}",
                routes::MAX_ROUTABLE_IPS
            );
            ips.truncate(routes::MAX_ROUTABLE_IPS);
        }
        if let Some(net_info) = hostinfo.net_info.as_mut() {
            net_info.derp_latency = None;
        }
    }
    if let Err(reason) = routes::validate_hostinfo(map_request.hostinfo.as_ref()) {
        return routes::go_http_error(StatusCode::PAYLOAD_TOO_LARGE, &reason);
    }
    map_request.debug_flags = None;

    tracing::debug!(
        node = node.id.as_i64(),
        stream = map_request.stream,
        omit_peers = map_request.omit_peers,
        endpoints = map_request.endpoints.as_ref().map_or(0, Vec::len),
        "a map request"
    );

    let Some(node) = state.update_from_map_request(&node, &map_request) else {
        return routes::go_http_error(StatusCode::NOT_FOUND, "node not found");
    };

    // A request that does not stream: the node is updated, nothing is sent.
    if !map_request.stream {
        return routes::empty_response(StatusCode::OK);
    }

    let (tx, rx) = mpsc::channel::<Bytes>(8);
    let compress = map_request.compress.clone();
    tokio::spawn(async move {
        map_stream(tx, node, state, compress).await;
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(ChanBody { rx }.boxed())
        .unwrap_or_else(|_| Response::new(routes::empty_response(StatusCode::OK).into_body()))
}

pub use crate::state::KEEP_ALIVE_INTERVAL;

/// `hscontrol/poll.go:71`: the jitter a session adds to the interval, so
/// that the keep-alives of a tailnet do not fall on the same instant. Go
/// draws it from `math/rand`; the port draws it from the standard library's
/// randomly seeded hasher, which is as weak and as fine.
fn keep_alive_with_jitter(base: Duration) -> Duration {
    const JITTER_MS: u64 = 9000;
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(u64::from(std::process::id()));
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_nanos())
            .unwrap_or_default(),
    );
    base + Duration::from_millis(hasher.finish() % JITTER_MS)
}

/// The map stream: the full map, then the deltas and the keep-alives.
///
/// Go's `mapSession.serveLongPoll` (`hscontrol/poll.go:170-330`). The
/// keep-alive clock starts again after every response the session writes
/// (`resetKeepAlive`), so a busy session never sends one.
async fn map_stream(
    tx: mpsc::Sender<Bytes>,
    node: NodeView,
    state: Arc<dyn ControlState>,
    compress: String,
) {
    let keep_alive = keep_alive_with_jitter(state.keep_alive());

    let full = mapper::full_map(state.as_ref(), &node, Local::now().fixed_offset());
    state.map_response_built(node.id, MapKind::Full, &full);
    if !send_response(&tx, &full, &compress).await {
        tracing::debug!("the client closed the map stream before the first response");
        return;
    }

    // The keep-alive bytes are encoded once: the client memoises them
    // (`control/controlclient/direct.go:1461`), so they have to be stable.
    let keep_alive_response = MapResponse {
        keep_alive: true,
        ..Default::default()
    };
    let keep_alive_frame = match frame_of(&keep_alive_response, &compress) {
        Ok(frame) => frame,
        Err(error) => {
            tracing::error!(%error, "the keep-alive could not be encoded");
            return;
        }
    };

    let mut changes = state.changes();
    let mut next_keep_alive = tokio::time::Instant::now() + keep_alive;

    loop {
        tokio::select! {
            () = tokio::time::sleep_until(next_keep_alive) => {
                tracing::debug!(node = node.id.as_i64(), bytes = keep_alive_frame.len(), "a keep-alive");
                if tx.send(Bytes::from(keep_alive_frame.clone())).await.is_err() {
                    tracing::debug!(node = node.id.as_i64(), "the map stream ended");
                    return;
                }
                next_keep_alive = tokio::time::Instant::now() + keep_alive;
            }
            change = changes.recv() => {
                let Some(change) = change else {
                    tracing::debug!("the state is gone; the map stream ends");
                    return;
                };
                let Some((kind, response)) = response_for(state.as_ref(), &node, change) else {
                    continue;
                };
                state.map_response_built(node.id, kind, &response);
                if !send_response(&tx, &response, &compress).await {
                    tracing::debug!(node = node.id.as_i64(), "the map stream ended");
                    return;
                }
                next_keep_alive = tokio::time::Instant::now() + keep_alive;
            }
        }
    }
}

/// The response a change calls for.
/// The response a change calls for, and its kind.
///
/// `None` when the change is not for this node: a pushed response is for one
/// node, and the feed is shared.
fn response_for(
    state: &dyn ControlState,
    node: &NodeView,
    change: Change,
) -> Option<(MapKind, MapResponse)> {
    let now = Local::now().fixed_offset();
    match change {
        Change::Push {
            node: target,
            response,
        } => (target == node.id).then_some((MapKind::Push, *response)),
        Change::Policy => Some((MapKind::Policy, mapper::policy_map(state, node, now))),
        Change::Node(id) => {
            let current = state.node_by_id(node.id).unwrap_or_else(|| node.clone());
            if id == node.id {
                // The node's own entry changed: a self response, without the
                // peers, so the node does not think it got a new peer list
                // (`hscontrol/mapper/mapper.go:281-296`).
                return Some((MapKind::SelfUpdate, mapper::self_map(state, &current, now)));
            }
            let peers = state.peers_for(node);
            let changed: Vec<NodeView> =
                peers.iter().filter(|peer| peer.id == id).cloned().collect();
            if changed.is_empty() {
                // The peer is gone.
                return Some((
                    MapKind::Change,
                    mapper::peers_removed_map(&[tailcfg_rs::NodeID(id.as_i64())], now),
                ));
            }
            Some((
                MapKind::Change,
                mapper::peers_changed_map(state, node, &changed, now),
            ))
        }
    }
}

/// Frames a response and sends it. `false` when the client is gone.
async fn send_response(tx: &mpsc::Sender<Bytes>, response: &MapResponse, compress: &str) -> bool {
    let frame = match frame_of(response, compress) {
        Ok(frame) => frame,
        Err(error) => {
            tracing::error!(%error, "the map response could not be encoded");
            return false;
        }
    };
    tx.send(Bytes::from(frame)).await.is_ok()
}

/// The framed bytes of a response.
fn frame_of(response: &MapResponse, compress: &str) -> crate::error::Result<Vec<u8>> {
    let json = tailcfg_rs::go_json::to_vec(response)?;
    zstdframe::frame(&json, compress)
}

/// A body that emits one DATA frame per chunk, so every map response frame
/// is flushed on its own instead of being coalesced.
struct ChanBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChanBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keep_alive_jitter_stays_inside_go_s_bounds() {
        for _ in 0..64 {
            let jittered = keep_alive_with_jitter(KEEP_ALIVE_INTERVAL);
            assert!(jittered >= KEEP_ALIVE_INTERVAL);
            assert!(jittered < KEEP_ALIVE_INTERVAL + Duration::from_millis(9000));
        }
    }
}
