//! The `/machine/*` routes, the ones that live inside the Noise tunnel.
//!
//! Go's `hscontrol/noise.go` mounts them on the router it serves over the
//! hijacked connection (`noise.go:139-243`):
//!
//! | route | what it does |
//! | --- | --- |
//! | `POST /machine/register` | the registration (`RegistrationHandler`) |
//! | `POST /machine/map` | the netmap (`PollNetMapHandler`) |
//! | `HEAD /machine/ping-response` | the answer to a ping the server asked for |
//! | `POST /machine/set-dns` | the ACME DNS-01 challenge record |
//!
//! Everything else is a 501, as in the Go original
//! (`hscontrol/noise.go:206-219`).

use std::net::SocketAddr;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Response, StatusCode};
use tailcfg_rs::{
    CapabilityVersion, MIN_SUPPORTED_CAPABILITY_VERSION, MachineKey, RegisterRequest,
    RegisterResponse,
};

use crate::error::Result;
use crate::state::{ControlState, NodeView, RegisterError, RegisteredNode, Registration};

/// The body of a response inside the tunnel.
pub type RespBody = BoxBody<Bytes, std::io::Error>;

/// `hscontrol/noise.go:78`: the maximum size of a request body.
///
/// The Noise handshake accepts any machine key without checking the
/// registration, so every route behind it is reachable without a credential.
pub const NOISE_BODY_LIMIT: usize = 1024 * 1024;

/// What the tunnel knows about the connection it serves.
#[derive(Clone, Debug)]
pub struct TunnelCtx {
    /// The machine key of the Noise session, the raw 32 bytes.
    ///
    /// This is the client's identity: it comes from the handshake and never
    /// from a request body (`hscontrol/noise.go:1119-1136`).
    pub machine_key: MachineKey,
    /// The address the client connected from.
    pub peer: SocketAddr,
    /// The capability version the client advertised in the handshake.
    pub cap_version: CapabilityVersion,
}

/// A JSON answer.
pub fn json_response(status: StatusCode, body: Vec<u8>) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(full(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(full(Bytes::new())))
}

/// An answer with no body at all.
pub fn empty_response(status: StatusCode) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .body(empty_body())
        .unwrap_or_else(|_| Response::new(empty_body()))
}

/// A body with no content.
pub fn empty_body() -> RespBody {
    full(Bytes::new())
}

fn full(body: Bytes) -> RespBody {
    Full::new(body).map_err(|never| match never {}).boxed()
}

/// Reads a request body, with the limit the Go original sets.
pub async fn read_body<B>(body: B) -> Result<Bytes>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    Limited::new(body, NOISE_BODY_LIMIT)
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .map_err(|error| crate::error::Error::Http(error.to_string()))
}

/// `hscontrol/types/const.go:28`: the longest hostname a client may report.
pub const MAX_HOSTNAME_LENGTH: usize = 255;
/// `hscontrol/types/const.go:36`: the most routes a client may announce.
pub const MAX_ROUTABLE_IPS: usize = 4096;
/// `hscontrol/types/const.go:35`: the most tags a client may ask for.
pub const MAX_REQUEST_TAGS: usize = 256;
/// `hscontrol/types/const.go:37`: the largest host information a client may send.
pub const MAX_HOSTINFO_SIZE: usize = 64 << 10;

/// The message the server sends when a client is too old.
///
/// Go's `unsupportedClientError` (`hscontrol/noise.go:236-238`), without the
/// client version the capability version maps to: that table is still in Go.
#[must_use]
pub fn unsupported_version_message(version: CapabilityVersion) -> String {
    format!(
        "unsupported client version: capability version {} is below the minimum {}",
        version.as_i64(),
        MIN_SUPPORTED_CAPABILITY_VERSION.as_i64()
    )
}

/// Whether the server can complete a handshake with a client of this
/// capability version.
///
/// Go's `isSupportedVersion`.
#[must_use]
pub fn is_supported_version(version: CapabilityVersion) -> bool {
    version >= MIN_SUPPORTED_CAPABILITY_VERSION
}

/// Checks the host information a client reports.
///
/// Go's `ValidateHostinfo` (`hscontrol/types/node.go`): the hostname, the
/// routes and the tags have their limits, and the rest has a size.
pub(crate) fn validate_hostinfo(
    hostinfo: Option<&tailcfg_rs::Hostinfo>,
) -> std::result::Result<(), String> {
    let Some(hostinfo) = hostinfo else {
        return Ok(());
    };
    if hostinfo.hostname.len() > MAX_HOSTNAME_LENGTH {
        return Err(format!(
            "hostinfo too large: hostname exceeds {MAX_HOSTNAME_LENGTH} bytes"
        ));
    }
    if hostinfo
        .routable_ips
        .as_ref()
        .is_some_and(|ips| ips.len() > MAX_ROUTABLE_IPS)
    {
        return Err(format!(
            "hostinfo too large: more than {MAX_ROUTABLE_IPS} routes"
        ));
    }
    if hostinfo
        .request_tags
        .as_ref()
        .is_some_and(|tags| tags.len() > MAX_REQUEST_TAGS)
    {
        return Err(format!(
            "hostinfo too large: more than {MAX_REQUEST_TAGS} requested tags"
        ));
    }
    let mut rest = hostinfo.clone();
    rest.routable_ips = None;
    rest.net_info = None;
    // Go marshals the rest and the network information separately, and each
    // has the limit on its own.
    let sizes = [
        tailcfg_rs::go_json::to_vec(&rest),
        match hostinfo.net_info.as_ref() {
            Some(net_info) => tailcfg_rs::go_json::to_vec(net_info),
            None => Ok(Vec::new()),
        },
    ];
    for encoded in sizes {
        let encoded = encoded.map_err(|error| format!("encoding hostinfo: {error}"))?;
        if encoded.len() > MAX_HOSTINFO_SIZE {
            return Err(format!(
                "hostinfo too large: {} bytes, limit {MAX_HOSTINFO_SIZE}",
                encoded.len()
            ));
        }
    }
    Ok(())
}

/// Checks the expiry a client asks for.
///
/// Go's `ValidateExpiry` (`hscontrol/types/node.go`): a time within the years
/// 0 to 9999. The time arrives as Go writes it, so it is checked as text: the
/// year is the first four digits.
fn validate_expiry(expiry: &str) -> std::result::Result<(), String> {
    if expiry_is_zero(expiry) {
        // The zero time, the year 1: what a client that wants no expiry sends.
        return Ok(());
    }
    let year: i32 = expiry
        .get(..4)
        .and_then(|year| year.parse().ok())
        .unwrap_or(10_000);
    if !(0..=9999).contains(&year) {
        return Err(format!(
            "key expiry is outside the years 0 to 9999 in UTC: {expiry}"
        ));
    }
    Ok(())
}

/// Whether the expiry is Go's zero time.
fn expiry_is_zero(expiry: &str) -> bool {
    crate::time::is_zero_time(expiry)
}

/// Whether an expiry is in the past.
///
/// The time is compared as text in the same zone and format when it can be:
/// Go's zero time is handled by the caller.
fn expiry_is_past(expiry: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(expiry)
        .is_ok_and(|time| time < chrono::Utc::now().fixed_offset())
}

/// What the registration handler knows about the request before it asks
/// the state: the decoded request, and the error of the decoding when it
/// failed, as Go's decoder leaves a partially filled request behind.
struct Decoded {
    request: RegisterRequest,
    error: Option<String>,
}

/// Decodes and normalises a register request the way Go's handler does
/// (`hscontrol/noise.go:1014-1050`).
fn decode_register_request(body: &[u8]) -> Decoded {
    let mut error = None;
    let mut request: RegisterRequest = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(decode) => {
            // Nothing was read: Go's decoder leaves the zero request behind
            // on a syntax error, and the capability floor refuses it.
            error = Some(format!("invalid RegisterRequest: {decode}"));
            RegisterRequest::default()
        }
    };

    if !request.followup.is_empty() {
        // A follow-up carries the node key and nothing else that could
        // change: the auth key is dropped, the host information is reduced.
        let hostinfo = request
            .hostinfo
            .as_ref()
            .map(|reported| tailcfg_rs::Hostinfo {
                hostname: reported.hostname.clone(),
                os: reported.os.clone(),
                request_tags: reported.request_tags.clone(),
                ..Default::default()
            });
        request = RegisterRequest {
            version: request.version,
            node_key: request.node_key,
            followup: request.followup.clone(),
            expiry: request.expiry.clone(),
            auth: request
                .auth
                .as_ref()
                .map(|_| tailcfg_rs::RegisterResponseAuth::default()),
            hostinfo,
            ..Default::default()
        };
    }
    if let Some(hostinfo) = request.hostinfo.as_mut() {
        if let Some(ips) = hostinfo.routable_ips.as_mut()
            && ips.len() > MAX_ROUTABLE_IPS
        {
            tracing::warn!(
                count = ips.len(),
                "client announced too many routes, keeping the first {MAX_ROUTABLE_IPS}"
            );
            ips.truncate(MAX_ROUTABLE_IPS);
        }
        if let Some(net_info) = hostinfo.net_info.as_mut() {
            net_info.derp_latency = None;
        }
    }
    if let Err(reason) = validate_hostinfo(request.hostinfo.as_ref())
        && error.is_none()
    {
        error = Some(reason);
    }
    Decoded { request, error }
}

/// The answer of a registration, as Go's `nodeToRegisterResponse` and its
/// siblings build it. `tailcfg.RegisterResponse` has no json tags, so every
/// field is on the wire and the signature is `null` until the tailnet has
/// key signing.
#[must_use]
pub fn register_response(registration: &Registration) -> RegisterResponse {
    match registration {
        Registration::Known(registered) => RegisterResponse {
            user: registered.user.clone().unwrap_or_default(),
            login: registered.login.clone().unwrap_or_default(),
            node_key_expired: registered.node.expired,
            machine_authorized: true,
            auth_url: String::new(),
            node_key_signature: None,
            error: String::new(),
        },
        Registration::Expired => RegisterResponse {
            node_key_expired: true,
            machine_authorized: true,
            ..Default::default()
        },
        Registration::LoggedOut => RegisterResponse {
            node_key_expired: true,
            ..Default::default()
        },
        Registration::NeedsAuth { auth_url } => RegisterResponse {
            auth_url: auth_url.clone(),
            ..Default::default()
        },
    }
}

/// A register response as the client receives it: the JSON and the newline
/// Go's `json.NewEncoder(writer).Encode` writes behind it.
fn register_body(response: &RegisterResponse) -> Vec<u8> {
    let mut body = answer(response);
    body.push(b'\n');
    body
}

fn register_json(status: StatusCode, response: &RegisterResponse) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(full(Bytes::from(register_body(response))))
        .unwrap_or_else(|_| Response::new(full(Bytes::new())))
}

/// A plain text answer the way Go's `http.Error` writes it: the message and
/// a newline, as `text/plain`.
pub fn go_http_error(status: StatusCode, message: &str) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("X-Content-Type-Options", "nosniff")
        .body(full(Bytes::from(format!("{message}\n"))))
        .unwrap_or_else(|_| Response::new(full(Bytes::new())))
}

/// `POST /machine/register`: the registration.
///
/// Go's `RegistrationHandler` (`hscontrol/noise.go:1006-1113`) over
/// `handleRegister` (`hscontrol/auth.go:51-139`).
///
/// The decision tree, in Go's order:
///
/// 1. a client below the capability floor is refused with a 400, before
///    anything else;
/// 2. a request that does not decode is answered with its error, as an HTTP
///    200 whose `Error` field carries the text;
/// 3. an expiry in the past is a logout: the node is expired, or told its key
///    expired if it is not known;
/// 4. a request without an auth key for a node the server knows is answered
///    from the node, provided the machine key is the one it registered with
///    — every client restart takes this path;
/// 5. a follow-up asks whether the registration was approved;
/// 6. a pre-auth key registers the node;
/// 7. anything else starts an interactive registration and is told where to
///    go.
pub fn register(body: Bytes, ctx: &TunnelCtx, state: &dyn ControlState) -> Response<RespBody> {
    let decoded = decode_register_request(&body);
    let register_request = decoded.request;

    tracing::debug!(
        version = register_request.version.as_i64(),
        node_key = %register_request.node_key,
        hostname = register_request.hostinfo.as_ref().map_or("", |hostinfo| hostinfo.hostname.as_str()),
        followup = register_request.followup.as_str(),
        has_auth = register_request.auth.as_ref().is_some_and(|auth| !auth.auth_key.is_empty()),
        "a register request"
    );

    if !is_supported_version(register_request.version) {
        tracing::warn!(
            version = register_request.version.as_i64(),
            machine = %ctx.machine_key,
            "unsupported client connected"
        );
        return go_http_error(
            StatusCode::BAD_REQUEST,
            &unsupported_version_message(register_request.version),
        );
    }

    // A request that did not decode is answered with the error.
    if let Some(error) = decoded.error {
        return register_json(
            StatusCode::OK,
            &RegisterResponse {
                error,
                ..Default::default()
            },
        );
    }

    match handle_register(&register_request, ctx, state) {
        Ok(registration) => register_json(StatusCode::OK, &register_response(&registration)),
        Err(error) => match error {
            RegisterError::Unavailable(message) => {
                // The only real status the Go original answers with
                // (`hscontrol/noise.go:1086-1090`).
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header("Content-Type", "application/json; charset=utf-8")
                    .header("Retry-After", "10")
                    .body(full(Bytes::from(register_body(&RegisterResponse {
                        error: message,
                        ..Default::default()
                    }))))
                    .unwrap_or_else(|_| Response::new(full(Bytes::new())))
            }
            RegisterError::Refused(message) => {
                tracing::warn!(%message, "registration refused");
                register_json(
                    StatusCode::OK,
                    &RegisterResponse {
                        error: message,
                        ..Default::default()
                    },
                )
            }
        },
    }
}

/// Go's `handleRegister` (`hscontrol/auth.go:51-139`).
fn handle_register(
    request: &RegisterRequest,
    ctx: &TunnelCtx,
    state: &dyn ControlState,
) -> std::result::Result<Registration, RegisterError> {
    if let Err(message) = validate_expiry(&request.expiry) {
        return Err(RegisterError::Refused(message));
    }

    // A logout: the expiry is set and lies in the past.
    if !expiry_is_zero(&request.expiry) && expiry_is_past(&request.expiry) {
        tracing::debug!(
            node_key = %request.node_key,
            "Detected logout attempt with past expiry"
        );
        if let Some(node) = state.node_by_node_key(&request.node_key) {
            return logout(state, &node, request, ctx);
        }
        tracing::warn!(node_key = %request.node_key, "Logout attempt but node not found");
        return Ok(Registration::LoggedOut);
    }

    // No auth key: a node the server knows is answered from its record.
    if request.auth.is_none() {
        match state.node_by_node_key(&request.node_key) {
            Some(node) => {
                machine_key_mismatch(&node, ctx)?;
                if expiry_is_zero(&request.expiry) && !node.expired {
                    tracing::info!(node = node.id.as_i64(), "the node re-registered");
                    return Ok(Registration::Known(Box::new(registered(&node, state))));
                }
                return logout(state, &node, request, ctx);
            }
            None => {
                tracing::debug!(
                    node_key = %request.node_key,
                    machine = %ctx.machine_key,
                    "received register request with no auth, and no existing node"
                );
            }
        }
    }

    if !request.followup.is_empty() {
        return state.followup(request, &ctx.machine_key);
    }

    let is_auth_key = request
        .auth
        .as_ref()
        .is_some_and(|auth| !auth.auth_key.is_empty());
    if is_auth_key {
        return state.register_with_key(request, &ctx.machine_key);
    }

    let auth_url = state.register_interactive(request, &ctx.machine_key)?;
    Ok(Registration::NeedsAuth { auth_url })
}

/// Go's `handleLogout` (`hscontrol/auth.go:141-220`): an expired node is told
/// to authenticate again; otherwise its key is expired at the requested time.
fn logout(
    state: &dyn ControlState,
    node: &NodeView,
    request: &RegisterRequest,
    ctx: &TunnelCtx,
) -> std::result::Result<Registration, RegisterError> {
    machine_key_mismatch(node, ctx)?;
    if node.expired {
        tracing::debug!(
            node = node.id.as_i64(),
            "Node key expired, forcing re-authentication"
        );
        return Ok(Registration::Expired);
    }
    let now = crate::time::go_utc(chrono::Utc::now());
    let at = if expiry_is_past(&request.expiry) {
        request.expiry.as_str()
    } else {
        now.as_str()
    };
    let updated = state.expire_node(node.id, at)?;
    Ok(Registration::Known(Box::new(registered(&updated, state))))
}

/// Go's `machineKeyMismatch` (`hscontrol/auth.go:43-49`): the one check that
/// guards a node's identity. The message is the client's.
fn machine_key_mismatch(
    node: &NodeView,
    ctx: &TunnelCtx,
) -> std::result::Result<(), RegisterError> {
    if node.machine_key != ctx.machine_key {
        return Err(RegisterError::Refused(
            "node exists with a different machine key".to_owned(),
        ));
    }
    Ok(())
}

/// The node as `nodeToRegisterResponse` reports it: with its owner's user and
/// login, when the state knows them.
fn registered(node: &NodeView, state: &dyn ControlState) -> RegisteredNode {
    let (user, login) = state.owner_of(node);
    RegisteredNode {
        node: node.clone(),
        user,
        login,
    }
}

/// A response as the bytes Go puts on the wire.
fn answer<T: serde::Serialize + ?Sized>(value: &T) -> Vec<u8> {
    // The types are plain data with string keys: the encoding cannot fail,
    // and Go's encoder has no failure mode here either.
    tailcfg_rs::go_json::to_vec(value).unwrap_or_default()
}

/// `HEAD /machine/ping-response`: the answer to a ping the server asked for.
///
/// Go's `PingResponseHandler` (`hscontrol/noise.go:379-397`): the ping ID is
/// unguessable and serves as the authentication.
pub fn ping_response(
    method: &hyper::Method,
    uri: &hyper::Uri,
    _ctx: &TunnelCtx,
    state: &dyn ControlState,
) -> Response<RespBody> {
    if method != hyper::Method::HEAD {
        return go_http_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let ping_id = uri
        .query()
        .and_then(|query| {
            query.split('&').find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                (key == "id").then(|| value.to_owned())
            })
        })
        .unwrap_or_default();
    if ping_id.is_empty() {
        return go_http_error(StatusCode::BAD_REQUEST, "missing ping ID");
    }
    if state.complete_ping(&ping_id) {
        return empty_response(StatusCode::OK);
    }
    go_http_error(StatusCode::NOT_FOUND, "unknown or expired ping")
}

/// `POST /machine/set-dns`: the ACME DNS-01 challenge record.
///
/// Go's `SetDNSHandler` (`hscontrol/noise.go:690-746`). A server without
/// certificate support answers 501, exactly as the Go original does when
/// `headscale.challenges` is nil.
pub fn set_dns(body: Bytes, ctx: &TunnelCtx, state: &dyn ControlState) -> Response<RespBody> {
    if !state.set_dns_enabled() {
        return go_http_error(
            StatusCode::NOT_IMPLEMENTED,
            "HTTPS certificates are not enabled on this headscale server",
        );
    }
    let set_dns: SetDNSRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => {
            return go_http_error(
                StatusCode::BAD_REQUEST,
                &format!("invalid set-dns request: {error}"),
            );
        }
    };
    if !is_supported_version(set_dns.version) {
        let message = unsupported_version_message(set_dns.version);
        return go_http_error(StatusCode::BAD_REQUEST, &message);
    }
    let Some(node) = state.node_by_machine_key(ctx.machine_key.as_bytes()) else {
        return go_http_error(StatusCode::NOT_FOUND, "node not found");
    };
    if node.key != set_dns.node_key {
        return go_http_error(
            StatusCode::UNAUTHORIZED,
            "node exists with a different machine key",
        );
    }
    match state.present_dns_challenge(node.id, &set_dns.name, &set_dns.value) {
        Ok(()) => json_response(StatusCode::OK, answer(&SetDNSResponse::default())),
        Err(error) => go_http_error(StatusCode::BAD_REQUEST, &error.message()),
    }
}

/// `tailcfg.SetDNSRequest`: the challenge a node wants published.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SetDNSRequest {
    /// The client's capability version.
    #[serde(rename = "Version")]
    pub version: CapabilityVersion,
    /// The node's current node key.
    #[serde(rename = "NodeKey")]
    pub node_key: tailcfg_rs::NodeKey,
    /// The name of the record to create.
    #[serde(rename = "Name")]
    pub name: String,
    /// The type of the record, `TXT` for an ACME DNS-01 challenge.
    #[serde(rename = "Type")]
    pub record_type: String,
    /// The value of the record.
    #[serde(rename = "Value")]
    pub value: String,
}

/// `tailcfg.SetDNSResponse`: the answer to a `SetDNSRequest`.
///
/// Go's type is empty, so the answer is `{}`.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SetDNSResponse {}
