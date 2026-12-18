//! The tunnel, end to end: a Noise handshake, HTTP/2 inside it, and the
//! machine routes as a client sees them.
//!
//! The test *is* the client: it runs the Noise IK initiator of tailscale-rs
//! against the server's responder, wraps its end of a duplex stream in the
//! same record layer, and speaks HTTP/2 over it — the same stack `tailscaled`
//! speaks, minus the tailscale client. `run-evidence.sh` covers that one.

use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use control_rs::memory::{MemoryConfig, MemoryState};
use control_rs::noise::{
    HEADER_LEN, INITIATION_LEN, INITIATION_PAYLOAD_LEN, Initiation, MSG_TYPE_INITIATION, NoiseIo,
    parse_initiation, prologue, responder_handshake,
};
use control_rs::routes::TunnelCtx;
use control_rs::state::ControlState;
use control_rs::tunnel;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tailcfg_rs::{MachineKey, MapRequest, MapResponse, NodeKey, RegisterRequest, go_json};
use tokio::sync::mpsc;
use ts_keys::X25519KeyPair;

const AUTH_KEY: &str =
    "hskey-auth-0123456789ab-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const CAPVER: i64 = 152;

/// A tunnel the test client is logged into, and the state behind it.
struct Tunnel {
    http: SendRequest<Full<Bytes>>,
    /// The machine key the client presented in the handshake.
    machine: MachineKey,
}

/// Brings up a tunnel: the handshake on both sides, then HTTP/2.
async fn tunnel(state: Arc<MemoryState>, version: u16) -> Tunnel {
    let server = X25519KeyPair::random();
    let client = X25519KeyPair::random();
    let machine = MachineKey(client.public.to_bytes());

    // The client's initiation, as controlhttp sends it.
    let mut init_payload = [0u8; ts_noise::ik::SentHandshake::INIT_SIZE];
    let sent = ts_noise::ik::SentHandshake::new(
        client.clone(),
        server.public,
        &prologue(version),
        &mut init_payload,
    );
    let mut wire = Vec::with_capacity(INITIATION_LEN);
    wire.extend_from_slice(&version.to_be_bytes());
    wire.push(MSG_TYPE_INITIATION);
    wire.extend_from_slice(&(INITIATION_PAYLOAD_LEN as u16).to_be_bytes());
    wire.extend_from_slice(&init_payload);

    // The server's response.
    let parsed: Initiation = parse_initiation(&wire).expect("a well formed initiation");
    let handshake = responder_handshake(&parsed, &server).expect("the handshake completes");
    let mut response_payload = handshake.response[HEADER_LEN..].to_vec();
    let client_session = sent
        .try_finish(&mut response_payload, client)
        .map_err(|_| "the initiator refused the response")
        .expect("the initiator accepts the response");

    let (server_end, client_end) = tokio::io::duplex(1 << 20);
    let ctx = TunnelCtx {
        machine_key: MachineKey(handshake.peer_machine_pub),
        peer: "127.0.0.1:40000".parse().expect("an address"),
        cap_version: tailcfg_rs::CapabilityVersion(i64::from(version)),
    };
    tokio::spawn(tunnel::serve(
        NoiseIo::new(server_end, handshake.session, &[]),
        ctx,
        state.clone(),
    ));

    let io = TokioIo::new(NoiseIo::new(client_end, client_session, &[]));
    let (http, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(io)
        .await
        .expect("the HTTP/2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    Tunnel { http, machine }
}

fn state() -> Arc<MemoryState> {
    Arc::new(MemoryState::new(MemoryConfig {
        pre_auth_keys: vec![AUTH_KEY.to_owned()],
        ..Default::default()
    }))
}

fn register_request(node_key: NodeKey, auth: Option<&str>) -> RegisterRequest {
    RegisterRequest {
        version: tailcfg_rs::CapabilityVersion(CAPVER),
        node_key,
        auth: auth.map(|key| tailcfg_rs::RegisterResponseAuth {
            auth_key: key.to_owned(),
            ..Default::default()
        }),
        hostinfo: Some(tailcfg_rs::Hostinfo {
            hostname: "golden-1".to_owned(),
            os: "macOS".to_owned(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn map_request(node_key: NodeKey, stream: bool) -> MapRequest {
    MapRequest {
        version: tailcfg_rs::CapabilityVersion(CAPVER),
        node_key,
        stream,
        compress: control_rs::ZSTD_COMPRESSION.to_owned(),
        hostinfo: Some(tailcfg_rs::Hostinfo {
            hostname: "golden-1".to_owned(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn post(
    http: &mut SendRequest<Full<Bytes>>,
    path: &str,
    body: &[u8],
) -> (StatusCode, Bytes, String) {
    let request = Request::post(path)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::copy_from_slice(body)))
        .expect("a request");
    let response = http.send_request(request).await.expect("the response");
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("the body")
        .to_bytes();
    (status, body, content_type)
}

/// Reads a response body on its own task and hands the DATA frames over.
fn pump(body: Incoming) -> mpsc::Receiver<Bytes> {
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    tokio::spawn(async move {
        let mut body = body;
        while let Some(Ok(part)) = body.frame().await {
            let is_data = part.is_data();
            if tx.send(part.into_data().unwrap_or_default()).await.is_err() || !is_data {
                break;
            }
        }
    });
    rx
}

/// Decodes one map response frame: the little-endian length, then one zstd frame.
fn frame(body: Bytes) -> (MapResponse, usize) {
    let len = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let json = zstd::stream::decode_all(&body[4..4 + len]).expect("one zstd frame");
    let total = 4 + len;
    (
        serde_json::from_slice(&json).expect("a map response"),
        total,
    )
}

/// Reads frames until one of a kind arrives.
async fn frames_until(
    rx: &mut mpsc::Receiver<Bytes>,
    predicate: impl Fn(&MapResponse) -> bool,
) -> MapResponse {
    let mut buffered = BytesMut::new();
    loop {
        while let Some(chunk) = rx.recv().await {
            buffered.put(chunk);
            while buffered.len() > 4 {
                let len = u32::from_le_bytes([buffered[0], buffered[1], buffered[2], buffered[3]])
                    as usize;
                if buffered.len() < 4 + len {
                    break;
                }
                let whole = buffered.split_to(4 + len).freeze();
                let (response, _) = frame(whole);
                if predicate(&response) {
                    return response;
                }
            }
        }
    }
}

#[tokio::test]
async fn a_node_registers_and_gets_its_map() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let node_key = NodeKey([7u8; 32]);

    // The registration, with the pre-auth key.
    let body = go_json::to_vec(&register_request(node_key, Some(AUTH_KEY))).expect("json");
    let (status, answer, content_type) = post(&mut t.http, "/machine/register", &body).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{:?}",
        String::from_utf8_lossy(&answer)
    );
    assert_eq!(content_type, "application/json; charset=utf-8");
    // Go's encoder writes a newline behind the document.
    assert!(answer.ends_with(b"\n"), "{answer:?}");
    let text = String::from_utf8_lossy(&answer).into_owned();
    assert!(text.contains("\"MachineAuthorized\":true"), "{text}");
    assert!(text.contains("\"Error\":\"\""), "{text}");
    assert!(text.contains("\"LoginName\":\"alice\""), "{text}");
    assert_eq!(state.len(), 1);

    // The map, streamed: the first frame is the whole netmap.
    let body = go_json::to_vec(&map_request(node_key, true)).expect("json");
    let request = Request::post("/machine/map")
        .body(Full::new(Bytes::from(body)))
        .expect("a request");
    let response = t.http.send_request(request).await.expect("the response");
    assert_eq!(response.status(), StatusCode::OK);
    let mut rx = pump(response.into_body());
    let full = frames_until(&mut rx, |m| m.derp_map.is_some()).await;
    let node = full.node.expect("the node's own entry");
    assert_eq!(node.id, tailcfg_rs::NodeID(1));
    assert_eq!(node.name, "golden-1.tailnet.internal.");
    assert_eq!(
        node.addresses.as_deref(),
        Some(
            &[
                "100.64.0.1/32".to_owned(),
                "fd7a:115c:a1e0::1/128".to_owned()
            ][..]
        )
    );
    assert!(full.peers.is_none(), "no peers yet: omitted, not empty");

    // A second node joins: the stream carries it as a change.
    let mut peer_request = register_request(NodeKey([9u8; 32]), None);
    peer_request.hostinfo.as_mut().expect("hostinfo").hostname = "golden-2".to_owned();
    let peer = state
        .register_with_user(
            &peer_request,
            &MachineKey([8u8; 32]),
            control_rs::state::UserId(1),
        )
        .expect("the peer registers");
    let change = frames_until(&mut rx, |m| m.peers_changed.is_some()).await;
    let peers = change.peers_changed.expect("the peers that changed");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].id, tailcfg_rs::NodeID(peer.node.id.as_i64()));
    assert_eq!(peers[0].name, "golden-2.tailnet.internal.");

    // The lite update and the full map updated the node: its host information.
    let node = state.node_by_node_key(&node_key).expect("the node");
    assert_eq!(
        node.hostinfo
            .as_ref()
            .map(|hostinfo| hostinfo.hostname.as_str()),
        Some("golden-1")
    );
}

#[tokio::test]
async fn a_known_node_reregisters_without_an_auth_key() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let node_key = NodeKey([7u8; 32]);
    let first = post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&register_request(node_key, Some(AUTH_KEY))).expect("json"),
    )
    .await;
    assert_eq!(first.0, StatusCode::OK);

    // Every client restart does this: no auth key, the same node key.
    let again = post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&register_request(node_key, None)).expect("json"),
    )
    .await;
    assert_eq!(again.0, StatusCode::OK);
    let text = String::from_utf8_lossy(&again.1).into_owned();
    assert!(text.contains("\"Error\":\"\""), "{text}");
    assert!(
        text.contains("\"DisplayName\":\"alice\""),
        "the owner is in the answer: {text}"
    );
    assert_eq!(state.len(), 1, "the node is not created twice");
}

#[tokio::test]
async fn another_machine_key_cannot_take_a_node_key() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let node_key = NodeKey([7u8; 32]);
    post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&register_request(node_key, Some(AUTH_KEY))).expect("json"),
    )
    .await;

    // A second tunnel: another machine, the same node key, no auth key.
    let mut other = tunnel(state.clone(), 150).await;
    let (status, answer, _) = post(
        &mut other.http,
        "/machine/register",
        &go_json::to_vec(&register_request(node_key, None)).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "a refusal is an HTTP 200");
    let text = String::from_utf8_lossy(&answer).into_owned();
    assert!(
        text.contains("\"Error\":\"node exists with a different machine key\""),
        "{text}"
    );

    // And its map request for that node key is a 404.
    let (status, _, _) = post(
        &mut other.http,
        "/machine/map",
        &go_json::to_vec(&map_request(node_key, false)).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_ne!(other.machine.as_bytes(), t.machine.as_bytes());
}

#[tokio::test]
async fn a_wrong_pre_auth_key_is_refused_as_an_answer() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let (status, answer, _) = post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&register_request(
            NodeKey([7u8; 32]),
            Some("hskey-auth-wrong"),
        ))
        .expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&answer).contains("\"Error\":\"invalid pre auth key\""),
        "{:?}",
        String::from_utf8_lossy(&answer)
    );
    assert!(state.is_empty());
}

#[tokio::test]
async fn a_node_nobody_knows_is_sent_to_the_registration_page() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let (status, answer, _) = post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&register_request(NodeKey([7u8; 32]), None)).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8_lossy(&answer).into_owned();
    assert!(
        text.contains("\"AuthURL\":\"http://127.0.0.1:18080/register/hskey-authreq-"),
        "{text}"
    );
    assert!(text.contains("\"MachineAuthorized\":false"), "{text}");
    assert!(state.is_empty());
}

#[tokio::test]
async fn a_logout_expires_the_node() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let node_key = NodeKey([7u8; 32]);
    post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&register_request(node_key, Some(AUTH_KEY))).expect("json"),
    )
    .await;

    // `tailscale logout`: an expiry in the past.
    let mut logout = register_request(node_key, None);
    logout.expiry = "2020-01-01T00:00:00Z".to_owned();
    let (status, answer, _) = post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&logout).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8_lossy(&answer).into_owned();
    assert!(text.contains("\"NodeKeyExpired\":true"), "{text}");
    assert!(
        state
            .node_by_node_key(&node_key)
            .expect("the node is kept")
            .expired
    );

    // A logout for a node the server does not know.
    let mut unknown = register_request(NodeKey([8u8; 32]), None);
    unknown.expiry = "2020-01-01T00:00:00Z".to_owned();
    let (_, answer, _) = post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&unknown).expect("json"),
    )
    .await;
    let text = String::from_utf8_lossy(&answer).into_owned();
    assert!(text.contains("\"NodeKeyExpired\":true"), "{text}");
    assert!(text.contains("\"MachineAuthorized\":false"), "{text}");
}

#[tokio::test]
async fn a_lite_map_request_updates_the_node_and_writes_nothing() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let node_key = NodeKey([7u8; 32]);
    post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&register_request(node_key, Some(AUTH_KEY))).expect("json"),
    )
    .await;

    let mut lite = map_request(node_key, false);
    lite.omit_peers = true;
    lite.endpoints = Some(vec!["192.168.1.2:41641".to_owned()]);
    lite.disco_key = tailcfg_rs::DiscoKey([4u8; 32]);
    let (status, body, _) = post(
        &mut t.http,
        "/machine/map",
        &go_json::to_vec(&lite).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty(), "a bare 200");

    let node = state.node_by_node_key(&node_key).expect("the node");
    assert_eq!(node.endpoints, vec!["192.168.1.2:41641".to_owned()]);
    assert_eq!(node.disco_key.map(|key| key.0), Some([4u8; 32]));
}

#[tokio::test]
async fn a_map_request_for_an_unknown_node_is_a_404() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let (status, body, _) = post(
        &mut t.http,
        "/machine/map",
        &go_json::to_vec(&map_request(NodeKey([7u8; 32]), true)).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(&body[..], b"node not found\n");
}

#[tokio::test]
async fn the_router_answers_like_chi() {
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;

    // A path it knows, a method it does not: a 405 with no body.
    let request = Request::get("/machine/register")
        .body(Full::new(Bytes::new()))
        .expect("a request");
    let response = t.http.send_request(request).await.expect("the response");
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(
        response
            .into_body()
            .collect()
            .await
            .expect("the body")
            .to_bytes()
            .is_empty()
    );

    // A path it does not know.
    let request = Request::post("/machine/nope")
        .body(Full::new(Bytes::new()))
        .expect("a request");
    let response = t.http.send_request(request).await.expect("the response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response
            .into_body()
            .collect()
            .await
            .expect("the body")
            .to_bytes(),
        "404 page not found\n"
    );

    // A route the Go original has not implemented either.
    let (status, body, content_type) = post(&mut t.http, "/machine/c2n", b"{}").await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(&body[..], b"Not implemented yet\n");
    assert_eq!(content_type, "text/plain; charset=utf-8");
    let request = Request::get("/machine/whoami")
        .body(Full::new(Bytes::new()))
        .expect("a request");
    let response = t.http.send_request(request).await.expect("the response");
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);

    // The c2n answer: without an id it is a 400.
    let (status, body, _) = post(&mut t.http, "/machine/c2n-response", b"{}").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(&body[..], b"missing c2n ID\n");
}

#[tokio::test]
async fn a_client_below_the_capability_floor_is_refused() {
    // The floor is enforced after the handshake, on the first request.
    let state = state();
    let mut t = tunnel(state.clone(), 150).await;
    let mut old = register_request(NodeKey([7u8; 32]), Some(AUTH_KEY));
    old.version = tailcfg_rs::CapabilityVersion(100);
    let (status, body, _) = post(
        &mut t.http,
        "/machine/register",
        &go_json::to_vec(&old).expect("json"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        &body[..],
        b"unsupported client version: capability version 100 is below the minimum 123\n"
    );
    assert!(state.is_empty());

    // Garbage is refused the same way: nothing was decoded, so no version.
    let (status, _, _) = post(&mut t.http, "/machine/register", b"not json").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_pushed_response_reaches_its_node_only() {
    let state = state();
    let mut alice = tunnel(state.clone(), 150).await;
    let mut bob = tunnel(state.clone(), 150).await;
    let alice_key = NodeKey([1u8; 32]);
    let bob_key = NodeKey([2u8; 32]);
    post(
        &mut alice.http,
        "/machine/register",
        &go_json::to_vec(&register_request(alice_key, Some(AUTH_KEY))).expect("json"),
    )
    .await;
    post(
        &mut bob.http,
        "/machine/register",
        &go_json::to_vec(&register_request(bob_key, Some(AUTH_KEY))).expect("json"),
    )
    .await;

    let mut streams = Vec::new();
    for (http, key) in [(&mut alice.http, alice_key), (&mut bob.http, bob_key)] {
        let request = Request::post("/machine/map")
            .body(Full::new(Bytes::from(
                go_json::to_vec(&map_request(key, true)).expect("json"),
            )))
            .expect("a request");
        let response = http.send_request(request).await.expect("the response");
        streams.push(pump(response.into_body()));
    }
    let [alice_rx, bob_rx] = &mut streams[..] else {
        panic!("two streams")
    };
    frames_until(alice_rx, |m| m.derp_map.is_some()).await;
    frames_until(bob_rx, |m| m.derp_map.is_some()).await;

    // A ping for Alice: she gets it, Bob does not.
    let alice_id = state.node_by_node_key(&alice_key).expect("alice").id;
    let pushed = MapResponse {
        ping_request: Some(tailcfg_rs::PingRequest {
            url: "http://127.0.0.1:18080/machine/ping-response?id=7".to_owned(),
            ..Default::default()
        }),
        ..Default::default()
    };
    state.push(alice_id, pushed.clone());
    let got = frames_until(alice_rx, |m| m.ping_request.is_some()).await;
    assert_eq!(
        got.ping_request.expect("the ping").url,
        "http://127.0.0.1:18080/machine/ping-response?id=7"
    );

    // Bob never gets it: the feed is shared, the response is not. What follows
    // on his stream is the next change for him, a policy change — and the
    // feed is ordered, so the ping would have come first.
    state.policy_changed();
    let bobs = frames_until(bob_rx, |m| m.packet_filters.is_some()).await;
    assert!(bobs.ping_request.is_none());
    assert!(
        bobs.node.is_some(),
        "a policy response carries the node's own entry"
    );
}

/// The record layer of the tunnel is the one the corpus's frames decode with.
#[test]
fn a_frame_is_a_length_and_one_zstd_frame() {
    let response = MapResponse {
        keep_alive: true,
        ..Default::default()
    };
    let framed = control_rs::zstdframe::frame(
        &go_json::to_vec(&response).expect("json"),
        control_rs::ZSTD_COMPRESSION,
    )
    .expect("the frame");
    let (decoded, len) = frame(Bytes::from(framed.clone()));
    assert!(decoded.keep_alive);
    assert_eq!(len, framed.len());
}
