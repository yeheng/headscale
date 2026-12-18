# control-rs

The Tailscale control-protocol **server**: what a `tailscaled` talks to from
its first `GET /key` to the long poll it holds for days.

```text
  GET /key?v=<capver>          the control plane's public key        (outer)
  POST /ts2021                 the upgrade to a Noise tunnel         (outer)
    ├─ Noise IK handshake      the initiation, the response          (noise)
    ├─ the early payload       the node key challenge               (noise)
    └─ HTTP/2, in the tunnel                                        (tunnel)
         POST /machine/register   the registration                   (routes)
         POST /machine/map        the netmap stream                  (tunnel + mapper)
         HEAD /machine/ping-response   on the outer server           (routes)
         POST /machine/set-dns    the ACME DNS-01 challenge          (routes)
         POST /machine/c2n-response   a c2n answer                   (tunnel)
```

The server owns no state. It asks for everything through the `ControlState`
trait (`src/state.rs`) and renders the answers on the wire. `MemoryState`
(`src/memory.rs`) is an in-memory implementation the tests and the demo
server run against; the application provides the one backed by the database.

## Proof

| what | how | where |
| --- | --- | --- |
| the `MapResponse`s | rebuilt from the inputs the Go server had, compared byte for byte with the golden corpus (`rust/golden/`): the first maps of both scenarios, the self update, the policy response, two peer deltas, the endpoint patch, the register answer | `tests/corpus.rs` (9) |
| the tunnel | a Noise handshake against tailscale-rs' own initiator, HTTP/2 inside it, every route as a client sees it: registration, re-registration without an auth key, another machine key refused, logout, the lite update, a streamed map with a peer change, a pushed response reaching its node only, chi's 404/405/501 | `tests/tunnel.rs` (12) |
| the pieces | the record layer, the responder, the framing, Go's time format, the key file | `src/**` (40) |
| a real client | `tailscaled` 1.106.3 logs in, joins, stays through keep-alives, restarts and re-registers with no auth key; the netmap it is given has the shape of the one the Go server gives | `run-evidence.sh`, `evidence/` |

```sh
cargo test                              # 61 tests
cargo clippy --all-targets -- -D warnings
./run-evidence.sh                       # ~90 s, needs tailscaled and tailscale
```

`compare-netmap.py` is the last step of the evidence: the keys of every
object in the client's netmap, and of the first map the server built,
against the Go server's, with the volatile values left out.

## Layout

| module | what it holds |
| --- | --- |
| `state` | the `ControlState` trait, the node as the protocol sees it (`NodeView`), the answers of a registration, the change feed |
| `memory` | the in-memory state: a node registry, an address allocator, pre-auth keys, pending registrations, the debug dump |
| `outer` | `ControlServer`: `/key`, `/ts2021`, `ping-response`; the session after the upgrade |
| `noise` | the cleartext initiation, the IK responder (tailscale-rs), the error frame, the early payload, `NoiseIo` (the record layer as an `AsyncRead`/`AsyncWrite`) |
| `tunnel` | the HTTP/2 server inside the tunnel, the router, the map stream and its keep-alive |
| `routes` | the register, set-dns, ping and c2n handlers, Go's `http.Error` |
| `mapper` | the `MapResponse` builder: the self entry, the peers, the profiles, the filter, the SSH policy |
| `key_file` | `noise_private.key`, in Go's `privkey:` form, read or created |
| `zstdframe` | `[u32 LE length][one zstd frame]` |
| `time` | Go's `time.Time` text, with the trailing zeros trimmed |
| `compat` | hyper's `Read`/`Write` as tokio's |
| `bin/control-rs-server.rs` | the demo server the evidence runs against |

Dependencies: `tailcfg-rs` (path), `ts_noise`, `ts_control_noise`, `ts_keys`
0.7.1 (reused, ADR-009/ADR-018), `x25519-dalek`, `tokio`, `hyper` 1,
`serde_json`, `zstd`, `chrono`, `tracing`. MSRV 1.92, as the tailscale-rs
crates declare (ADR-006).

## What is not here yet

These are the Go handlers' behaviours that the port does not have, each with
the reason. They are the application's or the policy's to add, behind the
trait.

* **The SSH action check**, `GET /machine/ssh/action/{src}/to/{dst}`
  (`SSHActionHandler`): it compiles the SSH policy for the two nodes. It
  answers 501 until the policy is ported.
* **The WebSocket variant of `/ts2021`**: the browser client's. headscale
  answers it through `tailscale.com/wsconnstem`/`nhooyr websockets`; the
  native client never uses it.
* **The routes the Go original leaves unimplemented too** answer the same
  501: `whoami`, `set-device-attr`, `audit-log`, `id-token`, `feature/query`,
  `update-health`, `c2n`.
* **The approval of an interactive registration**: the protocol asks the state
  (`followup`), and the in-memory state answers; the HTTP API an
  administrator uses (`/register/{auth_id}`, OIDC) is the application's.
* **Key expiry as a time**: `NodeView` carries `expired` as a flag, and the
  in-memory state expires a node on a logout. The database keeps the time and
  computes the flag.
* **Ephemeral nodes, the node map session buffer, per-node keep-alive
  settings**: config the real state passes through `keep_alive()`.
* **`BRING`/route sync on connect** (`state.Connect`): the state's, called
  from `update_from_map_request`.

## Things worth knowing

* **The handshake response goes on the wire in the clear.** It is the last
  cleartext bytes of the connection; everything after it is a Noise record.
  Encrypting it as a record (one `write` through the record layer too early)
  makes the client hang for its whole dial timeout and retry — with no error
  on either side. The wire capture in `evidence/` showed it; a test cannot
  see it, since the test's client shares the mistake or not.
* **hyper 1.13 needs `with_upgrades()`** on the HTTP/1 connection, or the
  101 is answered and `on_upgrade` fails with "upgrade expected but low level
  API in use" — after the client has seen the 101, so it waits for good.
* **A refusal is an HTTP 200.** Every `HTTPError` of the Go original — an
  unknown pre-auth key, another machine key, an expiry that cannot be set —
  is answered with 200 and the `Error` field of the `RegisterResponse` set;
  the client shows the text. Only the 503 of a busy server is a real status.
* **A map 404 ends the client's session.** Clients read it as removal from the
  tailnet and log out; the node lookup is by node key, and a known node with
  another machine key is a 404 too, as in Go.
* **Every client restart re-registers without an auth key** and must be
  answered from the node's record. Refusing it logs every node out on every
  restart.
* **Go's `encoding/json` escapes `<`, `>`, `&`**: everything on the wire goes
  through `tailcfg_rs::go_json`, which does the same (`rust/RULES.md`).
* The keep-alive clock restarts after every response a session writes, and
  each session adds a jitter of up to nine seconds, as in Go
  (`hscontrol/poll.go:27,71,104`).
