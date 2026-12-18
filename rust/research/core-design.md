# The core block: crate layout and the Go-to-Rust map

The core is the tangled middle of headscale (ADR-016): the control protocol, the state and the
mapper. It is ported as one piece and proved end to end (a real Tailscale client, plus the golden
corpus of MapResponses the Go server itself produced). This file says how it is laid out in Rust
and where each Go file lands.

## Crates

| Crate | Holds | Go it replaces |
| --- | --- | --- |
| `rust/tailcfg-rs` | the wire types a control *server* emits, with Go's `omitempty`/`omitzero` presence | the server's half of `tailscale.com/tailcfg` |
| `rust/control-rs` | `/key`, the `/ts2021` upgrade, the Noise responder, the tunnel's HTTP/2 server, the `/machine/*` routes, the map framing | `hscontrol/noise.go`, `hscontrol/poll.go`, the machine routes of `hscontrol/handlers.go` |
| `rust/state-rs` | the database, the NodeStore snapshot, the policy manager, the mapper | `hscontrol/db/`, `hscontrol/state/`, `hscontrol/mapper/`, `hscontrol/types/` |
| `rust/app` | the binary: the front door's command line, the server startup, the shutdown ladder | `cmd/headscale/`, `hscontrol/serve.go`, `hscontrol/app.go`, `hscontrol/router.go` |

`control-rs` never touches the database. It asks for what it needs through traits it declares, and
`state-rs` implements them:

```rust
pub trait ControlState: Send + Sync {
    /// The node that owns this machine key, if any.
    fn node_by_machine_key(&self, machine_key: &[u8; 32]) -> Option<NodeView>;
    /// The node with this ID, if any.
    fn node_by_id(&self, id: NodeId) -> Option<NodeView>;
    /// Register a node with a pre-auth key; the state allocates the address and the keys.
    fn register_with_key(&self, request: &RegisterRequest) -> Result<RegisteredNode, RegisterError>;
    /// Register a node for a user that a pending auth request waits for.
    fn register_with_user(&self, request: &RegisterRequest, user: UserId) -> Result<RegisteredNode, RegisterError>;
    /// The peers this node may see, already reduced by the policy.
    fn peers_for(&self, node: &NodeView) -> Vec<NodeView>;
    /// The packet filter for this node, already reduced by the policy.
    fn filter_for(&self, node: &NodeView) -> Vec<FilterRule>;
    /// The SSH policy for this node.
    fn ssh_policy_for(&self, node: &NodeView) -> Vec<SshRule>;
    /// The DNS configuration for this node.
    fn dns_config_for(&self, node: &NodeView) -> DnsConfig;
    /// The DERP map.
    fn derp_map(&self) -> DerpMap;
    /// The user profiles this node may see.
    fn user_profiles_for(&self, node: &NodeView, peers: &[NodeView]) -> Vec<UserProfile>;
    /// The capability map of this node.
    fn cap_map_for(&self, node: &NodeView) -> CapMap;
}
```

That split is what ADR-016 buys: the protocol can be built and proved against an in-memory
implementation (the spike's `state.rs` already is one) before the database exists, and the
database can be proved against the protocol without touching it.

## What lands where

| Go | Rust |
| --- | --- |
| `hscontrol/noise.go` (handshake, early payload, tunnel) | `control-rs::noise`, `control-rs::tunnel` |
| `hscontrol/poll.go` (the map stream, the lite endpoint update) | `control-rs::tunnel` |
| `hscontrol/handlers.go` (the `/machine/*` routes) | `control-rs::routes` |
| `hscontrol/router.go`, `hscontrol/app.go`, `hscontrol/serve.go` | `app` (the axum server, the shutdown ladder) |
| `hscontrol/mapper/builder.go` | `state-rs::mapper` (building the `tailcfg` values) |
| `hscontrol/mapper/mapper.go`, `batcher.go`, `node_conn.go` | `state-rs::mapper` (the snapshot, the batcher, the per-node connection) |
| `hscontrol/state/state.go`, `node_store.go` | `state-rs` |
| `hscontrol/db/` | `state-rs::db` |
| `hscontrol/types/` | `state-rs::types` (plus the gated `rust/types-rs` for the standalone exports) |
| `hscontrol/policy/v2/` | `state-rs::policy` |
| `hscontrol/config/` | `app::config` |

## The pieces that are not a translation

- **The NodeStore.** Go runs a single writer goroutine that batches writes (100 writes / 500 ms),
  rebuilds peer adjacency through the policy manager *on that goroutine*, and swaps an immutable
  snapshot atomically. Rust: one owning task with a `tokio::sync::watch` or an `ArcSwap` snapshot,
  per-command `oneshot` replies, the same batching window.
- **The 12 mutexes in `State`.** Go has a documented global lock order (registration →
  `policyMu` → `ownersMu` → the rest). Rust: no mutexes at all — the owning task serialises what
  Go serialises with a mutex, and the rest is message passing.
- **The map stream.** Go's `batcher.go` and `node_conn.go` are the highest bug density in the
  codebase; its comments are a catalogue of production bugs (a delta must never be a stream's
  first frame; removals must lead in their own frame for clients before v1.104; an unchanged
  `Node` or `SSHPolicy` must be stripped per connection; peer tracking is only recorded after
  *confirmed* delivery; a blocked newer stream supersedes its blocked siblings; `inFlight`
  guarantees bundles never coexist). The 13,510 lines of batcher tests are the specification:
  port them as the specification, not as a checklist.
- **The shutdown ladder.** Go has sixteen deferred stops in a specific reverse order, sharing one
  25-second deadline that starts at the first stop that asks. Rust: an explicit, testable
  sequence, not a `defer`.

## How the core is proved

1. **The golden corpus** (`rust/golden/`): the MapResponses the Go server itself produced, with a
   real client. The Rust `tailcfg-rs` serializes to the same bytes for the same inputs; the
   comparison is a test, not a hope.
2. **A real client**: `tailscaled` in userspace mode logs in against the Rust server with a
   pre-auth key, stays up on a long-poll netmap stream, and `tailscale status` shows the node as
   connected with the address the state gave it.
3. **The recorded HTTP cases** (`rust/app-cases/http`, 547 cases) keep passing against the Rust
   server, so the APIs and the CLI that depend on the same state keep their contract.
4. **The integration harness**: the Go `integration/` suite runs the Rust binary through
   `HEADSCALE_INTEGRATION_HEADSCALE_IMAGE` (ADR-011). This is the final word on the control
   protocol, because it drives real clients against a real deployment.

## The order

1. `tailcfg-rs` — the wire types, proved against the golden corpus.
2. `control-rs` — the protocol, proved against a real client with the spike's in-memory state.
3. `state-rs::db` and `state-rs::types` — the schema and the types, proved by reading and
   writing the original's database both ways (ADR-004, ADR-014).
4. `state-rs::mapper` — the MapResponse, proved against the golden corpus.
5. `state-rs` — the NodeStore and the batcher, proved by the ported batcher tests.
6. `app` — the server, the router, the shutdown ladder.
