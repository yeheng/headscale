# Decisions

Source of truth for the port. One ADR per decision, numbered in order, never renumbered.
A changed decision gets a new ADR that supersedes the old one.

Status legend: `accepted (date)` / `superseded by ADR-NNN`.

## ADR-001: Port the whole headscale server
Status: accepted (2026-11-16)
Context: `rust-anything analyze --whole-app` reports 63 portable units, 311 non-test Go files,
~140k lines, in 11 waves. The user asked for headscale reimplemented in Rust.
Decision: Port every server capability: control protocol (/ts2021 + Noise), node registration and
netmap/map streaming, embedded DERP + STUN, HTTP APIs (v0 gRPC, REST v1, REST v2), policy v2,
OIDC, ACME/TLS with DNS-01, metrics, and the `headscale` CLI.
Consequences: This is a multi-session effort; state lives in `rust/MAP.md` and `rust/HANDOFF.md`.
No feature may be silently dropped; anything not ported must be listed in MAP.md.

## ADR-002: Test and development tooling stays in Go
Status: accepted (2026-11-16)
Context: `integration/` (Docker harness), `cmd/hi`, `tools/*`, `cmd/dev`,
`integration/wasmic/wasmclient` and the Go SDK in `client/` are roughly 30k lines of test and
release tooling, not part of the shipped server.
Decision: They are out of scope for the Rust app and stay in Go as reference and as the acceptance
harness for the Rust binary. The Rust side proves itself with `rust-anything app record` /
`app replay` cases in `rust/app-cases/` plus its own `cargo test`.
Consequences: The Rust app has one entry point family (`headscale`, plus the auxiliary commands
that ship with it, see ADR-005). `analyze`'s units under `integration/`, `tools/`, `cmd/hi`,
`cmd/dev` and `client/` are never claimed in MAP.md.

## ADR-003: Equivalence bar is protocol and interface compatibility
Status: accepted (2026-11-16)
Context: headscale is a network server. Byte-for-byte equality of logs, JSON key order and error
wording is not observable by its real users (Tailscale clients, operators, API consumers), and
parts of it are unreachable in Rust.
Decision: The bar is: real Tailscale clients (>= v1.86, the version the original requires) connect
and work; configuration files, database contents, HTTP routes/status codes, CLI behaviour and exit
codes match the original. Log text, JSON key order and error wording are not required to match
byte for byte.
Consequences: `app record` / `app replay` cases are written to that bar; noise in output (timestamps,
ids, map order) is normalized in the case, never in the port. Any intended difference needs the
user's yes and a line in the crate's `known-diffs.jsonl`.

## ADR-004: Existing headscale state stays readable and writable, with a way back
Status: accepted (2026-11-16)
Context: A headscale deployment is identified by its SQLite/Postgres database and its Noise private
key. Losing either means every node must re-authenticate.
Decision: The Rust app reads and writes the original's database schema and key material directly,
and never writes something the Go original cannot read back. Cut-over is reversible.
Consequences: Schema, migrations, column types, JSON encodings and key encodings are part of the
contract and are covered by recorded cases. No new storage format, no migration tool.

## ADR-005: Keep the external contract, drop internal-only tooling
Status: accepted (2026-11-16)
Context: The original carries internal or experimental features (tailsql playground, statsviz,
offline mode, servertest) next to deprecated-but-public ones (the v0 gRPC API).
Decision: Port everything with an external contract: v0 gRPC API, REST v1/v2, control protocol,
metrics, pprof/debug endpoints, OIDC, ACME, embedded DERP, CLI. Do not port tailsql, statsviz,
`hscontrol/offline`, `hscontrol/servertest`. Auxiliary commands that ship with the server
(`headscale`, and the code-generation helpers it documents) are in scope only where they are part
of the released binary's contract; `cmd/dev`, `cmd/hi`, `tools/*` are not (ADR-002).
Consequences: `rust-anything obligations` will list the dropped families; each is closed by the
user's decision (waive/attest), never by the agent.

## ADR-006: Targets and toolchain
Status: accepted (2026-11-16)
Context: headscale ships as a single static-ish binary for Linux; the original also builds on
BSD/macOS. `tailscale-rs` declares MSRV 1.92.
Decision: Release targets are Linux x86_64 and arm64, single binary. macOS is a development and
test platform, not a release target. MSRV follows the dependencies (currently 1.92 if
`tailscale-rs` crates are used).
Consequences: Platform-specific code (netlink, unix sockets, TLS) must compile on macOS for
development; release checks run on Linux.

## ADR-007: Checkpoint after every wave
Status: accepted (2026-11-16)
Context: 11 waves; the port outlasts one session.
Decision: Stop and report after each wave of `analyze`'s plan (units gated, replay green, fallback
rate), and wait for the user's go-ahead. Update `rust/MAP.md` and `rust/HANDOFF.md` at each
checkpoint.
Consequences: A session claims one unit at a time in MAP.md; parallel work inside a wave is
coordinated by the parent session.

## ADR-008: Cut over after a shadow run
Status: accepted (2026-11-16)
Context: The Rust app must not be switched on for a live tailnet on the strength of replay alone.
Decision: After the lift, run the Rust build beside the original with
`rust-anything app shadow` in front of real traffic, compare mismatches, and let the user decide
the switch. The original stays in place as reference and fallback (ADR-004).
Consequences: The cutover steps only the user can do (deploy, DNS, secrets, traffic) go into
`rust/cutover.sh`.

## ADR-009: Reuse what tailscale-rs offers for the server, write the rest
Status: accepted (2026-11-16)
Context: headscale links the Go module `tailscale.com` as a library for the Noise handshake,
`tailcfg`, key types, the DERP relay and STUN. `rust/research/tailscale-rs-coverage.md` shows
`tailscale/tailscale-rs` (BSD-3, on crates.io) is client-biased: `ts_control_serde` derives the
wrong direction for most server needs (`MapResponse` is `Deserialize`-only, `RegisterRequest` is
`Serialize`-only), lacks `SSHPolicy`, `EarlyNoise`, `NetPortRange` and node attributes, and its
capability version is V130 against 150 at headscale's pin. What it does offer a server:
`ts_noise::ik::ReceivedHandshake` (a real Noise IK responder), `ts_control_noise`'s frame codec and
constants, `ts_derp::frame` (the complete DERP wire format) and `ts_keys`.
Decision: Use `ts_noise`, `ts_control_noise`, `ts_derp::frame` and `ts_keys`. Write ourselves:
the server-side `tailcfg` types (with Go's omitempty/omitzero semantics), the `/ts2021` upgrade,
early payload and HTTP/2-over-Noise plumbing, the DERP relay server, the STUN server, HuJSON,
and the zstd frame writer. tailscale-rs is a dependency, not a fork.
Consequences: We inherit its instability warning and its release cadence; version pins are
recorded per unit. Anything we write must match the Go original's wire behaviour, verified
against a real client, not against tailscale-rs.

## ADR-010: Same client-version contract as the original
Status: accepted (2026-11-16)
Context: The original refuses handshakes below capability version 123 and emits up to
`tailcfg.CurrentCapabilityVersion` 150 (its pinned `tailscale.com` v1.105.0-pre); its documented
minimum client is v1.86. `ts_capabilityversion` tops out at V130.
Decision: The Rust app supports the same range: floor 123, ceiling 150, with our own
capability-version table and the same version-gated emit paths.
Consequences: The capver table and every `capver.CanOldCodeBeCleanedUp`-style gate are part of
the port; drift against upstream Tailscale is tracked like the original's `tools/capver`.

## ADR-011: The control protocol is proved by the Go integration harness
Status: accepted (2026-11-16)
Context: `/ts2021` is a hijacked TCP connection carrying a private HTTP/2 server inside a Noise
tunnel; it cannot be recorded with `curl` or replayed as plain HTTP cases. The repository already
carries a Docker integration harness that drives real Tailscale clients against the server, and
ADR-002 keeps it.
Decision: Protocol correctness is proved end to end by running the Go `integration/` harness with
the Rust binary as the server under test. `rust-anything app record` / `app replay` cover the
HTTP APIs and the CLI, which are ordinary request/response surfaces.
Consequences: The harness needs a way to substitute the server binary (image build argument or
mounted binary); that is a prerequisite task. Unit-level `record`/`diff`/`gate` still applies to
every portable unit.

## ADR-012: De-risk the control protocol with a spike right after wave 0
Status: accepted (2026-11-16)
Context: The ranked risk list puts the TS2021 handshake and tunnel transport first: if the
handshake, the early payload or the HTTP/2-over-Noise plumbing cannot be made to work with a real
client, the whole port is infeasible in its current shape.
Decision: After wave 0 (the pure foundation units), build a throwaway spike: a Rust server that
completes `/ts2021`, registers one node and serves one map response to a real Tailscale client.
Keep it only as evidence; the production code is written properly in its own wave.
Consequences: Wave 0's checkpoint report includes the spike's result and a go/no-go on ADR-009.

## ADR-013: One shipped binary, `headscale`
Status: accepted (2026-11-16)
Context: `.goreleaser.yml` and the `Makefile` build exactly one binary, `./cmd/headscale`. The
other `cmd/` entry points (`hi`, `dev`, `gen-openapi`, `mapresponses`, `vendorhash`) are
development tools.
Decision: The Rust app is one binary, `headscale`, with the same subcommands, flags, exit codes
and output contract as the original. Every other `cmd/` entry point is out of scope (ADR-002).
Consequences: The front door is a `clap` parser over the recorded `headscale` command tree.

## ADR-014: Storage stays SQLite + Postgres, same schema
Status: accepted (2026-11-16)
Context: The original supports SQLite (default) and Postgres through GORM with versioned
migrations, and ADR-004 requires the Rust app to read and write the original's database.
Decision: Both engines stay. The Rust app uses explicit SQL against the original's schema and
its migration history; no ORM. Migration application order and the schema version table must
behave identically, so a database can go Rust -> Go and back.
Consequences: The DB layer is a unit whose recorded cases include migrating an original database
forward and reading it back with the Go original.

## ADR-015: The front door owns the CLI; it does not proxy a second server
Status: accepted (2026-11-16) — proposed by the agent, confirmed by the user
Context: The default whole-app flow has the Rust front door proxy unported routes to a running
copy of the original. headscale is a single stateful process: one NodeStore snapshot, one
registration lock order, one Noise key, one database. Two processes answering stateful routes
against the same database would diverge (a node registered through Go would be unknown to the
Rust NodeStore), which violates ADR-003 and ADR-004.
Decision: The Rust front door owns argument parsing, config loading and the local commands
(`version`, `check *`, `generate *`, `completion`). `serve` and the server commands keep running
the original until their subsystems are ported. Server-side units are ported with
`--end-state scaffold` bindings and are called from the Go process, so there is exactly one
server process at every step.
Consequences: The fallback rate is measured as the share of app behaviour still executed by Go
code, not as proxied routes. `app wire --route` is not used for stateful routes; read-only
routes may still be wired if a case proves they cannot diverge.

## ADR-016: The tangled core is ported as one piece, not unit by unit
Status: accepted (2026-11-16) — proposed by the agent, confirmed by the user
Context: `hscontrol/state`, `hscontrol/mapper`, `hscontrol/noise.go`, `hscontrol/auth.go` and
`hscontrol/poll.go` share `tailcfg` types, a 12-mutex lock order and a single-writer NodeStore
actor. The bridge can only pass exported Go structs as JSON, so a unit-by-unit cgo bridge across
that core would be glue around a redesign (see `rust/research/headscale-server-surface.md`).
Decision: Portable units (util, capver, scope, config, policy v2, matcher, policyutil, dns,
templates, derp map handling, the DB layer, the API layer) go through the normal unit process
(`bridge` -> `record` -> `diff` -> `gate`, scaffold bindings). The core — control protocol,
state, mapper and the types they share — is ported as one large piece and proved by the
integration harness (ADR-011) plus coarse recordings at its edges.
Consequences: The core's proof is end to end rather than per function; its units are claimed in
MAP.md as one block. This is the deviation from the default flow that most needs the user's eye.
## ADR-017: Units are proved by gate and assembled in Rust; the original is never edited
Status: accepted (2026-11-16) — consequence of ADR-015 and ADR-016, recorded so the next session
does not have to rediscover it
Context: With no second server (ADR-015) and the core ported as one piece (ADR-016), wiring a
server-internal unit into the running Go process through cgo bindings buys little: the bindings
are temporary, and every edit to the original risks the recording oracle and the way back
(ADR-004). Some units cannot be bridged at all (`hscontrol/assets` exports no function,
`hscontrol/scope` and `hscontrol/db/sqliteconfig` only export pointer or named-type APIs).
Decision: A portable unit is bridged with `--end-state scaffold`, recorded, ported, and must pass
`gate`; it is not wired into the Go process and the Go original is never modified. The Rust code
is assembled into the Rust server when the core lands. Units the bridge refuses are folded into
the core block and listed in MAP.md.
Consequences: The progress metric for this port is unit gates plus the app replay, not the
tool's per-case fallback rate: with an exec-style front door the whole `serve` is one fallback,
so `app replay` reports 0% fallbacks while the server is still entirely Go. MAP.md states the
real number.

## ADR-018: The spike says go: ADR-009 holds, with the crates and gaps it found
Status: accepted (2026-11-16)
Context: ADR-012 required a spike after wave 0 to prove the control protocol can be done in Rust
before the rest of the port is built on it. The spike (`rust/spike/`, throwaway, evidence in
`rust/spike/evidence/`) let a real `tailscaled` 1.106.3 log in with a pre-auth key and stay up on
a long-poll netmap stream. `rust/research/spike-control-protocol.md` records the wire details it
cost time to find.
Decision: Go. The port reuses `ts_noise` 0.7.1, `ts_control_noise` 0.7.1 and `ts_keys` 0.7.1
(with `x25519-dalek` 3.0.0-pre.6 only to rebuild a key pair from raw bytes) and writes itself:
the initiation parser, the `Error` frame, the record-layer IO adapter (`framed_io` is private),
the `/ts2021` upgrade with the early payload and the outer listener, every outbound `tailcfg`
type, and the zstd-frame map writer.
Consequences: The capability version the client advertises is 152 while headscale's pin is 150
and the floor is 123 (ADR-010): the port keeps the original's table and gates. The spike's wire
findings are port rules; the gaps it skipped (DERP/STUN server, state, policy, batcher streaming,
auth flows, TLS, the HTTP APIs) are the remaining work of waves 3 to 8.

## ADR-019: The plan's 11 waves collapse into four pure units, the core block and the CLI
Status: accepted (2026-11-16)
Context: Every unit of the plan past wave 2 turned out to be unbridgeable, each for the same
reason: its exports take or return a type from another package (`tailcfg.DERPRegionID`,
`types.NodeView`, `types.User`, `tailcfg.FilterRule`), a pointer (`*gorm.DB`, `*types.Config`,
`*command.Tree`), or a generic. The bridge says so per export. Three units
(`hscontrol/db`, `hscontrol/policy/v2`, `hscontrol/config`) also fail to parse at all, because
the analyzer's Go parser does not know Go 1.26's `new(expr)` (`new(netip.MustParsePrefix(...))`
in hscontrol/config/default.go:19, `new(types.UserID(...))` in hscontrol/db/oauth.go:75) and
Go generics (`unmarshalPointer[T any]` in hscontrol/policy/v2/types.go:1316). With `--force`
they still expose only a handful of pure functions, and the export list is then incomplete by the
tool's own warning. The CLI framework (`cmdline`, 10,578 lines) is a command tree built on
generics and pointers, so it cannot be bridged either; ADR-013 already replaces it with `clap`.
Decision: The port has three parts, not eleven waves:
1. **Four pure units** that bridge and are gated one by one: `hscontrol/capver` (done),
   `hscontrol/util` (done), `hscontrol/dns`, `hscontrol/types`.
2. **The core block** (ADR-016): `policy/v2`, `config`, `db`, `state`, `mapper`, the control
   protocol, `derp`, `templates`, the change algebra, `scope`, `sqliteconfig`, `assets`,
   `matcher`, `policyutil` — one piece, proved end to end. The layout is in
   `rust/research/core-design.md`.
3. **The CLI** (`cmd/headscale/cli`, `cli/command`): rewritten in Rust with `clap` and proved by
   recorded CLI cases, not bridged.
Consequences: The unit-level gates cover the four pure units; everything else is proved by the
golden corpus, by a real client, by the recorded HTTP cases and by the Go integration harness
(ADR-011). The recorded CLI cases still have to be made (MAP.md says how). The plan's wave table
in MAP.md is replaced by this ADR and the unit list.
