# MAP

The plan and the claims for the Rust port of headscale. Written after the grilling; kept current
at every checkpoint. It points at the other files and never copies them.

- Decisions: [`DECISIONS.md`](DECISIONS.md) (ADR-001 … ADR-017)
- Vocabulary: [`GLOSSARY.md`](GLOSSARY.md)
- Research: [`research/`](research/) — `tailscale-rs-coverage.md`, `headscale-server-surface.md`,
  `spike-control-protocol.md` (the wire details the spike cost time to find),
  `core-design.md` (the core block's crate layout), `policy-oracle.md` (the 402 MB of Tailscale
  SaaS captures that specify the policy engine and the mapper)
- Golden corpus: [`golden/`](golden/) — what the Go server itself puts on the wire (20
  MapResponses, the register request and response, the client's status); `golden/make-corpus.sh`
  reproduces it. It is the oracle for the control protocol and the mapper.
- Measured state (generated): `PORT_MAP.md` from `rust-anything map --write`
- Last session's handoff: [`HANDOFF.md`](HANDOFF.md)

## Goal

A pure Rust `headscale` binary that a real Tailscale client (>= v1.86) can join, that reads and
writes the original's database and key material, and that keeps the original's HTTP APIs, CLI and
configuration contract (ADR-001, ADR-003, ADR-004, ADR-013).

## Where the port stands

| Step | State |
| --- | --- |
| 1. Grill the user | done — ADR-001 … ADR-017 |
| 2. Research | done — two files in `research/` |
| 3. Record the whole app (`app record`) | done for HTTP: 547 cases, `app replay` 547/547 against the original |
| 4. Front door (`app front-door`) | done — `rust/app` is a pass-through CLI (ADR-013, ADR-015); replay 547/547 against it |
| 5. Port units, wave by wave | wave 0 done — `capver` and `util` gated, the spike says go (ADR-018) |
| 6. Lift (`app lift`) | open |
| 7. Prove and cut over | open |

**Server behaviour in Rust today: none.** The whole `serve` still runs the Go binary, so every
HTTP case is answered by the original. `app replay` prints "Fallback rate: 0.0%" because the
front door execs the original once per start and cannot attribute a fallback to a case; read
ADR-017, and count unit gates instead.

## The recording

- Harness: `rust/harness/` — `serve.sh <binary>` starts a build on `$PORT` with a generated
  config, `seed.sh` restores the seeded database, Noise key and policy before each start,
  `dump.sh` prints the database after each request, `make-seed.sh` rebuilds the seed,
  `build-original.sh` builds the Go binary the harness starts,
  `gen-inputs.py` writes `inputs-http.jsonl`.
- The database proof of `rust/state-rs`: `rust/harness/prove-db.sh` on SQLite and
  `rust/harness/prove-db-pg.sh` on PostgreSQL (read the seed both ways, write with the port and
  read back with the original, boot the original on what the port wrote). The PostgreSQL script
  also allocates addresses through `examples/allocator.rs`, so the psql the allocator renders is
  run against rows a server wrote. Both build `rust/harness/goread/` — a Go program that opens a
  database with the original's `db.OpenAsIs` and prints a canonical dump through the original's
  own typed API — and run it against `rust/state-rs/examples/dump.rs`, which prints the same dump
  through the port. `rust/state-rs/examples/write.rs` writes the rows the second and third step
  read. `goread -seed <sqlite> -postgres <dsn>` is the other half of that program: it creates a
  PostgreSQL database's schema with the original's own migrations and copies the SQLite seed's rows
  into it — ids and NULLs included, the sequences moved past them, and `database_versions`, so the
  database says which release last opened the seed. The statement tests of `rust/state-rs` use it
  (`tests/support/seed.rs`), so they run on either engine.
- The seed (`rust/harness/seed/`) holds: the schema, one fixed API key
  (`hskey-api-0123456789ab-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff`),
  users `alice` and `bob`, node `fake-1` registered to alice with two routes, one registration
  still waiting (`hskey-authreq-000000000000000000000002`), two pre-auth keys, a fixed Noise
  private key and a small policy. Rebuild it with `make-seed.sh` and re-record afterwards.
- Cases run in **name order** and state accumulates across them within one server start, so a
  case's expected database state depends on every earlier case. Keep the names stable.
- Re-record with:
  `rust-anything app record . --http --name headscale --ready "GET /health" --db-reset rust/harness/seed.sh --db-dump rust/harness/dump.sh --normalize timestamps --inputs rust/harness/inputs-http.jsonl -- rust/harness/serve.sh rust/harness/bin/headscale-original`
- Replay a build with:
  `rust-anything app replay . --build "rust/harness/serve.sh <path to binary>"`
- **CLI cases are recorded already**, by hand: `rust/harness/record-cli.py` writes 36 trycmd-style
  cases to `rust/app-cases/cli/` (`<case>.toml` with the arguments and the exit code, plus
  `<case>.stdout` and `<case>.stderr`). `rust-anything app record` cannot be used for the CLI:
  it keeps one start command for the whole app, so a CLI recording would replace the server's
  and the HTTP recording would stop replaying.
- The CLI renders times relative to now ("3h ago", "in 355282d"), prints the secrets it just made
  and embeds the path of the policy file, so the recorder applies a normalizer to the expected
  output (`[..]` for a relative time, an absolute time, a fresh key, a temporary path) and
  `rust/app/tests/cli_cases.rs` applies the same rules to the port's output before comparing
  them. The rules are in `record-cli.py` (`NORMALIZERS`).
- The server cases need a server: `rust/app/tests/cli_cases.rs` starts one with
  `HEADSCALE_TEST_SERVER` (a command line; the harness has `rust/harness/serve-test.sh`), waits
  for its unix socket, runs the commands against it, and stops it. Without that variable the
  server cases are skipped and the local ones still run. All 36 cases pass against the original
  today.
- The golden corpus of what the Go server itself puts on the wire is in `rust/golden/`
  (20 MapResponses, the register request and response, the client's status): `make-corpus.sh`
  reproduces it. It is the oracle for the control protocol and the mapper.
- The original's `Headscale-Version` and `Headscale-Commit` headers are recorded as sent, so a
  Rust build must report the same version and commit until the user decides otherwise.

## Environment notes

- `go build ./cmd/headscale` works here, but `proxy.golang.org` times out: use
  `GOPROXY=https://goproxy.cn,direct` to download modules; once the cache is warm, `GOPROXY=off`
  builds offline. `rust/harness/build-original.sh` defaults to `GOPROXY=off`.
- The original under recording: `v0.29.1-0.20261203200604-f0c10b2a80a6+dirty`, built at
  `rust/harness/bin/headscale-original` (gitignored).
- `tailscale` and `tailscaled` are installed locally; the Go control client dials plain HTTP
  first, so a spike server needs no TLS.
- `gate`'s advisory check reports a warning here because the installed `cargo-audit` cannot parse
  its own advisory database (`unsupported CVSS version: 4.0`). It is a tooling problem, not a
  finding: the unit crates depend on `serde` and `serde_json` only. Re-check with a newer
  `cargo-audit` before the lift.

## Units in scope

The plan's 11 waves collapsed into three parts (ADR-019): four pure units that bridge and are
gated one by one, the core block, and the CLI. State: `open`, `claimed by <session> <date>`,
`done`.

### 1. The pure units (bridged, gated)

| Unit | Lines | State | Notes |
| --- | ---: | --- | --- |
| `hscontrol/capver/` | 185 | done | `rust/capver-rs`: gate passed, diff 29/29, bench 1.4x faster |
| `hscontrol/util/` | 849 | done | `rust/util-rs`: gate passed, diff 962/962, 22 tests; bench says do not ship for speed (see below) |
| `hscontrol/dns/` | 922 | done | `rust/dns-rs`: gate passed, diff 694/694, 17 tests; the provider and setting registries |
| `hscontrol/types/` | 3870 | done | `rust/types-rs`: gate passed, diff 1866/1866, 42 tests; ~75,000 fuzz cases |

### 2. The core block (one piece, ADR-016)

Layout in `rust/research/core-design.md`.

| Go | Lines | State | Notes |
| --- | ---: | --- | --- |
| `rust/tailcfg-rs` (new) | 6552 | done | the server-side wire types: 87 tests, the 26 files of the golden corpus round-trip byte for byte, 38 structs checked field by field against the Go source; `go_json` writes Go's `encoding/json` bytes (HTML escaping, float format, key order) |
| `rust/control-rs` (new) | 5942 | done | the control protocol: `/key`, `/ts2021`, the Noise responder, HTTP/2 in the tunnel, register/map/set-dns/c2n/ping, the map stream and the `MapResponse` builder. 61 tests: 8 corpus responses rebuilt byte for byte, 12 end-to-end tunnel cases, and a real `tailscaled` 1.106.3 that logs in, stays through keep-alives and re-registers on restart (`run-evidence.sh`, `evidence/`) |
| `rust/state-rs` (new) | — | `db` + `types` slice done (2026-12-05), policy reader/decode/ACL+grant compile/owners/validate/nodeAttrs/SSH/matcher/manager/tests+sshTests/policy check done (2026-12-16); the manager's documented gaps, `report.go`'s structured report, the NodeStore and the batcher are open | explicit SQL on the original's schema (ADR-014): nodes, users, credentials and secrets, policies, the IP allocator and the ledger's schema/version checks. 224+ tests; the 36 that work on the seed run on SQLite, or on PostgreSQL with `HEADSCALE_TEST_POSTGRES_DSN` set (`cargo test`, the database per test built by `goread -seed`). Proved both ways by `rust/harness/prove-db.sh` on SQLite and `rust/harness/prove-db-pg.sh` on PostgreSQL: this crate and the original's own `hscontrol/db` dump the seed database to the same bytes, the original reads back what this crate writes, and the original `headscale serve` starts on that database and answers its CLI; the PG half also runs the IP allocator against the addresses in use. The `PolicyManager` is `state-rs::policy::manager`, proved by `huscan -manager` over 8 fixtures in `tests/fixtures/policy-manager/` byte for byte plus 32 unit tests; the `tests`/`sshTests` blocks are `state-rs::policy::{test,sshtest}`, proved by `huscan -tests` over all 125 captures (72 `policytest_results`, 53 `sshtest_results`) byte for byte plus unit tests; `CheckPolicy`/`ValidatePolicy`/`standIns` are `state-rs::policy::test`, proved by `huscan -checkpolicy` over all 948 captures (694 ok, 55 exact `test(s) failed:` answers, 199 other refusals) and 4 fixtures in `tests/fixtures/policy-check/` plus 4 unit tests transplanting the original's `TestStandIns` and `TestCheckPolicy` tables. Migrations are not applied: only a database that already carries the current release's schema is read and written |
| `hscontrol/policy/v2/` | 7594 | reader, decode (all fields), ACL and grant compile (including `CapGrant`/companion/`via`), tag owners/auto-approvers, full `validate()`, nodeAttrs, SSH, matcher layer, compiled peer-map snapshot, `PolicyManager` (caches, hashes, `SSHCheckParams`, via routes, nodeAttrs/SSH wiring), `tests`/`sshTests` and the policy check (`CheckPolicy`/`ValidatePolicy`/stand-ins) done (2026-12-16); `report.go`'s structured report and the manager's documented gaps open | HuJSON → compile → filter; the repo's own golden testdata is the oracle. The reader is `state-rs::policy::hujson`: `parse`, `standardize` and `CheckPolicyText`, proved by `rust/harness/goread/cmd/huscan` against the original's own library on `testdata/acl_results` (231 captures, byte-equal standardization) and on 14 fixtures for what the captures do not hold (trailing commas, every escape, eight refusals). The decode is `state-rs::policy::types`: `groups`, `hosts`, `tagOwners`, `acls`, `grants`, `nodeAttrs`, `ssh`, `autoApprovers`, `randomizeClientPort`, `tests`, `sshTests` and `derpMap` read with the original's rules, proved by `huscan -policy` on the 231 ACL captures (byte-identical canonical dump for the 227 accepted; the 4 decode refusals match) and by `-validate` over the grant/nodeAttrs/SSH/tests/sshTests corpora plus unit tests for null/trim/duration/derpMap/test-block shapes; the decoder strips `#`-prefixed metadata members after standardization and before deserializing, except inside an `app` member, proved by the `valid-metadata-members` and `invalid-acl-unknown-field-with-metadata` fixtures and a `policy_types` test. The ACL compile is `state-rs::policy::{compile,ipset}`: `aclToGrants`, alias resolution, `autogroup:self`, `mergeKeyedRules` and `policyutil.ReduceFilterRules`, proved by `huscan -filter` on 207 accepted policies and 1,678 nodes byte for byte (`rust/state-rs/tests/policy_filter.rs`). The grant compile is the same path — `Grant.App` into `CapGrant`, reversed companion capabilities, `Grant.Via` per-node rules, `Grant.appPart` and `autogroup:self` capabilities — proved by `huscan -filter` on 290 accepted grant policies and 4,115 nodes byte for byte, plus `fixture-grants-edge.hujson` for shapes the corpus leaves unreached or invisible after reduction; raw `Grant.App` values are compact re-serialized JSON rather than Go's source bytes. The tag owners and auto-approvers are `state-rs::policy::owners`, proved by `huscan -owners` on the same 207 policies and 1,678 nodes plus two fixtures (`tests/fixtures/policy-owners/`). The validation is `state-rs::policy::validate`, proved by `huscan -validate` — the original's own `v2.ParsePolicy` decision on 948 captures (231 ACL, 339 grant, 98 nodeAttrs, 155 SSH including `forwarding/`, 72 `policytest_results`, 53 `sshtest_results`; 750 accepted, 198 refused) and 26 fixtures (3 accepted, 23 refused), in `rust/state-rs/tests/policy_validate.rs`. The oracle is the original's parser, not a capture's `error` flag: the hosted control plane refused two policies (`acl-routes-exit-family-ipv4`/`-ipv6`) that headscale accepts. Node attributes are `state-rs::policy::node_attrs`, proved by `huscan -nodeattrs` on 71 accepted policies/468 nodes byte for byte (`tests/policy_nodeattrs.rs`). The SSH policy is `state-rs::policy::ssh`, proved by `huscan -ssh` on 91 accepted policies/1,339 nodes byte for byte (`tests/policy_ssh.rs`). The matcher layer is `state-rs::policy::matcher` (`Match`, `MatchesFromFilterRules`, `MatchFromFilterRule(Srcs)`, `ParseSrcs`), and the grant-derived bookkeeping is `state-rs::policy::compile` (`hasPerNodeGrants`, `collectRelayTargetIPs`, `collectViaTargetTags`, `viaServes`, `viaSources`, `siblingSelfSources`, `nodeOnlyMatchers`, the `Node` access decisions and the pure `CompiledPolicy` snapshot), proved by `huscan -matchers` on 207 ACL policies/1,678 nodes, 290 grant policies/4,115 nodes and 152 routes policies/1,707 nodes byte for byte (`tests/policy_matcher.rs`) plus `tests/fixtures/policy-matcher/fixture-matcher-edge.hujson` (9 nodes). The manager is `state-rs::policy::manager`, proved by `huscan -manager` over 8 fixtures in `tests/fixtures/policy-manager/` byte for byte plus 32 unit tests; the policy's `tests`/`sshTests` blocks are `state-rs::policy::{test,sshtest}`, proved by `huscan -tests` over all 125 captures (72 `policytest_results`, 53 `sshtest_results`; 89 init ok, 36 init err; 54 run_tests ok, 35 err; 70 run_ssh_tests ok, 19 err; 36 set_policy ok, 53 err) byte for byte plus unit tests for evaluation, failure caps, `SetPolicy` live-state safety and boot warnings. The policy check is `state-rs::policy::test::{check_policy, validate_policy, stand_ins}`, proved by `huscan -checkpolicy` over all 948 captures (694 ok, 55 exact `test(s) failed:` answers, 199 other refusals) and 4 fixtures in `tests/fixtures/policy-check/` (2 ok, 2 exact test failures), plus unit tests transplanting the original's `TestCheckPolicy` and `TestStandIns` tables (Go's `standIns` is unexported, so the oracle cannot dump it). Open are `report.go`'s structured report, a content hash that does not model every nil-versus-empty spelling (`deephash`), a deterministic `DebugString` rather than Go's randomized JSON bytes, and unhydrated-node user identity |
| `hscontrol/config/` | 3836 | open | koanf layering, validation, the generated reference |
| `hscontrol/db/` | 3962 | partly done | `rust/state-rs` has the reads, the writes, the credentials, the policies and the IP allocator; applying migrations, creating the schema, the server lock (`flock`, `pg_try_advisory_lock`) and the vacuum are still open |
| `hscontrol/state/` | 5969 | open | the NodeStore, the 12 mutexes, the lock order |
| `hscontrol/mapper/` | 1686 | partly done | the MapResponse builder is `control-rs/src/mapper.rs` (proved against the corpus); the batcher's change feed is `ControlState`'s `Change` (node, policy, push); the per-node connection glue and the full batcher remain with `state-rs` |
| `hscontrol/` (root) | 5080 | partly done | the control protocol is `rust/control-rs` (`noise.go`, `auth.go`'s registration tree, `poll.go`); the router, `serve.go`, the auth providers (interactive/OIDC pages) and the shutdown ladder remain |
| `hscontrol/api/headscale/v0/`, `v1/`, `v2/` | 9603 | open | the HTTP APIs (REST, not gRPC) |
| `hscontrol/derp/` + `derp/server/` | 588 | open | the DERP map, the relay server, STUN |
| `hscontrol/templates/` | 889 | open | the registration and OIDC pages |
| `hscontrol/types/change/` | 445 | open | the change algebra; `control-rs` has only the three kinds the map stream needs |
| `hscontrol/policy/`, `policy/matcher/`, `policy/policyutil/` | 371 | `matcher` and `policyutil` done | the facade is open; `policyutil.ReduceFilterRules` and `reduceCapGrantRule` are `state-rs::policy::compile`, the matcher package is `state-rs::policy::matcher`, and the peer map built on them is `state-rs::policy::compile::CompiledPolicy` |
| `hscontrol/scope/`, `db/sqliteconfig/`, `assets/` | 264 | open | small, but unbridgeable (named types and pointers) |

### 3. The CLI (rewritten in Rust with `clap`, ADR-013)

| Go | Lines | State | Notes |
| --- | ---: | --- | --- |
| `cmd/headscale/cli/` + `cli/command/` | 4692 | open | the command tree; proved by recorded CLI cases |
| `cmdline/` | 10578 | open | the original's own CLI framework; replaced, not ported (out of scope) |
| `cmd/headscale/` | 69 | open | the entry point |

Wave 0 is complete, including the control-protocol spike (ADR-012, ADR-018): a real `tailscaled`
1.106.3 logged in against `rust/spike/` with a pre-auth key and stayed up on a long-poll netmap
stream. Evidence in `rust/spike/evidence/`; `run-evidence.sh` reproduces it. The spike is
throwaway evidence, not part of the app, and nothing may be built on it.

### Speed

`bench` measures the port as its callers call it, crossing included. For nanosecond leaf
functions behind a cgo crossing it reports "do not ship for speed" (`hscontrol/util`: 3.5x
slower overall; `hscontrol/capver`: 1.4x faster). ADR-017 keeps these units out of the Go process,
so no caller is slowed today, and inside the Rust app they are called natively with no crossing.
This port is a migration (ADR-001), not a speed play: report the verdict, do not act on it by
leaving functions in Go.

## Out of scope

Closed by ADR-002 and ADR-005; never claimed, and each family must be closed in the obligation
registry by the user (waive or attest), not by the agent.

- `integration/` (Docker harness), `cmd/hi`, `cmd/dev`, `tools/*`, `integration/wasmic/wasmclient`
- `cmd/gen-openapi`, `cmd/mapresponses`, `cmd/vendorhash`, `cmd/headscale/mockoidc`
- `client/`, `client/shape/` (Go SDK)
- `gen/` (machine-generated clients — regenerated from the API contract, not ported)
- `cmdline/`, `cmdline/*` (the original's own CLI framework; replaced by `clap`, ADR-013)
- `hscontrol/offline`, `hscontrol/servertest`, `hscontrol/types/testcapture`, `hscontrol/dns/dnstest`
- TailSQL and the embedded tsnet node (`hscontrol/tailsql.go`, `hscontrol/embedded.go`)
- statsviz
- `hscontrol/util/zlog*` is replaced by `tracing` rather than ported line by line

## Open questions

1. **Answered:** the integration harness needs no source change. It builds
   `Dockerfile.integration` from the Go source, or runs a prebuilt image named by
   `HEADSCALE_INTEGRATION_HEADSCALE_IMAGE` (`integration/hsic/hsic.go:393,513`). For ADR-011, build
   an image that ships the Rust binary at `/usr/local/bin/headscale` (a
   `rust/harness/Dockerfile.rust` to write) and set that variable. The harness also exports
   `HEADSCALE_DEBUG_*` knobs (profiling, map-response dump, deadlock detector, high-cardinality
   metrics, config dump) and expects `headscale --version` to work in the image: the Rust build
   must accept the same environment configuration and either implement or ignore those knobs
   without failing to start.
2. Which read-only routes, if any, can be wired to the front door without diverging from the
   original's in-memory state (ADR-015)?
3. Which versions of `ts_noise`, `ts_control_noise`, `ts_keys` and `ts_derp` are pinned, and do
   they build against the workspace MSRV (ADR-006, ADR-009)? Answered for the control protocol:
   `ts_noise`, `ts_control_noise` and `ts_keys` 0.7.1 with `x25519-dalek` 3.0.0-pre.6 (ADR-018).
   The MSRV question stays open for the rest of the stack.
4. The obligation registry lists 669 exports and 1844 error paths without a case. In-scope units
   close theirs as they land; the out-of-scope families above need the user's waiver or
   attestation before the lift. Bring the count to the user at each checkpoint.
5. Version identity: the recorded cases pin `Headscale-Version` and `Headscale-Commit` to the
   original's values. The Rust build must report the same until the user decides otherwise.
