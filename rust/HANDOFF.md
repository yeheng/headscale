# Handoff

Written at the wave 0 checkpoint of the Rust port of headscale. Read `rust/MAP.md` first, then the
ADRs it points at; this file says only where things stand and what to do next.

## Where the port stands

- Decisions: ADR-001 … ADR-019 in `rust/DECISIONS.md`. ADR-015 (no second server), ADR-016 (the
  tangled core is ported as one piece), ADR-017 (units are gated, never wired into the Go
  process), ADR-018 (the spike's go, the pinned crates and the gaps) and ADR-019 (the plan's 11
  waves collapse into four pure units, the core block and the CLI) shape the workflow; read them
  before porting anything.
- Research: `rust/research/tailscale-rs-coverage.md`, `headscale-server-surface.md`,
  `spike-control-protocol.md` (the control-protocol wire details), `core-design.md` (the core
  block's crate layout) and `policy-oracle.md` (the 402 MB of SaaS captures).
- Golden corpus: `rust/golden/` — what the Go server itself puts on the wire (20 MapResponses,
  the register request and response, the client's status). `rust/golden/make-corpus.sh`
  reproduces it. It is the oracle for the control protocol and the mapper.
- Whole app recorded over HTTP: 547 cases in `rust/app-cases/http`. `app replay` is 547/547
  against the original and 547/547 against the front door.
- CLI recorded: 36 cases in `rust/app-cases/cli`, written by `rust/harness/record-cli.py` (the
  recorder keeps one start command for the whole app, so it cannot do the CLI and the server at
  once). `rust/app/tests/cli_cases.rs` runs them against the binary, with the same normalizer
  the recorder used; all 36 pass against the original today.
- Front door: `rust/app` is a pass-through CLI; every command execs the original.
  **Server behaviour in Rust today: none** — the whole `serve` is still Go. `app replay`'s
  "Fallback rate: 0.0%" is an artefact of the exec-style front door (ADR-017); count unit gates.
- Units: `rust/capver-rs` passed `gate` (diff 29/29, bench 1.4x faster, 9 tests),
  `rust/util-rs` passed `gate` (diff 962/962, 22 tests, bench says do not ship for speed —
  see "Speed" in MAP.md) and `rust/dns-rs` passed `gate` (diff 694/694, 17 tests, 0.2x the
  lines). `hscontrol/scope`, `hscontrol/db/sqliteconfig` and `hscontrol/assets` cannot be
  bridged and are folded into the core block.
- `rust/types-rs` passed `gate` (diff 1866/1866, 42 tests, ~75,000 fuzz cases). The four pure
  units are done.
- The core block's first two crates are done and checked: `rust/tailcfg-rs` (87 tests, the corpus
  round-trips byte for byte) and `rust/control-rs` (61 tests: corpus byte comparisons, an
  end-to-end tunnel, and a real `tailscaled` that logs in and stays — `rust/control-rs/evidence/`).
- `rust/state-rs`, the third crate of the core block, has its **database and types slice done**
  (2026-12-05): explicit SQL on the original's schema for nodes, users, credentials and secrets,
  policies and the IP allocator, plus the ledger's schema and version checks. 224 tests, no new
  dependency, no `unsafe`. The ledger's decisions are held to the original's own table: the cases
  of `hscontrol/db/versioncheck_test.go` — every allowed change, every refusal and the sentence it
  gives — run against `tests/ledger_version.rs` on a seed database of their own. Its proof is
  `rust/harness/prove-db.sh`, and it passes all three steps:
  the port and the original's own `hscontrol/db` dump the seed database to the same bytes (48
  lines), the original reads back what the port writes (65 lines), and the original
  `headscale serve` starts on that database and answers `nodes list`, `users list`,
  `auth keys list`, `api keys list`, `api oauth-clients list` and `policy get`. The Go side of the
  proof is `rust/harness/goread/` (its own module, the original through a `replace`), the Rust side
  is `rust/state-rs/examples/{dump,write}.rs`.
- Seventy-one port rules are in `rust/RULES.md`: the bridge's and the parser's limits, Go's
  Unicode tables and float format, integer-keyed map order, Go's JSON escaping, the Noise handshake response in
  the clear, hyper's `with_upgrades`, registration refusals as HTTP 200, the restart
  re-registration without an auth key, chi's 404/405/501, the body limits, the session time zone
  a PostgreSQL tool pins, datetimes compared as instants, hujson's three (a line comment the
  input ends inside, standardization that keeps byte offsets, a `CheckPolicyText` that allows a
  text which does not parse), the policy decoder's four (the alias order that makes a bare
  address a prefix, the `src`/`dst` validation asymmetry, an unmasked `netip.Prefix`, and
  `user:*@domain` never being a group member), the compile's ten (a set merges adjacent ranges,
  an absent `acls` is not an empty one, a wildcard's approved routes exclude exit routes, the
  node list must be sorted before a diff, a `CapGrant` rule is never merged, explicit `grants`
  compile before ACLs and a via grant's `app` part right after it, `App` distinguishes nil from
  `{}` and a capability value's `null` slice from `[]`, companion capabilities reverse the rule
  with a nil value, a via rule merges only by `[tag:a tag:b]`-formatted tags/sources/protocol
  and matches a node by tag and route overlap, and raw capability values are compactly
  re-serialized with the harness serializing deterministically), the owners' six
  (a tag as a `tagOwners` owner contributes no address while a tag auto-approver resolves to its
  nodes; `NodeCanHaveTag`'s user fallback cannot match a tagged node; exit routes ignore
  `autoApprovers.routes` and overlap is compared masked; `TagsOwnedByTags` is one hop;
  `exitSet` is nil versus empty and invisible in `DebugString`; `validate()` runs before these
  maps and is ported separately, not called by `owners::compile`) and the validation's six
  (a hosted capture's `error` flag is not the oracle — the original accepts `acl-routes-exit-family-ipv4`/`-ipv6`;
  an absent `action` is accepted; autogroup sides and the `autogroup:self` source restriction;
  the cumulative destination-port budget counts `autogroup:internet` as seven spans and allows
  exactly 100,000, while non-TCP/UDP/SCTP protocols require whole-range ports;
  `autoApprovers.routes` keys must be masked while `user:*@` is allowed there
  but not in `tagOwners`; `#`-prefixed metadata members are stripped before decode except inside
  an `app` member, proved by fixtures and a unit test), the tests' four (the test blocks'
  null/trim/protocol decode and shape rules; ACL tests' source rules, every-node `accept` and
  default protocol set; SSH tests' source representation, per-user rule reachability and
  check/deny annotations; bounded failure rendering plus `SetPolicy`'s sandbox/`multierr` refusal
  and boot warnings), the policy check's two (`CheckPolicy`/`ValidatePolicy` run the
  metadata-stripping parse and the write-boundary `PreparePolicy`, refusing empty input and
  wrapping a parse refusal as `parsing policy: ...`; `standIns` walks every name the policy
  mentions, strips one `user:` prefix and one trailing `@`, sets email only for a name with `@`,
  and enumerates one address per node from the two pools minus the network address and any
  carved-out policy prefix) and the matcher's five (the matcher's two internet flags
  keep capability destinations apart from exit-node selection; destination sets union parsed
  port destinations and capability prefixes and drop unparseable strings, with via sources parsed
  once per grant; relay targets read only `cap/relay` and skip the reversed companion while via
  targets come only from via-category grants; `viaServes` and `viaSources` link a router to its
  via sources and sibling self sources, not its own addresses; `BuildPeerMap` is asymmetric for
  capability sources, sibling self sources and lone exit routes, `sameUser` needs two untagged
  user-owned nodes, and `CanAccessRoutes` keeps exit routes only for the source side of an
  `internet` matcher) and the manager's eight (a failed policy/user/node update rolls back and
  can be retried; `validateUserReferences` refuses an ambiguous `user@` on a write but only logs
  at boot; `SetUsers`'s changed flag is forced by a per-node filter or SSH rules and `SetNodes`
  bumps the generation only for policy-affecting changes; per-node caches are filled only for a
  cacheable node and a tagged transition keeps its own key 0; `SSHCheckParams`'s rule order,
  `local_user` checks and localpart fallback; node cap maps' `None`, peer threshold and drained
  changed buffer; via routes' three passes, primary election and internet-only regular
  `UsePrimary`; malformed `nextdns:` warns once per change and keeps the attribute).
- The control-protocol spike (ADR-012) is **done and says go** (ADR-018): a real `tailscaled`
  1.106.3 logged in against `rust/spike/` with a pre-auth key and stayed up on a long-poll netmap
  stream. Evidence in `rust/spike/evidence/`; `run-evidence.sh` reproduces it.

## In progress or possibly broken

- `rust/state-rs` is a **slice**, not the crate: the policy engine's reader, decode, ACL and grant
  compile, tag owners/auto-approvers, validation, node attributes, SSH policy, matcher layer,
  grant-derived bookkeeping with the pure `CompiledPolicy` snapshot, `PolicyManager`
  (caches, hashes, `SSHCheckParams`, via routes, nodeAttrs/SSH wiring), the `tests`/`sshTests`
  blocks and `CheckPolicy`/`ValidatePolicy`/`standIns` are done (below);
  what is open in it is the manager's documented gaps
  (`deephash` nil-versus-empty, `DebugString` bytes, unhydrated nodes), the `report.go`
  structured report, the NodeStore, the
  batcher's change algebra, applying migrations, the server lock and the node associations
  (`AuthKey`/`User` preloads), which belong to the state layer. Its PostgreSQL statements now run against a real server: `rust/harness/prove-db-pg.sh`
  proved read, write and boot there on 2026-12-14 (45- and 61-line dumps identical, the original
  serving the database this crate wrote, the allocator continuing after the addresses in use).
  The statement tests run there too, not only in the harness scripts: `cargo test` with
  `HEADSCALE_TEST_POSTGRES_DSN='postgres://user@host:5432/postgres?sslmode=disable'` set gives
  every one of them a database of its own, built by
  `goread -seed` — the original's migrations, then the SQLite seed's rows and its
  `database_versions` row — and dropped after
  (`rust/state-rs/tests/support/seed.rs`). Without the variable they run on SQLite as before; the
  five tests of `tests/postgres.rs` say they are skipped.
- The policy engine's **compile** of ACLs and grants is done: `state_rs::policy::compile` turns a
  decoded policy into the packet filter one node is given — explicit `grants` before
  `aclToGrants`'s ordering, the alias resolution of `types.go`, `Grant.App` into `CapGrant`
  rules, the reversed companion capabilities, `Grant.Via` steering per routed node,
  `Grant.appPart` for a via grant, `autogroup:self` expanded per user with its `ip` and `App`
  parts, `buildSrcIPStrings`, `mergeKeyedRules` and `policyutil.ReduceFilterRules` — on top of
  `state_rs::policy::ipset`, which is `go4.org/netipx`'s `IPSet` (sorted, adjacent ranges merged,
  ranges split into prefixes). Its oracle is `huscan -filter`: the original's own
  `NewPolicyManager` and `FilterForNode`, the call its ACL test compares against the hosted control
  plane, dumped for every node of a capture's topology. All 207 accepted ACL policies and their
  1,678 nodes, and all 290 accepted grant policies and their 4,115 nodes, compile here to the same
  bytes, and the captures the hosted control plane refused are skipped
  (`rust/state-rs/tests/policy_filter.rs`): 24 ACL captures (22 headscale's own parser refuses too
  — 4 at decode, 18 at `validate()`, now ported — and 2 it accepts but the hosted plane refused)
  and 49 grant captures. The corpora never put an approved exit route on a node of a policy that
  also names a wildcard source, and leave several grant paths unreached or invisible after
  reduction, so fixtures in `tests/fixtures/policy-filter/` cover them (`fixture-routes-wildcard-self`
  and `fixture-grants-edge` — empty `app: {}`, companion caps, wildcard destination, merging via
  rules, exit-node internet via, `autogroup:self` capabilities and a capability grant with empty
  `SrcIPs`), and a mutation that drops one fails there. Two behaviours the diff cannot cover are
  documented rather than papered over: the original builds its node list from a Go map (both dumps
  sort the names first), and the captures' own `packet_filter_rules` are compared by the original
  with a sorting comparer, which is why this port compares to the original's compile and not to
  the recorded answers. `Grant.App` raw values are compactly re-serialized here rather than kept
  as Go's source bytes; the harness serializes `full_policy` deterministically
  (`json.Deterministic(true)`) because json/v2 randomizes map iteration when reserializing.
- The policy engine's **tag owners and auto-approvers** are done: `state_rs::policy::owners`
  compiles `resolveTagOwners` and `resolveAutoApprovers` into the two maps and the exit-node set,
  and answers what `PolicyManager` answers from them — `NodeCanHaveTag` (with the registering
  node's user fallback), `UserCanHaveTag`, `NodeCanApproveRoute` (exit routes from the exit set,
  other routes by exact key then supernet overlap), `PolicyTags`, `TagExists`, `UndefinedTag`,
  `TagsOwnedByTags` and `TagOwnedByTags`. Its oracle is `huscan -owners`: the maps parsed out of
  the original's own `PolicyManager.DebugString()` plus a truth table of those methods over
  candidates derived from the policy and topology. All 207 accepted policies and their 1,678
  nodes match byte for byte, and two fixtures in `tests/fixtures/policy-owners/` cover what the
  corpus lacks — a tag owner, a group tag owner, a tag of a tag of a tag, a tag approver, a
  wildcard user approver, default routes in `autoApprovers.routes`, an exit-node set, synthetic
  registering nodes for the fallback, and an undefined tag owner refused by both
  (`rust/state-rs/tests/policy_owners.rs`). Six mutations of the implementation are caught by
  the fixture. `validate()` is ported separately (next bullet); `Owners::compile` keeps the
  original's layering and does not call it.
- The policy engine's **validation** is done over every field the decoder reads:
  `state_rs::policy::validate` runs `Policy.validate()` in the original's order — ACLs, SSH,
  grants, the destination-port budget, nodeAttrs, tagOwners, autoApprovers, derpMap, `tests` and
  `sshTests` shapes — collecting every error. Its oracle is `huscan -validate`, the original's own
  `v2.ParsePolicy` over the 231 ACL captures (209 accepted, 22 refused), the 339 grant captures
  (290 accepted, 49 refused), the 98 nodeAttrs captures (71 accepted, 27 refused), the 155 SSH
  captures including `forwarding/` (91 accepted, 64 refused), the 72 `policytest_results`
  captures (48 accepted, 24 refused) and the 53 `sshtest_results` captures (41 accepted, 12
  refused), plus 26 fixtures in `tests/fixtures/policy-validate/` (three accepted policies — two
  with every valid shape and one carrying `#`-prefixed metadata at every level, including an
  `app` payload whose `#note` must stay — and 23 invalid for rules no capture reaches), in
  `rust/state-rs/tests/policy_validate.rs`.
- The policy engine's **node attributes** are done: `state_rs::policy::node_attrs` compiles
  `nodeAttrs` and `randomizeClientPort` into each node's capability map, with Go's nil
  `[]tailcfg.RawMessage` kept as `None` (JSON `null`, not `[]`), empty-`attr` entries skipped
  before target resolution and a failing target failing the whole compile. Its oracle is
  `huscan -nodeattrs` (`NewPolicyManager`, then `NodeCapMap(id)` for every node of the topology):
  71 accepted policies and 468 nodes match byte for byte, and the 27 refused by the original are
  refused here too (`rust/state-rs/tests/policy_nodeattrs.rs`).
- The policy engine's **SSH policy** is done: `state_rs::policy::ssh` compiles `ssh` rules into
  `tailcfg.SSHPolicy` per node — source resolution (skipping failing aliases, dropping rules with
  empty sources before the action check), the SSH user map with its `root`/`nonroot`/`localpart:*@`
  and final `"0"` entries, the accept and check actions, canonical localpart user mapping and
  self-access, `autogroup:self` per-user rules, tagged principal duplication, the empty-but-present
  destination set, and the stable check-before-accept sort. Its oracle is `huscan -ssh`
  (`NewPolicyManager`, then `SSHPolicy("https://unused", node.View())`): 91 accepted policies and
  1,339 nodes match byte for byte, and the 64 refused are refused here too, over `ssh_results/`
  and its `forwarding/` subdirectory (`rust/state-rs/tests/policy_ssh.rs`). `SSHCheckParams` and
  `PolicyManager`'s per-node cache live in `state_rs::policy::manager` (next bullet).
- The policy engine's **matcher layer and grant bookkeeping** are done: `state_rs::policy::matcher`
  ports `Match`, `MatchesFromFilterRules`, `MatchFromFilterRule(Srcs)`, `ParseSrcs` and the
  membership/overlap queries with the two internet flags kept apart, and
  `state_rs::policy::compile` adds `hasPerNodeGrants`, `collectRelayTargetIPs`,
  `collectViaTargetTags`, `viaServes`, `viaSources`, `siblingSelfSources`, `nodeOnlyMatchers`,
  the `Node` access decisions (`CanAccess*`, `CanAccessRoutes`, `RouteRanges`,
  `OfferedExitRoutes`, `InIPSet`) and the pure `CompiledPolicy` snapshot answering
  `MatchersForNode`, `NodeNeedsPeerRecompute`, `NodeIsViaTarget` and `BuildPeerMap`. Its oracle
  is `huscan -matchers`, the original's `NewPolicyManager` dump of those four answers per node:
  207 ACL policies/1,678 nodes, 290 grant policies/4,115 nodes and 152 routes policies/1,707 nodes
  match byte for byte, and `tests/fixtures/policy-matcher/fixture-matcher-edge.hujson` covers the
  shapes the corpora lack (relay companion, capability-only via tag, agent-less via tag, lone
  single-family exit route, sibling self sources).
- The policy engine's **manager** is done: `state_rs::policy::manager` ports `PolicyManager` —
  `SetPolicy`/`PreparePolicy`/`InstallPolicy`/`RestorePolicy` with `validateUserReferences` and
  rollback on failed recompiles, `SetUsers`/`SetNodes` with `equalUsers`,
  `nodesHavePolicyAffectingChanges` and `nodes_generation`, the content-hash change gates and
  per-node/global/SSH cache invalidation, `FilterForNode`, `MatchersForNode`, `BuildPeerMap`,
  `SSHPolicy` and `SSHCheckParams`, `NodeCanHaveTag`/`UserCanHaveTag`/`NodeCanApproveRoute` and
  the tag helpers, `SetRouterSession`/`ViaRoutesForPeer`, the node capability maps and their
  changed-node buffer, malformed-`nextdns:` warnings and `DebugString`. `myNodeCapMap` is the
  self-view overlay in `state_rs::policy::node_attrs`. Its oracle is `huscan -manager`, which
  runs the original's own manager through the step script of eight fixtures in
  `rust/state-rs/tests/fixtures/policy-manager/` (cache/SSH/via/ambiguous users/user references/
  user updates/lost via sources/node generation) and compares each step's dump byte for byte
  (`rust/state-rs/tests/policy_manager.rs`), plus 32 unit tests for what the fixture format
  cannot express (recompile rollback and retry, cache hits and invalidation keys, the drained
  cap-map buffer, concurrent access, malformed nextdns), plus the `RunTests`/`RunSSHTests`/boot
  warnings and `SetPolicy`'s sandbox `tests`/`sshTests` evaluation with `multierr` aggregation
  (below). Open: the content hash is SHA-256 over deterministic encodings rather than Go's
  `deephash` (merged nil-versus-empty spellings), `DebugString` is a deterministic diagnostic
  form rather than Go's randomized JSON bytes, an unhydrated node's user identity follows the
  unified `user_id` model, and `report.go`'s structured report is not ported; the module doc
  lists each gap.
- The policy engine's **`tests` and `sshTests` blocks** are done: `state_rs::policy::test`
  evaluates ACL reachability assertions against the compiled global filter (ACLs plus grants) and
  `state_rs::policy::sshtest` evaluates SSH assertions against each destination node's compiled
  `SSHPolicy`, both with the original's alias/source resolution, every-node `accept` and
  any-address `deny`, default protocol set, protocol and port matching, SSH user map
  (`root`/`*`/literal), `autogroup:self` source-user scoping, per-node/per-source failure
  short-circuit, `check_denied`/`deny_via_check` annotations and the bounded failure rendering
  (100 lines, 256-byte labels, `... and N more`). `PolicyManager` runs both at boot as warnings
  (`NewPolicyManager`), refuses a policy write whose blocks fail by evaluating both in a sandbox
  before the write lock and joining both failure classes with Go's `multierr`, installs nothing
  on failure, and exposes `run_tests`/`run_ssh_tests` (`RunTests`/`RunSSHTests`); `InstallPolicy`
  and `RestorePolicy` do not rerun tests. Its oracle is `huscan -tests`: the original's own
  `NewPolicyManager`, `RunTests`, `RunSSHTests` and `SetPolicy` over the capture's policy and
  topology for all 72 `policytest_results` and 53 `sshtest_results` captures (125 total: 89 init
  ok, 36 init err; 54 run_tests ok, 35 err; 70 run_ssh_tests ok, 19 err; 36 set_policy ok, 53 err),
  compared byte for byte by `rust/state-rs/tests/policy_tests.rs`, including the failure text;
  plus unit tests for the pure evaluation, failure caps, `SetPolicy` live-state safety and boot
  warn-and-continue. `report.go`'s structured report (`Explain`, `FailedTest`, `PolicyError`,
  `Placement`, `testError`, `sourceSentence`) is not ported (the rendering is exact, the
  structured report is open).
- The policy engine's **policy check** is done: `state_rs::policy::test::{check_policy,
  validate_policy, stand_ins}` port `CheckPolicy`, `ValidatePolicy` and `standIns` — `CheckPolicy`
  parses with metadata stripping, builds stand-ins for non-empty input and runs `ValidatePolicy`,
  which is `PolicyManager::prepare_policy` (validation plus the write-boundary `tests`/`sshTests`);
  empty input reaches the write boundary with no users or nodes and is refused
  (`ERR_POLICY_EMPTY`), and a parse refusal is wrapped `parsing policy: ...`. Its oracle is
  `huscan -checkpolicy` (the original's own `v2.CheckPolicy`): all 948 captures compare by
  accept/refuse decision, with the 55 `test(s) failed:` answers compared byte for byte (694 ok,
  55 test failures, 199 other refusals), plus 4 fixtures in `tests/fixtures/policy-check/` (2 ok,
  2 exact test failures), in `rust/state-rs/tests/policy_check.rs`. Four unit tests in
  `policy::test::tests` transplant the original's `TestStandIns` table (users, tags, IDs, emails,
  exact IPv4/IPv6 sequences, carved-out prefixes) and `TestCheckPolicy`, because Go's `standIns`
  is unexported and `huscan` cannot dump it.
- The policy engine's **decode** is done for every field:
  `state_rs::policy::types` reads `groups`, `hosts`, `tagOwners`, `acls`, `grants`, `nodeAttrs`,
  `ssh`, `autoApprovers`, `randomizeClientPort`, `tests`, `sshTests` and `derpMap` with the
  original's rules — the alias forms, port ranges, owner and approver kinds, `netip` prefixes,
  null-versus-absent semantics, the Go `time.ParseDuration` check period, the strict DERP map,
  the test blocks' trim/null/field rules and numeric protocol normalization. Its `-policy`
  oracle is `huscan -policy` over the 231 ACL captures: the 227 the original decodes end up
  byte-identical and the 4 it refuses (group members written `user:*@domain`) are refused here
  too (`rust/state-rs/tests/policy_types.rs`). The other families are held through `-validate`
  (`grant_results`, `nodeattrs_results`, `ssh_results`, `policytest_results`, `sshtest_results`),
  the test-block oracle, the compiled nodeAttrs/SSH dumps, and unit tests for
  null/trim/duration/derpMap/test-block decode shapes. Decode strips `#`-prefixed metadata
  members after standardization and before deserializing, except inside an `app` member, proved
  by the `valid-metadata-members` and `invalid-acl-unknown-field-with-metadata` fixtures and
  `tests/policy_types.rs`. The module's doc lists what the corpus cannot exercise:
  case-insensitive and duplicate member names (serde_json keeps the last of duplicate names where
  Go refuses) and `-`/`_` field-name folding.
- The policy engine's **reader** is done: `state_rs::policy::hujson` parses a policy text as
  `hujson.Parse` does (`parse`), standardizes it as `hujson.Standardize` does while keeping every
  byte offset, and answers `CheckPolicyText`'s three refusals. Its proof is a differential against
  the original's own library, `rust/harness/goread/cmd/huscan`: 231 ACL captures of
  `hscontrol/policy/v2/testdata/` standardize to the same SHA-256, and 14 fixtures in
  `rust/state-rs/tests/fixtures/hujson/` cover what the captures do not — trailing commas, every
  escape, eight refusals — plus 14 policy texts checked the same way by `CheckPolicyText`. A
  mutation that keeps a trailing comma passes all 231 captures and fails one fixture, which is why
  the fixtures are there.
- `rust/state-rs` keeps `nodes.host_info` as the exact JSON text the column holds, so whatever
  writes that column has to produce Go's `tailcfg.Hostinfo` field order and `omitzero` rules;
  `examples/write.rs` does. A future writer that builds a `Hostinfo` from a MapRequest must marshal
  it with `tailcfg_rs::go_json`, not with `serde_json`.
- `validate_username` and Go's Unicode tables are duplicated inside `rust/state-rs` because
  `rust/util-rs` declares `rust-version = 1.97` and this crate declares 1.92; MAP.md's open
  question 3 decides it.
- `rust/spike/` is finished and is evidence only: do not build on it and do not wire it into
  `rust/app`. Its findings live in `rust/research/spike-control-protocol.md`.
- The recording's seed (`rust/harness/seed/`) is a binary database plus a Noise key. Rebuild it
  with `rust/harness/make-seed.sh` only when the original's schema or CLI changes, and re-record
  afterwards: every case's expected database state depends on it.
- Cases run in name order and state accumulates within one server start. Renaming a case changes
  what later cases see.

## Next

1. The rest of `rust/state-rs`: the policy's remaining pieces (`report.go`'s structured report
   and the manager's documented gaps — `deephash` nil-versus-empty, `DebugString` bytes,
   unhydrated nodes), then the NodeStore and the batcher's change algebra, behind
   `control_rs::ControlState`. The database slice, packet filter (ACLs and grants), validation,
   owner maps, node attributes, SSH policy, matcher layer, `CompiledPolicy`, the `PolicyManager`
   (caches, hashes, `SSHCheckParams`, via routes, nodeAttrs/SSH wiring), the `tests`/`sshTests`
   blocks and the policy check (`CheckPolicy`/`ValidatePolicy`/stand-ins) are proved; what they
   still need is the state layer that owns and calls them (its `NewPolicyManager` first calls
   `validate()` before resolving the owner maps), and the 547 HTTP cases through a Rust `serve`.
2. Then `app` (the server, the router, the shutdown ladder) with `serve` in Rust.
3. Then the CLI in Rust with `clap`, proved by the 36 recorded cases.
4. The wave checkpoint report: gates, diff counts, replay, the real fallback state and the
   number of blockers `rust-anything obligations . --check` lists.

## Environment

- `GOPROXY=https://goproxy.cn,direct` to fetch Go modules (`proxy.golang.org` times out here);
  `GOPROXY=off` once the cache is warm. `rust/harness/build-original.sh` builds the original.
- `tailscale` / `tailscaled` are installed; the Go control client dials plain HTTP first, so a
  control server needs no TLS for local proof.
- Skill to load next: `rust-anything` (this one), then `rust/MAP.md`.
