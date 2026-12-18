//! The policy engine, as the original has it in `hscontrol/policy/v2`.
//!
//! The engine is ported in the order its own dependencies run, and each step
//! keeps its own oracle:
//!
//! 1. [`hujson`] — the reader. A policy is `HuJSON`: JSON with comments and
//!    trailing commas. Ported, held to the original's grammar and to byte-equal
//!    standardization on the captured policies (`rust/harness/goread/cmd/huscan`).
//! 2. The policy types — `types.go`: the ACLs, tags, hosts, grants, node
//!    attributes, SSH rules, auto-approvers, `tests`/`sshTests` and DERP map,
//!    decoded the way the original decodes them ([`types`]), including the
//!    `#`-prefixed metadata members the original strips before decoding.
//! 3. The compile step — [`compile`]: a decoded policy to the filter rules one
//!    node is given, which is what a `MapResponse` carries, including the
//!    `autogroup:self` expansion and the reduction to the node's own addresses
//!    and the routes it serves. [`ipset`] is the address set every alias
//!    resolves to, `go4.org/netipx`'s `IPSet`. ACL and `grants` compile on the
//!    same path: `Grant.App` capability rules, companion capabilities and
//!    `Grant.Via` steering are included.
//! 4. The authorization maps and the decisions read from them — [`owners`]:
//!    `resolveTagOwners` and `resolveAutoApprovers`, then `NodeCanHaveTag`,
//!    `UserCanHaveTag`, `NodeCanApproveRoute`, `PolicyTags`, `TagExists`,
//!    `UndefinedTag`, `TagsOwnedByTags` and `TagOwnedByTags`.
//! 5. The policy's cross-field validation — [`validate`]: `Policy.validate()`
//!    after the decode and before any compile, over every field the decoder
//!    reads (ACLs, SSH, grants, the destination-port budget, node attributes,
//!    tag owners, auto-approvers, DERP map, `tests` and `sshTests` shapes).
//! 6. Node attributes — [`node_attrs`]: `compileNodeAttrs`, the capability map
//!    of every node from `nodeAttrs` and `randomizeClientPort`.
//! 7. The SSH policy — [`ssh`]: `compileSSHRules` and `sshPolicyForNode`, the
//!    `tailcfg.SSHPolicy` each node is given.
//! 8. The matcher layer and the grant-derived bookkeeping — [`matcher`] and
//!    the access decisions and [`compile::CompiledPolicy`] snapshot in
//!    [`compile`]: `MatchFromFilterRule(Srcs)`, a rule's source/destination
//!    sets and the two internet flags; `hasPerNodeGrants`,
//!    `collectRelayTargetIPs`, `collectViaTargetTags`, `viaServes`,
//!    `viaSources`, `siblingSelfSources`, `nodeOnlyMatchers`; and the pure
//!    answers `MatchersForNode`, `NodeNeedsPeerRecompute`, `NodeIsViaTarget`
//!    and `BuildPeerMap` over [`compile::Node`]'s `CanAccess*`,
//!    `CanAccessRoutes`, `RouteRanges` and `OfferedExitRoutes`.
//! 9. The manager — [`manager`]: `PolicyManager`, the stateful owner of the
//!    policy in force: `SetPolicy`/`PreparePolicy`/`InstallPolicy`/
//!    `RestorePolicy`, `SetUsers`, `SetNodes` with rollback on a failed
//!    recompile, the content-hash change gates and cache invalidation,
//!    `FilterForNode`/`SSHPolicy`/`SSHCheckParams`, the tag and route
//!    authorization answers, `SetRouterSession`/`ViaRoutesForPeer`, the
//!    nodeAttrs cap maps and changed-node buffer, and `DebugString`.
//!    `myNodeCapMap` is the self-view overlay in [`node_attrs`].
//! 10. The policy's own test blocks — [`test`] and [`sshtest`]: `tests` ACL
//!     reachability assertions and `sshTests` SSH reachability assertions,
//!     run against the compiled filter and SSH rules from a policy write
//!     (`SetPolicy`), at boot as warnings, and on demand (`RunTests`,
//!     `RunSSHTests`).
//! 11. The report — [`report`]: `report.go`'s `Explain`, a refusal of a
//!     policy as data with the place of each problem, and `policyInvalid`,
//!     how the CLI and API v0 print it. Every step hands its refusals on as
//!     a [`report::Failure`] tree, the shape of the original's errors; the
//!     older `String` answers are rendered from it.
//!
//! Steps 1 to 11 are ported. The oracle is the same for all of them:
//! `hscontrol/policy/v2/testdata/` holds captures of the hosted control plane's
//! own answers (`rust/research/policy-oracle.md`), so a family of policy is a
//! table of cases with a known answer rather than a hope.
//!
//! # What is not ported
//!
//! - The manager's documented gaps (its module doc lists them in full): the
//!   content hash is SHA-256 over deterministic encodings rather than Go's
//!   `deephash`, so nil-versus-empty spellings the policy model merges (for
//!   example an absent `groups` map and `{}`) hash the same; `DebugString` is a
//!   deterministic diagnostic form, not Go's randomized `json.MarshalIndent`
//!   bytes; and an unhydrated node's user identity follows the unified
//!   `user_id` model.
//! - The order of the original's map walks where two members are both refused
//!   (`groups`, `hosts`, `tagOwners`, `routes`): Go's map order is random, so
//!   which of the two it names first is not reproducible; this port answers in
//!   the order of the text.

pub mod compile;
pub mod hujson;
pub mod ipset;
pub mod manager;
pub mod matcher;
pub mod node_attrs;
pub mod owners;
pub mod report;
pub mod ssh;
pub mod sshtest;
pub mod test;
pub mod types;
pub mod validate;
