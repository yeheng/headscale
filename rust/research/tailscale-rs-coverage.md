# Can `tailscale/tailscale-rs` supply the SERVER side of headscale's `tailscale.com` dependency?

**Scope.** Headscale (Go) depends on the Go module `tailscale.com` for essentially all of its
control-plane protocol surface. This document assesses whether the official Rust project
[`tailscale/tailscale-rs`](https://github.com/tailscale/tailscale-rs) can supply the *server*
half of that surface for a Rust reimplementation of headscale.

**Method.** No web search. All claims below come from primary sources fetched with `curl`:

| Shorthand | Base URL |
| --- | --- |
| `TSRS <path>:<line>` | `https://raw.githubusercontent.com/tailscale/tailscale-rs/main/<path>` (line numbers from the fetched file) |
| `TSGO <path>:<line>` | `https://raw.githubusercontent.com/tailscale/tailscale/a2da5fbcaa53/<path>` — the exact commit headscale pins (`headscale/go.mod:94`) |
| `HS <path>:<line>` | `/Users/yeheng/workspaces/headscale-rust/headscale/<path>` (the headscale Go checkout under review) |
| `docs.rs/<crate>` | `https://docs.rs/<crate>/latest/<crate>/` |
| `crates.io/<crate>` | `https://crates.io/api/v1/crates/<crate>` |

Repository tree listings used to discover file paths:
`https://api.github.com/repos/tailscale/tailscale-rs/git/trees/main?recursive=1` (761 entries) and
`https://api.github.com/repos/tailscale/tailscale/git/trees/a2da5fbcaa53?recursive=1` (3790 entries).

**Bottom line up front.** `tailscale-rs` is a **client** library. It contains a genuinely reusable
server-side Noise IK responder primitive (`ts_noise::ik::ReceivedHandshake`), a complete DERP
*wire-format* layer (`ts_derp::frame`), and the Tailscale key types (`ts_keys`) — but its
control-protocol serde crate is directionally biased toward the client: `MapResponse`,
`RegisterResponse`, `PingRequest`, `DnsConfig`, `UserProfile`, `PeerChange`, `TkaInfo`, `Debug` and
`ClientVersion` are **`Deserialize`-only**, while `RegisterRequest` and `PingResponse` are
**`Serialize`-only**. There is **no DERP server**, **no STUN server**, **no HTTP `/ts2021` upgrade
handler**, and **no zstd-frame map-response writer**. A Rust headscale would have to write the
control-server protocol types itself, using `tailscale-rs` only as a reference and for a handful of
reusable primitives.

---

## 1. What headscale imports from `tailscale.com`, and what covers it

### 1.1 How the inventory was built

```
grep -rn '"tailscale.com/' --include=*.go . \
  | grep -v '_test.go' | grep -v '^./integration/' | grep -v '^./tools/'
```

`integration/` and `tools/` are test/tooling-only (e.g. `HS cmd/vendorhash/main.go` imports
`tailscale.com/cmd/nardump/nardump`, which is a build-time hash helper, not runtime server code), so
they are excluded from the "server-relevant" column. Two grep hits are string literals, not imports:
`"tailscale.com/"` at `HS hscontrol/policy/v2/types.go:2503` and `"tailscale.com/cap/tailsql\"` at
`HS hscontrol/types/config_docs_generated.go:41`.

The pinned version is `tailscale.com v1.105.0-pre.0.20261112091541-a2da5fbcaa53`
(`HS go.mod:94`), plus `tailscale.com/client/tailscale/v2 v2.12.0` (`HS go.mod:95`).

### 1.2 Mapping table

"Files" = number of non-test, non-integration, non-tools `.go` files importing the package.

| `tailscale.com` package | Files | Server-relevant? | Rust crate | Verdict |
| --- | --- | --- | --- | --- |
| `tailcfg` | 49 | **Yes — core** | `ts_control_serde` (partial), `ts_capabilityversion`, `ts_nodecapability`, `ts_peercapability` | **Must write** most server-side types; see §2 |
| `types/key` | 18 | **Yes — core** | `ts_keys` (partial) | **Partial**; several key types missing, one type mismatch (§5) |
| `types/views` | 17 | Yes (read-only views over DB models) | none | **Must write** (or drop; Go `views.Slice`/`views.ValuePointer` are a Go-generics idiom) |
| `net/tsaddr` | 12 | **Yes** (CGNAT range, exit routes, `IsTailscaleIP`, `TailscaleServiceIP`, `TailscaleViaRange`) | none | **Must write** (~12 small const/predicate fns) |
| `util/set` | 10 | Yes (generic set) | none | **Must write** (trivial; or use `std::collections::HashSet`) |
| `util/dnsname` | 6 | **Yes** (`SanitizeHostname`, `ValidHostname`, `ValidLabel`, `HasSuffix`) | none | **Must write** — name sanitisation must match Go byte-for-byte |
| `util/rands` | 5 | Yes (`HexString`) | none | **Must write** (trivial) |
| `util/multierr` | 5 | Yes | none | **Must write** (or use `anyhow`/`thiserror`) |
| `envknob` | 5 | Yes (`Bool`, `RegisterString`) | none | **Must write** (trivial) |
| `tailcfg/nodecap` | 4 | **Yes** (`SSH`, `Admin`, `FileSharing`, `HTTPS`, `DefaultAutoUpdate`, `SSHEnvironmentVariables`) | `ts_nodecapability` | **Partial**: `NodeCap<'a> = &'a str` with a TODO for well-known caps — `TSRS crates/capabilities/ts_nodecapability/src/lib.rs:29-33` |
| `util/cmpver` | 3 | **Yes** (`Compare`, used by `capver`) | none | **Must write** (numeric, not lexical: `v1.100 > v1.98`) |
| `types/logger` | 3 | Yes (`logger.Discard`, `logger.Logf`) | none | **Must write** (trivial) |
| `tailcfg/peercap` | 3 | **Yes** (`Taildrive`, `TaildriveSharer`, `Relay`, `RelayTarget`) | `ts_peercapability` | **Covered** for the names headscale uses — `TSRS crates/capabilities/ts_peercapability/src/lib.rs:110-152` |
| `util/truncate` | 2 | Yes | none | **Must write** (trivial) |
| `types/netmap` | 2 | Test-only (`HS hscontrol/types/testcapture/testcapture.go`, `HS hscontrol/servertest/client.go`) | none | Not needed for server |
| `types/dnstype` | 2 | **Yes** (`dnstype.Resolver`) | `ts_control_serde::DnsResolver` (partial) | **Partial** — `ts_control_serde`'s resolver is `Deserialize`-only and lacks the `use_with_exit_node`/bootstrap coverage needed to *emit* (`TSRS crates/control_plane/ts_control_serde/src/dns.rs:78-101`) |
| `net/netx` | 2 | Yes (`netx.DialFunc`, for the embedded tsnet node + tailsql) | none | **Must write** or drop the embedded-node feature |
| `net/memnet` | 2 | Yes (in-memory network for tailsql / servertest) | none | **Must write** or drop |
| `cap/tailsql` | 2 | Yes (tailsql capability name) | none | **Must write** (a string constant) |
| `wgengine/filter/filtertype` | 1 | Test-only (`HS hscontrol/types/testcapture/testcapture.go:32`) | `ts_packetfilter_serde` (for `tailcfg.FilterRule`, not `filtertype.Match`) | Not needed for server emit; see §6 |
| `wgengine/filter` | 1 | Test-only (`HS hscontrol/servertest/client.go:28`) | none | Not needed |
| `util/zstdframe` | 1 | **Yes — critical** (`HS hscontrol/poll.go:23,437`) | none | **Must write** (zstd frame + LE u32 length prefix; §9) |
| `util/slicesx` | 1 | Yes (`Filter`) | none | **Must write** (trivial) |
| `util/mak` | 1 | Yes (`mak.Set`) | none | **Must write** (trivial) |
| `util/eventbus` | 1 | Test-only (`HS hscontrol/servertest/client.go`) | none | Not needed |
| `util/deephash` | 1 | Yes (policy change detection, `HS hscontrol/policy/v2/policy.go`) | none | **Must write** (or use a different policy-diff mechanism) |
| `util/backoff` | 1 | Yes (`HS hscontrol/embedded.go`) | none | **Must write** (or use `backoff` crate) |
| `types/persist` | 1 | Test-only (`HS hscontrol/servertest/client.go`) | `ts_keys::PersistState` (different purpose) | Not needed |
| `types/opt` | 1 | **Yes** (`opt.Bool`, `opt.NewBool`, used for `MapResponse.CollectServices`) | none | **Must write** — three-state bool with `null`/`true`/`false` (§9) |
| `types/ipproto` | 1 | Test-only (`HS hscontrol/util/test.go`) | `ts_packetfilter_serde::IpProto` | Covered |
| `tsweb` | 1 | Yes (`HS hscontrol/debug.go`) | none | **Must write** or replace with `axum`/`hyper` |
| `tsnet` | 1 | Yes (`HS hscontrol/embedded.go` — headscale joins its own tailnet to serve tailsql) | `tailscale` (the client crate) | **Partial**: `tailscale` is a *client*; `tsnet.Server` is an in-process server-side node. Reachable via `tailscale::Device`, but semantics differ |
| `net/wsconn` | 1 | **Yes** (`HS hscontrol/derp/server/derp_server.go:252`) | none | **Must write** (WebSocket→`net.Conn` adapter) |
| `net/tsdial` | 1 | Test-only (`HS hscontrol/servertest/client.go`) | none | Not needed |
| `net/stunserver` | 1 | **Yes — critical** (`HS hscontrol/derp/server/derp_server.go:390`) | none (only a STUN *client* in `ts_netcheck`) | **Must write** (§4) |
| `net/netutil` | 1 | **Yes** (`NewOneConnListener`, `HS hscontrol/noise.go`) | none | **Must write** (a one-connection listener; trivial) |
| `net/netmon` | 1 | Test-only | `ts_netmon` (different role) | Not needed |
| `ipn/store` | 1 | Yes (`HS hscontrol/embedded.go` — `store.New`) | none | **Must write** or drop embedded node |
| `ipn` | 1 | Yes (`HS hscontrol/embedded.go`) | none | **Must write** or drop embedded node |
| `health` | 1 | Test-only | none | Not needed |
| `feature/c2n` | 1 | Test-only | none | Not needed |
| `derp/derpserver` | 1 | **Yes — critical** (`HS hscontrol/derp/server/derp_server.go:68`) | none | **Must write** (§4) |
| `derp` | 1 | **Yes** (`derp.ProtocolVersion`, `HS hscontrol/derp/server/derp_server.go:304`; `derp.ValidateRegion`, `HS hscontrol/derp/derp.go`) | `ts_derp::frame` (wire types + `PROTOCOL_VERSION`) | **Partial**: frame codec reusable; `ValidateRegion` must be written |
| `control/controlhttp/controlhttpserver` | 1 | **Yes — critical** (`HS hscontrol/noise.go:29,118`) | none | **Must write** (HTTP `/ts2021` upgrade: `Upgrade: tailscale-control-protocol` + `X-Tailscale-Handshake` base64 init, plus the WebSocket variant) |
| `control/controlclient` | 1 | Test-only (`HS hscontrol/servertest/client.go`) | `ts_control` | Not needed |
| `control/controlbase` | 1 | **Yes — critical** (`HS hscontrol/noise.go:28`) | `ts_noise::ik::ReceivedHandshake` + `ts_control_noise::{Header, MessageType, BiCodec}` | **Partial — the responder primitive exists** (§3) |
| `cmd/nardump/nardump` | 1 | Build tool only (`HS cmd/vendorhash/main.go`) | none | Not needed |
| `client/tailscale/v2` | 1 | Test-only (`HS hscontrol/types/testcapture/testcapture.go`) | none | Not needed |
| `client/tailscale/apitype` | 1 | Test-only | none | Not needed |
| `client/local` | 1 | Yes (`HS hscontrol/embedded.go`) | none | **Must write** or drop embedded node |
| `cap/secrets` | 1 | Yes (`HS hscontrol/policy/v2/types.go`) | none | **Must write** (capability-name constants) |

**Summary of §1.** Of the 50 server-relevant imports, `tailscale-rs` fully covers **2**
(`tailcfg/peercap`, `types/ipproto`), partially covers **8** (`tailcfg`, `types/key`,
`tailcfg/nodecap`, `types/dnstype`, `derp`, `control/controlbase`, `tsnet`, `types/persist`), and
covers **0** of the remaining ~40. Roughly 20 of the 50 are trivial utility packages that any Rust
port would write in a few dozen lines each; the load-bearing gaps are `control/controlbase`
(server side), `control/controlhttp/controlhttpserver`, `derp/derpserver`, `net/stunserver`,
`util/zstdframe`, and the server-direction halves of `tailcfg`.

---

## 2. `ts_control_serde`: does it contain the control-protocol wire types a control SERVER needs?

### 2.1 What exists

`ts_control_serde` is `#![no_std]` + `alloc` (`TSRS crates/control_plane/ts_control_serde/src/lib.rs:2-6`)
and exports (`TSRS .../src/lib.rs:26-45`; corroborated by `docs.rs/ts_control_serde` "List of all items"):

Structs: `ControlDialPlan`, `ControlIpCandidate`, `Debug`, `DerpMap`, `DerpRegion`, `DerpRegionId`,
`DerpServer`, `DnsConfig`, `DnsResolver`, `Endpoint`, `HostInfo`, `Login`, `MapRequest`,
`MapResponse`, `NetInfo`, `Node`, `PeerChange`, `PingRequest`, `PingResponse`, `RegisterAuth`,
`RegisterRequest`, `RegisterResponse`, `Service`, `StableNodeId`, `TkaInfo`, `TpmInfo`, `User`,
`UserProfile`.
Enums: `DerpIpUsage`, `DnsRecord`, `DnsResolverAddr`, `EndpointType`, `LinkType`, `PingType`,
`ServiceProto`, `SignatureType`.
Type aliases: `DerpLatencyMap`, `LoginId`, `MarshaledSignature`, `NodeId`, `UserId`.

So the *names* headscale needs are largely present. The problem is direction.

### 2.2 The direction problem (the decisive finding)

Verified twice — from source and from docs.rs trait-implementation listings for `0.7.1`:

| Type | headscale must | `ts_control_serde` provides | Source |
| --- | --- | --- | --- |
| `MapRequest` | **deserialize** | `Serialize` + `Deserialize` ✅ | `TSRS crates/control_plane/ts_control_serde/src/netmap.rs:47-49`; `docs.rs/ts_control_serde/struct.MapRequest.html` |
| `MapResponse` | **serialize** | `Deserialize` **only** ❌ | `TSRS .../src/netmap.rs:249` (`#[derive(Default, Debug, Clone, Deserialize)]`); `docs.rs/ts_control_serde/struct.MapResponse.html` (0 `Serialize` mentions) |
| `Node` | **serialize** | `Serialize` + `Deserialize` ✅ | `TSRS .../src/node.rs:43-45` |
| `RegisterRequest` | **deserialize** | `Serialize` **only** ❌ | `TSRS .../src/register.rs:70` (`#[derive(Clone, Debug, Default, Serialize)]`) |
| `RegisterResponse` | **serialize** | `Deserialize` **only** ❌ | `TSRS .../src/register.rs:148` |
| `PingRequest` | **serialize** | `Deserialize` **only** ❌ | `TSRS .../src/ping.rs:40` |
| `PingResponse` | **deserialize** | `Serialize` **only**, and it is a **unit struct** ❌ | `TSRS .../src/ping.rs:97-100` (`pub struct PingResponse;`) |
| `DnsConfig` | **serialize** | `Deserialize` **only** ❌ | `TSRS .../src/dns.rs:11` |
| `DnsRecord` | **serialize** | `Deserialize` **only** (hand-written) ❌ | `TSRS .../src/dns.rs:172-233` |
| `User`, `Login`, `UserProfile` | **serialize** | `Deserialize` **only** ❌ | `TSRS .../src/user.rs:14,49,75` |
| `PeerChange` | **serialize** | `Deserialize` **only** ❌ | `TSRS .../src/netmap.rs:463-465` |
| `TkaInfo` | serialize | `Deserialize` **only** ❌ | `TSRS .../src/tka_info.rs:5` |
| `Debug` | **serialize** | `Deserialize` **only** ❌ | `TSRS .../src/debug.rs:11` |
| `ClientVersion` | serialize | `Deserialize` **only** ❌ | `TSRS .../src/client_version.rs:8` |
| `ControlDialPlan`, `ControlIpCandidate` | serialize | `Deserialize` **only** ❌ | `TSRS .../src/dial_plan.rs:10,22` |
| `DerpMap`, `DerpRegion`, `DerpServer`, `HomeParams` | **serialize** | `Serialize` + `Deserialize` ✅ | `TSRS .../src/derp_map.rs:47-51,152-155,222-226,296-300` |
| `HostInfo` | **serialize** | `Serialize` + `Deserialize` ✅ | `TSRS .../src/host_info.rs:16-18` |
| `NetInfo`, `LinkType` | serialize | `Serialize` + `Deserialize` ✅ | `TSRS .../src/net_info.rs:34-36,22-24` |
| `Service`, `ServiceProto`, `TpmInfo`, `Location`, `EnvType` | serialize | `Serialize` + `Deserialize` ✅ | `TSRS .../src/service.rs:19-21,4-6`; `.../src/tpm.rs:11-13`; `.../src/location.rs:12-14`; `.../src/env_type.rs:6` |

This is exactly the shape you would expect from a crate written to talk *to* a control server. The
upstream authors even left a marker: `// TODO (dylan): MapResponse: add missing fields`
(`TSRS crates/control_plane/ts_control_serde/src/netmap.rs:231`).

### 2.3 Fields present in Go's `tailcfg.MapResponse` but absent from `ts_control_serde::MapResponse`

From `TSGO tailcfg/tailcfg.go:2114-2138` and the `MapResponse` struct (field tags at
`TSGO tailcfg/tailcfg.go` `type MapResponse struct`):

| Go field | headscale uses it? | `ts_control_serde` |
| --- | --- | --- |
| `Health []string` | no | **commented out** — `TSRS .../src/netmap.rs:396` |
| `DisplayMessages map[DisplayMessageID]*DisplayMessage` | no | **commented out** — `TSRS .../src/netmap.rs:412` |
| `SSHPolicy *SSHPolicy` | **yes — heavily** (`HS hscontrol/mapper/builder.go:185`; 58 `tailcfg.SSHPolicy`, 50 `tailcfg.SSHRule`, 54 `tailcfg.SSHAction`, 64 `tailcfg.SSHPrincipal` references in `hscontrol/`) | **commented out** — `TSRS .../src/netmap.rs:416` |
| `PacketFilter []FilterRule` (singular) | no (headscale uses plural) | present as `Option<Ruleset>` — `TSRS .../src/netmap.rs:356` |
| `PacketFilters map[string][]FilterRule` | **yes** (`HS hscontrol/mapper/builder.go:257`) | present as `ts_packetfilter_serde::Map<'a>` — `TSRS .../src/netmap.rs:377` |
| `PeerSeenChange`, `OnlineChange` (`map[NodeID]bool`) | no | present as `BTreeMap<NodeId, bool>` — `TSRS .../src/netmap.rs:341,345` |
| `ControlTime`, `KeepAlive`, `Domain`, `CollectServices`, `Peers`, `PeersChanged`, `PeersRemoved`, `PeersChangedPatch`, `UserProfiles`, `DERPMap`, `DNSConfig`, `Node`, `Debug`, `PingRequest`, `DefaultAutoUpdate`, `Seq`, `MapSessionHandle`, `TKAInfo`, `DomainDataPlaneAuditLogID`, `ControlDialPlan`, `ClientVersion`, `PopBrowserURL` | yes (most) | present |

### 2.4 Types headscale needs that `ts_control_serde` does not have at all

Confirmed absent from `TSRS crates/control_plane/ts_control_serde/src/` (18 modules: `client_version`,
`debug`, `derp_map`, `dial_plan`, `dns`, `env_type`, `host_info`, `location`, `net_info`, `netmap`,
`node`, `ping`, `register`, `service`, `tka_info`, `tpm`, `user`, `util`) and from
`docs.rs/ts_control_serde` "List of all items":

- `tailcfg.EarlyNoise` — used at `HS hscontrol/noise.go:249-268` (`nodeKeyChallenge`, camelCase;
  `TSGO tailcfg/tailcfg.go:3089-3093`). `ts_keys` has `ChallengePublicKey` but no `EarlyNoise` struct
  and no `ChallengePrivateKey` (`TSRS crates/utils/ts_keys/src/lib.rs:128-134`, comment: *"The client
  never handles challenge private keys, so we only create a public key type"*).
- `tailcfg.SSHPolicy` / `SSHRule` / `SSHAction` / `SSHPrincipal` / `SSHPolicyRule`.
- `tailcfg.SetDNSRequest` / `SetDNSResponse` (`HS hscontrol/noise.go` `SetDNSHandler`).
- `tailcfg.OverTLSPublicKeyResponse` — the `/key` response (`HS hscontrol/handlers.go:246`;
  `TSGO tailcfg/tailcfg.go:2978-2991`, camelCase `legacyPublicKey`/`publicKey`). `ts_control` has a
  **private** `ControlPublicKeys { legacy_public_key, public_key }` with `#[serde(rename_all =
  "camelCase")]` (`TSRS crates/control_plane/ts_control/src/client/connect.rs:144-148`) — usable as a
  reference, not as a dependency.
- `tailcfg.RegisterResponseAuth.Oauth2Token` — deliberately dropped (`TSRS .../src/register.rs:16-19`).
- `tailcfg.C2NUpdateResponse`, `DERPAdmitClientRequest`/`Response`, `TokenRequest`,
  `AuditLogRequest`, `QueryFeatureRequest`/`Response`, `SetDeviceAttributesRequest`,
  `ServiceIPMappings`.
- `tailcfg.NetPortRange` / `PortRange` / `PortRangeAny` — modelled as
  `ts_packetfilter_serde::DstPort` instead (§6); the deprecated `Bits *int` field is absent.
- `tailcfg.RawMessage` — replaced by `&serde_json::value::RawValue` inside
  `ts_nodecapability::Values` (`TSRS crates/capabilities/ts_nodecapability/src/lib.rs:35-45`).
- `tailcfg.NodeView`, `HostinfoView`, `DERPMapView`, `UserProfileView` — Go `types/views` wrappers;
  no Rust analogue.
- `tailcfg.UnmarshalNodeCapViewJSON`, `tailcfg.Match` (the `filtertype.Match` alias), and the
  `NodeAttr*` / `Capability*` constant families (`NodeAttrDisableIPv4`, `NodeAttrDefaultAutoUpdate`,
  `NodeAttrSuggestExitNode`, `NodeAttrDNSSubdomainResolve`, `NodeAttrSSHBehaviorV1`,
  `NodeAttrMaxKeyDuration`, `NodeAttrProbeUDPLifetime`, `NodeAttrNativeIPV4`,
  `NodeAttrStoreAppCRoutes`, `NodeAttrServiceHost`, `NodeAttrTailnetDisplayName`, …).

### 2.5 Fields present in Go's `tailcfg.Node` but absent or reshaped in `ts_control_serde::Node`

Go's `Node` (`TSGO tailcfg/tailcfg.go`, `type Node struct`) vs `TSRS .../src/node.rs:43-236`:

| Go field | Go tag | `ts_control_serde::Node` | Impact |
| --- | --- | --- | --- |
| `Addresses []netip.Prefix` | (always emitted) | `addresses: (ipnet::Ipv4Net, ipnet::Ipv6Net)` — a **2-tuple** (`TSRS .../src/node.rs:82`) | **Blocker.** headscale supports IPv6-only nodes: `filterIPv4` drops the IPv4 CGNAT prefix for `NodeAttrDisableIPv4` (`HS hscontrol/types/node.go:58-69`, used at `HS hscontrol/types/node.go:1522-1527`). A fixed `(v4, v6)` tuple cannot express a 1-element `Addresses`. |
| `AllowedIPs []netip.Prefix` | `omitzero` (nil is special) | `allowed_ips: Option<Vec<ipnet::IpNet>>` (`TSRS .../src/node.rs:89`) | Good match for the nil-vs-empty distinction |
| `KeySignature tkatype.MarshaledSignature` | `omitempty`; Go `[]byte` ⇒ **base64 string** (`TSGO types/tkatype/tkatype.go:21-22`) | `key_signature: Option<MarshaledSignature<'a>>` where `MarshaledSignature<'a> = &'a [u8]` (`TSRS .../src/node.rs:16`, `:73`) | **Bug for a server.** serde serialises `&[u8]` as a JSON **array of numbers**, not base64. A Rust server emitting a TKA node-key signature would produce `KeySignature: [1,2,3]`. Same issue for `RegisterRequest::device_cert` / `signature` (`TSRS .../src/register.rs:120-126`). |
| `Cap CapabilityVersion` | `omitzero` | `cap: CapabilityVersion`, always emitted (`TSRS .../src/node.rs:128`) | headscale deliberately zeroes self `Cap` (`HS hscontrol/mapper/builder.go:123`); a Rust port must add `skip_serializing_if` |
| `ComputedName`, `ComputedNameWithHost` | `omitzero` | **absent** | Wire drift if headscale ever sets them |
| `StableTailnetID` | `omitzero` (capver 148) | **absent** | `ts_capabilityversion` *defines* V148 for it (`TSRS crates/capabilities/ts_capabilityversion/src/lib.rs:339-340`) but `Node` has no such field |
| `Hostinfo HostinfoView` | `omitzero` | `host_info: HostInfo<'a>` — non-`Option`, always emitted (`TSRS .../src/node.rs:124`) | Rust port needs `Option` + `skip_serializing_if` |
| `Created time.Time` | `omitzero` | `created: DateTime<Utc>`, always emitted (`:126`) | ditto |
| `MachineAuthorized`, `Expired`, `UnsignedPeerAPIOnly`, `IsWireGuardOnly`, `IsJailed`, `Sharer`, `DataPlaneAuditLogID` | `omitzero` / `omitempty` | present but **unconditionally emitted** — the container is `#[serde(rename_all = "PascalCase", default)]` with **no** `skip_serializing_if` anywhere (`TSRS .../src/node.rs:44`) | A Rust server using this type as-is would emit every Go-omitted zero field. Must re-derive. |
| `LegacyDERPString` (`DERP`) | `omitzero` | present, `#[deprecated]`, custom `legacy_derp_string` module; `None` serialises as `""`, not omitted (`TSRS .../src/node.rs:238-289`) | Rust port must add `skip_serializing_if` |
| `Tags`, `PrimaryRoutes`, `Endpoints`, `Capabilities`, `CapMap`, `ExitNodeDNSResolvers` | `omitempty` | present | ditto |

---

## 3. Noise: server-side handshake primitives

### 3.1 What headscale does

`HS hscontrol/noise.go` implements the Tailscale control "noise" handshake on the **server** side at
`/ts2021`:

- `ts2021UpgradePath = "/ts2021"` (`HS hscontrol/noise.go:65`).
- `controlhttpserver.AcceptHTTP(req.Context(), writer, req, *h.noisePrivateKey, ns.earlyNoise)`
  (`HS hscontrol/noise.go:118`) — this calls `controlbase.Server` under the hood
  (`TSGO control/controlhttp/controlhttpserver/controlhttpserver.go:96`).
- `ns.conn.Peer()` gives the client's `key.MachinePublic`; `ns.conn.ProtocolVersion()` the negotiated
  version (`HS hscontrol/noise.go:138-139`).
- Version floor: `isSupportedVersion(v) = v >= capver.MinSupportedCapabilityVersion`
  (`HS hscontrol/noise.go:286-288`), floor = **123** (`HS hscontrol/capver/capver_generated.go:95`).
- Early payload: `"\xff\xff\xffTS"` + big-endian u32 length + JSON `tailcfg.EarlyNoise`
  (`HS hscontrol/noise.go:72`, `:249-268`), written *inside* the Noise tunnel before HTTP/2 starts.
- Noise session then carries an **unencrypted HTTP/2** server (`Protocols.SetUnencryptedHTTP2(true)`,
  `HS hscontrol/noise.go:229-241`) served over a one-connection listener
  (`netutil.NewOneConnListener`, `HS hscontrol/noise.go:243`).

### 3.2 What `tailscale-rs` exposes

**`ts_control_noise` is client-only.** Its entire public surface is
`BiCodec`, `Codec`, `MAX_MESSAGE_SIZE`, `Rx`, `Tx`, `Error`, `Handshake`, `Header`, `Initiation`,
`MessageType` (`TSRS crates/control_plane/ts_control_noise/src/lib.rs:8-12`; confirmed by
`docs.rs/ts_control_noise` "List of all items"). `Handshake` has exactly two methods, both client-side:

- `Handshake::initialize(prologue, node_machine_key, control_public_key, capability_version) -> (Self, String)`
  — builds a Noise IK **initiation** and returns it base64-encoded for the
  `X-Tailscale-Handshake` header (`TSRS crates/control_plane/ts_control_noise/src/handshake.rs:32-52`).
- `Handshake::complete(self, conn, node_machine_key)` — reads the control server's 3-byte header +
  body and finalises as the **initiator** (`TSRS .../src/handshake.rs:55-93`).

There is **no** `Handshake::accept` / responder entry point.

**But the responder primitive does exist, one crate down, in `ts_noise`.**

- `ts_noise::ik::ReceivedHandshake` — *"A partially completed handshake, where the peer is the
  handshake's initiator"* (`TSRS crates/net/protocol/ts_noise/src/ik.rs:16-17`).
  - `ReceivedHandshake::new(packet: &mut [u8], prologue: &[u8], my_static: &X25519KeyPair) -> Option<Self>`
    (`TSRS .../src/ik.rs:32`) — performs `prologue`, `<- s`, `-> e`, `es`, opens `s`, `ss`, opens the
    empty payload. Exposes `peer_static_pub` (the client's machine key).
  - `ReceivedHandshake::finish(self, packet: &mut [u8]) -> Session` with
    `RESP_SIZE = size_of::<Resp>()` = 48 (`TSRS .../src/ik.rs:26,61-79`).
- `ts_noise::core::Session { initiator_to_responder, responder_to_initiator, role }`
  (`TSRS crates/net/protocol/ts_noise/src/core.rs:38-44`) and
  `ts_control_noise::BiCodec: From<Session>` **already handles `Role::Responder`**, wiring
  `tx = responder_to_initiator` / `rx = initiator_to_responder`
  (`TSRS crates/control_plane/ts_control_noise/src/codec.rs:57-70`).

### 3.3 Exactly what is reusable, and what must be written

| Piece | Reusable? | Source |
| --- | --- | --- |
| Noise protocol name `Noise_IK_25519_ChaChaPoly_BLAKE2s` | ✅ identical to Go | `TSRS crates/net/protocol/ts_noise/src/ik.rs:14` vs `TSGO control/controlbase/handshake.go:26-29` |
| `Init` / `Resp` wire layouts (32+32+16+0+16 = 96; 32+16 = 48) | ✅ | `TSRS crates/net/protocol/ts_noise/src/messages.rs:20-68` vs `TSGO control/controlbase/messages.go:33-87` |
| Responder handshake (`ReceivedHandshake`) | ✅ **this is the key reusable server primitive** | `TSRS crates/net/protocol/ts_noise/src/ik.rs:16-79` |
| Prologue mixing | ✅ but **caller-supplied** — `ReceivedHandshake::new` takes `prologue: &[u8]`; the server must build `"Tailscale Control Protocol v" + client_version` from the **client's** advertised version | `TSRS .../src/ik.rs:32`; Go: `TSGO control/controlbase/handshake.go:36-42` (`protocolVersionPrologue`), used at `:249` from `clientVersion` |
| HKDF/BLAKE2s/ChaCha20Poly1305 state machine | ✅ matches Go (`SimpleHkdf::<Blake2s256>::new(Some(ck), ikm)` + empty info) | `TSRS crates/net/protocol/ts_noise/src/core.rs:26-37` vs `TSGO control/controlbase/handshake.go:352-366` |
| Frame header (1-byte type + BE u16 length) and `MessageType` values 0x1/0x2/0x3/0x4 | ✅ | `TSRS crates/control_plane/ts_control_noise/src/messages.rs:6-32` vs `TSGO control/controlbase/messages.go:8-27` |
| Initiation framing (BE u16 version + header + 96-byte payload = 101 bytes) | ✅ structurally identical | `TSRS .../src/messages.rs:36-60` vs `TSGO control/controlbase/messages.go:33-49` |
| `MAX_MESSAGE_SIZE = 4096`, chunk size `4096-3-16 = 4077` | ✅ identical | `TSRS crates/control_plane/ts_control_noise/src/codec.rs:12-18` vs `TSGO control/controlbase/conn.go:25-33` |
| Nonce layout (4 zero bytes + BE u64 counter), `u64::MAX` exhaustion guard | ✅ | `TSRS .../src/codec.rs:94-101` vs `TSGO control/controlbase/conn.go:385-396` |
| Record encrypt/decrypt codec | ✅ via `BiCodec` | `TSRS .../src/codec.rs:105-190` |
| **Server-side initiation parsing** | ❌ **must write.** `Initiation` derives only `IntoBytes, KnownLayout, Immutable` — **not** `TryFromBytes`/`FromBytes` — so it cannot be cast from an incoming buffer; the server must parse the 2-byte version + 3-byte `Header` + 96-byte payload by hand | `TSRS crates/control_plane/ts_control_noise/src/messages.rs:36-38` |
| **Sending `MessageType::Error` frames** | ❌ **must write.** `Codec<Tx>::encode` unconditionally emits `MessageType::Record`; there is no API to emit an unauthenticated error frame. Go's `controlbase.Server` has `sendErr` for this (`TSGO control/controlbase/handshake.go:212-226`) and it is how headscale reports "unexpected handshake message type" / "wrong handshake initiation length". Also `Codec<Rx>::decode` *swallows* an incoming `Error` frame by returning `Ok(None)` (`TSRS .../src/codec.rs:177-186`), which is client-appropriate but wrong for a server | `TSRS .../src/codec.rs:105-131,177-186` |
| **`/ts2021` HTTP upgrade** (plain `Upgrade: tailscale-control-protocol` + base64 `X-Tailscale-Handshake`, and the WebSocket subprotocol variant) | ❌ **must write.** Constants exist only as private strings in `ts_control` (`TSRS crates/control_plane/ts_control/src/client/connect.rs:15-17`), matching `TSGO control/controlhttp/controlhttpcommon/controlhttpcommon.go:9-15` | — |
| **Early-payload writer** (`\xff\xff\xffTS` + BE u32 len + JSON `EarlyNoise`) | ❌ **must write** (headscale: `HS hscontrol/noise.go:249-268`) | — |
| **Corked-write + hijack + drain-buf semantics** (`corkConn`, `netutil.NewDrainBufConn`) | ❌ **must write** if you want byte-identical behaviour; `TSGO control/controlhttp/controlhttpserver/controlhttpserver.go:83-114,163-230` | — |
| `ts_control_noise` is `std` + `tokio` (not `no_std`) | constraint | `TSRS crates/control_plane/ts_control_noise/Cargo.toml:22-30` |

**Verdict for §3.** Reusable: the Noise IK responder, the frame codec, the constants. Must write:
initiation parsing, error-frame emission, the HTTP upgrade, the early payload, and the HTTP/2-over-
Noise plumbing. That is a few hundred lines, not a research project — this is the single best
`tailscale-rs` contribution to a server port.

---

## 4. DERP and STUN

### 4.1 What headscale embeds

`HS hscontrol/derp/server/derp_server.go`:

- `derpserver.New(derpKey, util.TSLogfWrapper())` with `derpKey key.NodePrivate` (`:57-68`);
  `SetVerifyClientURL` / `SetVerifyClientURLFailOpen(false)` when `verify_clients` is on (`:71-73`).
- `DERPHandler` on `/derp`: requires `Upgrade: derp` or `websocket` (`:180-217`); the WebSocket
  path uses subprotocol `"derp"`, `websocket.CompressionDisabled`, and `wsconn.NetConn` (`:218-256`);
  the plain path hijacks and writes `HTTP/1.1 101 Switching Protocols` with
  `Derp-Version: <derp.ProtocolVersion>` and `Derp-Public-Key: <key.NodePublic.MarshalText()>`
  (`:257-311`) — note the key text is **`nodekey:<hex>`**, not `derp:<hex>`.
- `DERPProbeHandler` for `/derp/probe` (HEAD/GET, `Access-Control-Allow-Origin: *`) (`:313-333`).
- `DERPBootstrapDNSHandler` for `/bootstrap-dns` (`:335-387`).
- `ListenSTUN` → `stunserver.New(ctx)` + `srv.Listen(...)` (`:389-400`).
- `NewDERPVerifyTransport` — a custom `http.RoundTripper` for client verification (`:402-420`).
- `GenerateRegion()` builds a `tailcfg.DERPRegion` with `RegionID`/`RegionCode`/`RegionName`,
  one `tailcfg.DERPNode` (`HostName`, `DERPPort`, `IPv4`, `IPv6`, `InsecureForTests`, `STUNPort`)
  (`:91-177`).
- `HS hscontrol/derp/derp.go` adds `derp.ValidateRegion` plus DERP-map loading from files/URLs.

### 4.2 What `ts_derp` provides

`ts_derp`'s README is literally *"Tailscale derp protocol and client"*
(`TSRS crates/net/underlay/ts_derp/README.md`). The crate root exports `Client`, `DefaultClient`,
`dial::{dial_region_tcp, dial_region_tls, dial_server}`, `Nonce`, `RegionId`, `RegionInfo`,
`ServerConnInfo`, `IpUsage`, `TlsValidationConfig`, and `pub mod frame`
(`TSRS crates/net/underlay/ts_derp/src/lib.rs:11-17`; `docs.rs/ts_derp` "List of all items").
**There is no server.**

What *is* there is a complete, reusable **wire-format** layer:

| Item | `ts_derp` | Go `derp` |
| --- | --- | --- |
| All 16 frame types with matching byte values (`ServerKey` 0x01 … `Restarting` 0x15, incl. `ForwardPacket` 0x0a) | `TSRS crates/net/underlay/ts_derp/src/frame/frame_type.rs:10-60` | `TSGO derp/derp.go:66-118` |
| `originator()` and `is_privileged()` classification | `TSRS .../frame/frame_type.rs:63-95` | server-side equivalent in `TSGO derp/derpserver/derpserver.go` |
| 5-byte TLV header (`typ: u8`, `len: BE u32`) + `Header::LEN_BYTES = 5` | `TSRS .../frame/header.rs:11-56` | `TSGO derp/derp.go` frame header |
| `Magic` = `DERP🔑` = `44 45 52 50 F0 9F 94 91` | `TSRS .../frame/magic.rs:20-25` | `TSGO derp/derp.go:30-32` |
| `MAX_PACKET_SIZE = 64 KiB`, `MAX_INFO_LEN = 1 MiB`, `KEEP_ALIVE = 60`, `PROTOCOL_VERSION = 2` | `TSRS .../frame/mod.rs:29-44` | `TSGO derp/derp.go:41-49` |
| `ServerKey { magic, key }` (40 bytes, `repr(C, packed)`) | `TSRS .../frame/body/server_key.rs:14-30` | `TSGO derp/derp.go` `FrameServerKey` |
| `ClientInfo { key, nonce }` + `ClientInfoPayload { can_ack_pings, is_prober, mesh_key, version }` | `TSRS .../frame/body/client_info.rs:20-37` | `TSGO derp/derp_client.go` `ClientInfo` |
| `ServerInfo { nonce }` + `ServerInfoPayload { version, token_bucket_bytes_per_second, token_bucket_bytes_burst }` | `TSRS .../frame/body/server_info.rs:16-52` | `TSGO derp/derpserver/derpserver.go:1940-1942` |
| `SendPacket`, `RecvPacket`, `ForwardPacket`, `PeerGone` (+`PeerGoneReason`), `PeerPresent`, `WatchConns`, `ClosePeer`, `NotePreferred`, `Ping`, `Pong`, `Health`, `Restarting`, `KeepAlive` | `TSRS .../frame/body/*.rs` | `TSGO derp/derp.go` |
| `tokio_util` `Encoder`/`Decoder` (`frame::Codec`) over `RawFrame` | `TSRS .../frame/codec.rs:8-99` | Go uses `bufio.ReadWriter` |
| NaCl `crypto_box` (SalsaBox) seal/open of the `ClientInfo`/`ServerInfo` JSON payloads, incl. the `crypto_box::SalsaBox` construction and nonce plumbing | `TSRS crates/net/underlay/ts_derp/src/client.rs:232-283`; `TSRS .../src/lib.rs:19-40` | `TSGO derp/derp_client.go` / `derpserver.go:1867-1876,1942+` |

Directional bias again: `ClientInfoPayload` is `Serialize`-only and `ServerInfoPayload` is
`Deserialize`-only (`TSRS .../frame/body/client_info.rs:32-37`, `.../server_info.rs:34-38`).
`Client::recv_one` only handles `KeepAlive`, `Ping`, `PeerGone` and `RecvPacket`, and has explicit
`TODO`s for `ForwardPacket` and the rest (`TSRS crates/net/underlay/ts_derp/src/client.rs:152-215`).

**One naming trap.** `ts_derp`'s `ServerKey` frame carries a `ts_keys::DerpServerPublicKey`, whose
text prefix is `"derp"` (`TSRS crates/utils/ts_keys/src/lib.rs:136-140`). Go's DERP server key is a
`key.NodePrivate`/`key.NodePublic`, whose text form is `nodekey:<hex>`
(`TSGO derp/derpserver/derpserver.go:416,738-741`; `TSGO types/key/node.go:36`). The raw 32 bytes on
the wire are identical, but headscale's `Derp-Public-Key` HTTP header
(`HS hscontrol/derp/server/derp_server.go:297-306`) must be `nodekey:…`. A Rust port must use
`ts_keys::NodePublicKey` for that header, not `DerpServerPublicKey`.

### 4.3 STUN

`tailscale-rs` has **no STUN server**. `ts_netcheck` builds STUN *binding requests* with the
third-party `stun_rs` crate and decodes responses — `new_txn()` and `try_decode()`
(`TSRS crates/net/underlay/ts_netcheck/src/stun.rs:16-49`). That is client-only. headscale's
`stunserver.New(ctx)` + `Listen` (`HS hscontrol/derp/server/derp_server.go:389-400`) must be
reimplemented; `stun_rs` could supply the message codec, but the server loop, the
`SO_REUSEPORT`/pktinfo behaviour and the reply shape that "matches what Tailscale's own derpers
send" are headscale's to write.

### 4.4 What a Rust DERP server must write from scratch

Cross-referencing `TSGO derp/derpserver/derpserver.go` (3419 lines) with what `ts_derp` supplies:

1. Client registry: `clientSet` / `dupClientSet` / `pickActiveClient` / duplicate-connection policy
   (`TSGO .../derpserver.go:107-392`).
2. `Server.accept` / `sclient.run` — the per-connection frame loop and send-queue ring
   (`TSGO .../derpserver.go:456-514,797-838,1159-1332`).
3. Handshake: read `ClientInfo`, decrypt the payload, `sendServerKey`, `sendServerInfo`, `initMetacert`
   / `MetaCert` / `ModifyTLSConfigToAddMetaCert` (`TSGO .../derpserver.go:839-902,1867-1876,1942+`;
   metacert prefix `derpkey` from `TSGO derp/derpconst/derpconst.go:11`).
4. `verifyClient` + `SetVerifyClientURL` / `SetVerifyClientURLFailOpen` / `SetDisallowedAppNames` /
   `SetTailscaledSocketPath` (`TSGO .../derpserver.go:608-647,1800-1866`).
5. Mesh: `SetMeshKey` / `HasMeshKey` / `MeshKey`, `WatchConns` handling, `PeerPresent`/`PeerGone`
   broadcast, region watchers (`TSGO .../derpserver.go:596-606,964-1122,1354-1364`). `ts_keys` has
   **no** `DERPMesh` equivalent (Go's is a bare 64-hex string, `TSGO types/key/derp.go:20-90`).
6. Rate limiting: `RateConfig`, `LoadAndApplyRateConfig`, `UpdateRateLimits`, `xrate.Limiter`
   (`TSGO .../derpserver.go:669-731,1562-1636`).
7. `PacketForwarder` interface, `handleFrameSendPacket` / `handleFrameForwardPacket` / `lookupDest`
   (`TSGO .../derpserver.go:395-415,1422-1560`).
8. Keep-alive ticker, `handleFramePing`/`queuePong`, `noteClientActivity`, `Close`, `IsClientConnectedForTest`.
9. Drop accounting / metrics (`recordDrop`, `genDroppedCounters`, `dropReasonKindLabels`).
10. HTTP surface: `/derp` upgrade (plain + WebSocket), `/derp/probe`, `/derp/latency-check`,
    `/bootstrap-dns`, plus headscale's `Derp-Fast-Start` header and `headscale-derp-verify` scheme
    (`HS hscontrol/derp/server/derp_server.go:33-38,180-420`).
11. STUN server (`net/stunserver`).
12. `derp.ValidateRegion` (`HS hscontrol/derp/derp.go:39+`) — headscale's own region validator.

**Verdict for §4.** `ts_derp::frame` saves you from re-deriving the wire format (~1 200 lines of
`derp.go` constants and structs) but nothing else. The DERP server proper — roughly 3 400 lines of
Go — has no Rust counterpart in `tailscale-rs`.

---

## 5. Keys: `ts_keys` vs `tailscale.com/types/key`

### 5.1 Encoding

Go encodes keys as `<prefix><64 lowercase-or-uppercase hex digits>` via `appendHexKey` /
`parseHex` (`TSGO types/key/util.go:53-87`; the parser accepts both cases via `fromHexChar`,
`TSGO types/key/util.go:89-101`). Private keys use hex too — there is **no base64** for
machine/node/disco/challenge/tailnet-lock keys at this commit
(`TSGO types/key/machine.go:18-31`, `TSGO types/key/node.go:22-36`).

`ts_keys` matches: `parse_hex` / `write_hex` / `to_hex_string` produce and require
`<prefix>:<64 hex digits>`, lowercase on write, `{:02x}` (`TSRS crates/utils/ts_keys/src/util.rs:30-88`).
Both `Display` and `serde::Serialize` go through `to_hex_string`
(`TSRS crates/utils/ts_keys/src/macros.rs:96-127`).

### 5.2 Type-by-type coverage

| Go type | Go prefix | `ts_keys` | Verdict |
| --- | --- | --- | --- |
| `key.NodePublic` | `nodekey:` (`TSGO types/key/node.go:36`) | `NodePublicKey` / `"nodekey"` (`TSRS crates/utils/ts_keys/src/lib.rs:178-186`) | ✅ |
| `key.NodePrivate` | `privkey:` (`TSGO types/key/node.go:29`) | `NodePrivateKey` / `"privkey"` (`:181-185`) | ✅ |
| `key.MachinePublic` | `mkey:` (`TSGO types/key/machine.go:31`) | `MachinePublicKey` / `"mkey"` (`:153-161`) | ✅ |
| `key.MachinePrivate` | `privkey:` (`TSGO types/key/machine.go:24`) | `MachinePrivateKey` / `"privkey"` (`:158-162`) | ✅ |
| `key.DiscoPublic` | `discokey:` (`TSGO types/key/disco.go:23`) | `DiscoPublicKey` / `"discokey"` (`:142-150`) | ✅ |
| `key.DiscoPrivate` | (no text form; raw) | `DiscoPrivateKey` / `"privkey"` (`:146-151`) | ✅ (prefix is cosmetic) |
| `key.ChallengePublic` | `chalpub:` (`TSGO types/key/chal.go:17`) | `ChallengePublicKey` / `"chalpub"` (`:128-134`) | ✅ |
| `key.ChallengePrivate` | **refuses to marshal** (`TSGO types/key/chal.go:41-44`) | **absent** — `TSRS .../src/lib.rs:128-130`: *"The client never handles challenge private keys, so we only create a public key type"* | ❌ **must write.** headscale calls `key.NewChallenge()` and `ns.challenge.Public()` on the **server** (`HS hscontrol/noise.go:107-113`, `:249-268`) |
| `key.TLPublic` / `key.NLPublic` | `nlpub:` (and `tlpub:` for CLI) (`TSGO types/key/tl.go:28,35`) | `NetworkLockPublicKey` / `"nlpub"` (`:167-175`) — **but modelled as X25519** | ⚠️ **type mismatch.** Go's `TLPrivate`/`TLPublic` are **ed25519** (`k [ed25519.PrivateKeySize]byte`, `TSGO types/key/tl.go:44-47`), i.e. 64-byte private / 32-byte public signing keys. `ts_keys` generates them with `create_x25519_keypair_types!` (`TSRS .../src/macros.rs:186-273`), i.e. 32-byte X25519 DH keys. `ts_control_serde::RegisterRequest::nl_key` uses this type (`TSRS crates/control_plane/ts_control_serde/src/register.rs:87`), so a Rust port that stores TKA keys via `ts_keys` will be wire-incompatible with Go's `nlpub:`/`nlpriv:` payloads. |
| `key.TLPrivate` | `nlpriv:` (`TSGO types/key/tl.go:21`) | `NetworkLockPrivateKey` / `"nlpriv"` (`:171-175`) | ⚠️ same mismatch |
| `key.ControlPrivate` | **JSON byte array**, not a typed string (`TSGO types/key/control.go:38-46`) | **absent** | ❌ **must write** (only needed if you replicate Tailscale SaaS DB serialisation; Go itself marks it deprecated) |
| `key.DERPMesh` | bare 64-hex, no prefix (`TSGO types/key/derp.go:20-90`) | **absent** | ❌ **must write** for DERP meshing (§4.4 item 5) |
| `key.HardwareAttestationPublic` | `hwattestpub:` (`TSGO types/key/hardware_attestation.go:20`) | **absent** | ❌ **must write** if you want to parse `MapRequest.HardwareAttestationKey` as a typed key (currently `Option<Vec<u8>>`, `TSRS crates/control_plane/ts_control_serde/src/netmap.rs:64-70`) |
| `key.NodePublic` binary form | `np` prefix (`TSGO types/key/node.go:40`) | **absent** | ❌ low priority |
| `NodePublicWithBadOldPrefix` / `ShortString` / `Shard` / `Compare` | — | **absent** (`Debug`/`Display` are full hex) | ❌ **must write** if headscale's log/UI output must match |
| NaCl `SealTo` / `OpenFrom` / `SharedKey` on `MachinePrivate`/`NodePrivate`/`DiscoPrivate` | — | `to_crypto_box()` conversion only (`TSRS .../src/macros.rs:36-52,126-140`); no `seal_to`/`open_from` helpers | ❌ **must write** (headscale does not use them on the server path, but `EarlyNoise`'s node-key challenge does) |
| Clamping | Go clamps `NewMachine` / `NewNode` / `NewDisco` (`TSGO types/key/machine.go:42-47`, `TSGO types/key/node.go:55-63`, `TSGO types/key/disco.go:36-42`); `clamp25519Private` at `TSGO types/key/util.go:49-51` | `random_x25519_private()` uses `x25519_dalek::StaticSecret::random().to_bytes()` (`TSRS .../src/util.rs:83-85`) | ⚠️ **verify.** x25519-dalek clamps on construction, so the *derived public key* matches, but the *serialised private bytes* must be compared against Go's before you trust on-disk key compatibility. |
| Zero-value handling | `Public()` panics on a zero key (`TSGO types/key/machine.go:60-63`) | `Default` for public key types returns a **random** key, with a `TODO: get rid of this default impl` (`TSRS .../src/macros.rs:55-62`) | ⚠️ **trap.** A `Default`-derived `Node`/`MapResponse` in `ts_control_serde` therefore contains *random* node/machine/disco keys, not zero keys. Never round-trip a default-constructed value to the wire. |
| Private-key serialisation guard | Go has none beyond `MarshalText` | `ts_keys::Export<T>` wrapper: serialisable but not usable for crypto without `import()`; private-key `Debug`/`Display` print `<prefix>:[redacted]` (`TSRS .../src/lib.rs:49-125`, `.../src/macros.rs:150-175`) | ✅ nice-to-have; note `Export` is `Serialize`/`Deserialize` for **public** keys and `Deserialize`-only for private |

**Verdict for §5.** `ts_keys` covers the four key types headscale actually stores and transmits
(node, machine, disco, challenge-public) with the correct encoding. It does **not** cover
`ChallengePrivate` (needed on the server), `DERPMesh`, `ControlPrivate`,
`HardwareAttestationPublic`, or the ed25519 tailnet-lock keys — and its X25519 model of
`NetworkLockPublicKey`/`PrivateKey` is a genuine incompatibility with Go.

---

## 6. Packet filter: `ts_packetfilter_serde` vs `tailscale.com/wgengine/filter` + `filtertype`

### 6.1 What headscale emits

headscale's **production** code does not import `wgengine/filter` at all — only
`HS hscontrol/types/testcapture/testcapture.go:32` (`filtertype.Match`, golden-test capture) and
`HS hscontrol/servertest/client.go:28` (`filter`, test client) do. It emits `tailcfg.FilterRule`
(`HS hscontrol/policy/v2/compiled.go:696,756,1075,1110,1271`; `HS hscontrol/policy/v2/filter.go:60-75`;
`HS hscontrol/policy/policyutil/reduce.go:27-170`) and wraps it in
`MapResponse.PacketFilters = map[string][]tailcfg.FilterRule{"base": filter}`
(`HS hscontrol/mapper/builder.go:255-260`).

`tailcfg.FilterRule` (`TSGO tailcfg/tailcfg.go:1721-1777`) has: `SrcIPs []string`, `SrcBits []int`
(deprecated, `omitempty`), `DstPorts []NetPortRange` (`omitempty`), `IPProto []int` (`omitempty`),
`CapGrant []CapGrant` (`omitempty`). `tailcfg.NetPortRange` (`TSGO tailcfg/tailcfg.go:1570-1578`) has
`IP string`, `Bits *int` (`omitempty`), `Ports PortRange`. `tailcfg.CapGrant`
(`TSGO tailcfg/tailcfg.go:1582-1600`) has `Dsts []netip.Prefix`, `Caps []peercap.Cap` (deprecated),
`CapMap PeerCapMap` (`omitempty`).

`filtertype.Match` (`TSGO wgengine/filter/filtertype/filtertype.go:69-95`) is the *compiled runtime*
type and additionally has `SrcCaps []nodecap.Cap` and a `SrcsContains func` field tagged
`json:"-"`. headscale never emits it.

### 6.2 Coverage

| `tailcfg.FilterRule` field | headscale emits? | `ts_packetfilter_serde` | Verdict |
| --- | --- | --- | --- |
| `SrcIPs []string` | **yes** | `src_ips: Vec<SrcIp<'a>>` — an enum of `IpRange` (`*`, prefix, `a-b` range) or `NodeCap` (`cap:<name>`) (`TSRS crates/net/overlay/ts_packetfilter_serde/src/srcip.rs:17-24`, `.../src/ip_range.rs:21-27`) | ✅ semantics covered, ⚠️ see §6.3 |
| `SrcBits []int` | no (`HS hscontrol/util/addr.go:24` only mentions it) | **absent** | ✅ fine (deprecated since capver 7) |
| `DstPorts []NetPortRange` | **yes** | `dst_ports: Vec<DstPort>` where `DstPort { ip: IpRange, ports: RangeInclusive<u16> }`, serialised as `{"IP":…,"Ports":{"First":…,"Last":…}}` (`TSRS .../src/dst_port.rs:13-50`) | ✅ field-for-field equivalent, except the deprecated `Bits` |
| `IPProto []int` | **yes** (`ipp.Protocol.toIANAProtocolNumbers()`) | `ip_proto: Vec<IpProto>` with `IpProto(isize)`, `NULL_DEFAULTS = [ICMP, ICMPv6, TCP, UDP]`, `skip_serializing_if = "IpProto::is_default_set"` (`TSRS .../src/ip_proto.rs:8-100`; `.../src/filter_rule.rs:96-103`) | ✅ Go's "nil or empty means TCP, UDP, and ICMP" (`TSGO tailcfg/tailcfg.go:1757-1762`) — note ts's default set is **4** protocols (adds ICMPv6) whereas Go's doc says three; check against `TSGO wgengine/filter` before relying on it |
| `CapGrant []CapGrant` | **yes** | `FilterRule::Application(AppRule { src_ips, cap_grant })` (`TSRS .../src/filter_rule.rs:16-24,118-126`) | ✅ |
| `CapGrant.Dsts []netip.Prefix` | **yes** | `dsts: Vec<ipnet::IpNet>` (`TSRS .../src/cap_grant.rs:11-20`) | ✅ (`netip.Prefix` and `ipnet::IpNet` both print `addr/len` without masking) |
| `CapGrant.Caps []peercap.Cap` | no (deprecated) | deserialised into `peer_caps`; **not** re-serialised (`TSRS .../src/cap_grant.rs:22-60`) | ✅ fine |
| `CapGrant.CapMap PeerCapMap` | **yes**, including **`nil` values** for companion caps (`HS hscontrol/policy/v2/filter.go:60-75`: `CapMap: tailcfg.PeerCapMap{c.companion: nil}`) | `peer_caps: ts_peercapability::Map<'a>` = `BTreeMap<Name<'a>, Vec<&'a str>>` (`TSRS crates/capabilities/ts_peercapability/src/lib.rs:36`); `cap_map::serialize` always emits a **JSON array** (`TSRS .../src/cap_grant.rs:63-97`) | ❌ **cannot represent `null`.** Deserialisation maps `null` → empty `Vec` (`TSRS .../src/cap_grant.rs:47-58`), and serialisation emits `[]`. A Rust port using `ts_packetfilter_serde` would send `"tailscale.com/cap/relay-target": []` where Go sends `null`. |
| `MapResponse.PacketFilters map[string][]FilterRule` | **yes**, key `"base"` | `ts_packetfilter_serde::Map<'a> = BTreeMap<&'a str, Option<Ruleset<'a>>>` (`TSRS .../src/lib.rs:25-28`) | ✅ (and `Option` correctly models the "nil deletes the key" semantics) |

`ts_packetfilter_serde` is `#![no_std]` + `#![forbid(unsafe_code)]`
(`TSRS crates/net/overlay/ts_packetfilter_serde/src/lib.rs:2-3`) and depends on `nom = "8.0"`
(`TSRS crates/net/overlay/ts_packetfilter_serde/Cargo.toml:17`) for the `SrcIp`/`IpRange` string
parsers.

### 6.3 Semantic deviations a server port must handle

1. **`FilterRule` is a Rust enum, not a Go struct.** `#[serde(untagged)]` over
   `Network(NetworkRule)` / `Application(AppRule)` (`TSRS .../src/filter_rule.rs:16-24`), with a
   hand-written `Deserialize` that **rejects** a rule carrying both `CapGrant` and `DstPorts`/`IPProto`
   as `"ambiguous filter rule"` (`TSRS .../src/filter_rule.rs:60-81`). Go's `tailcfg.FilterRule` is a
   single struct and its doc says *"CapGrant and DstPorts are mutually exclusive: at most one can be
   non-nil"* (`TSGO tailcfg/tailcfg.go:1745-1777`) — headscale honours that, so this is safe, but the
   crate's own doc notes *"This implementation deviates from the Go codebase by categorically
   separating the two kinds at parse time"* (`TSRS .../src/filter_rule.rs:13-14`).
2. **Prefix truncation.** `IpRange::from(IpNet)` and `parse_prefix` both call `.trunc()`
   (`TSRS .../src/ip_range.rs:129,165`), so `100.64.0.5/24` round-trips as `100.64.0.0/24`. Go's
   `netip.Prefix` does **not** mask on `String()`. headscale's own `filterIP` writes a single IP bare
   and any other prefix with its bits (`HS hscontrol/policy/v2/filter.go:186-192`), so headscale's
   output is already masked — but a Rust port must not silently re-mask input from a policy `derpMap`
   or a hand-written rule.
3. **Bare single IPs.** `IpRange`'s `Display` prints a `/32` or `/128` prefix as the bare address
   (`TSRS .../src/ip_range.rs:112-118`), matching headscale's `filterIP`
   (`HS hscontrol/policy/v2/filter.go:186-192`). Good.
4. **`Vec<&'a str>` raw-JSON values.** `ts_peercapability::Map` values are raw JSON *strings*, and
   `cap_map::serialize` re-parses each with `serde_json::from_str::<&RawValue>`
   (`TSRS .../src/cap_grant.rs:76-85`) — so an invalid JSON string fails at *serialisation* time, not
   construction. headscale builds `tailcfg.RawMessage` from `[]byte`, which has the same property.
5. **`ts_nodecapability::Values` also cannot represent `null`** — `deserialize_nodecap` maps `null`
   to an empty `Vec` (`TSRS crates/capabilities/ts_nodecapability/src/lib.rs:60-79`). headscale emits
   `[]tailcfg.RawMessage{}` (empty, non-nil) for its baseline caps
   (`HS hscontrol/types/node.go:1550-1579`), so `[]` is correct there; but `Node.CapMap` values that
   are `null` on the wire would be lost.

**Verdict for §6.** `ts_packetfilter_serde` covers the *shape* of every field headscale emits, with
two real gaps: `null` cap values in `CapGrant.CapMap`/`Node.CapMap`, and prefix masking. Neither is
hard to work around, but both change the bytes on the wire.

---

## 7. Capability versions and drift

### 7.1 What headscale pins and requires

- `tailscale.com v1.105.0-pre.0.20261112091541-a2da5fbcaa53` (`HS go.mod:94`).
- `tailcfg.CurrentCapabilityVersion = 150` at that commit (`TSGO tailcfg/tailcfg.go:202`).
- `MinSupportedCapabilityVersion tailcfg.CapabilityVersion = 123` — i.e. **Tailscale v1.86**
  (`HS hscontrol/capver/capver_generated.go:95`, and the version table at
  `HS hscontrol/capver/capver_generated.go:9-42` maps `"v1.86": 123`, `"v1.106": 152`).
- `SupportedMajorMinorVersions = 10` (`HS hscontrol/capver/capver_generated.go:92`).
- Two hard-coded compat thresholds in `HS hscontrol/capver/capver.go:18-32`:
  `fullNetmapRemovalsCapVer = 148` (v1.104) and the `FirstPeerMutationOnly` window
  `116 < v < 133` (v1.84 … v1.96). `CanOldCodeBeCleanedUp()` panics at startup if the floor crosses
  them (`HS hscontrol/capver/capver.go:44-52`, called at `HS hscontrol/serve.go:133`).

### 7.2 What `ts_capabilityversion` supports

`ts_capabilityversion` 0.7.1 defines **145 constants, `V3` … `V148`**
(`TSRS crates/capabilities/ts_capabilityversion/src/lib.rs:29-340`; verified against the docs.rs
source view `docs.rs/ts_capabilityversion/latest/src/ts_capabilityversion/lib.rs.html`), and:

```rust
pub const CURRENT: Self = Self::V130;
```

(`TSRS crates/capabilities/ts_capabilityversion/src/lib.rs:343`; identical in the published 0.7.1
source view.)

`CapabilityVersion::new(u16)` rejects `0`, `1`, `2` and `35` (`TSRS .../src/lib.rs:346-352`), and
`Default` is `CURRENT` (`TSRS .../src/lib.rs:22-26`).

### 7.3 The drift

| | headscale (pinned Go) | `ts_capabilityversion` 0.7.1 |
| --- | --- | --- |
| Highest defined constant | ≥ 150 (`CurrentCapabilityVersion`) | **148** |
| `CURRENT` / `CurrentCapabilityVersion` | **150** | **130** |
| Corresponding Tailscale release | ~v1.106/1.108 | v1.90 (`HS hscontrol/capver/capver_generated.go:33`) |
| Minimum accepted by headscale | 123 (v1.86) | n/a (client-side crate) |
| Constants headscale's compat code needs | 116, 123, 133, 148 | 116, 123, 133, 148 **all present** |

So the constants headscale's own gating logic references are all available, but the crate's
`CURRENT` lags headscale's pinned Go by **20 capability versions**, and its maximum defined constant
lags by 2. Practical consequences for a Rust server:

1. **Never use `CapabilityVersion::CURRENT` for anything server-side.** It is the *client's*
   advertised version in `ts_control` (`TSRS crates/control_plane/ts_control/src/client/connect.rs:20-23`,
   used for the `/key?v=` query and the initiation header at `:169-174`, `:224-226`). A server must
   take the version from the client's initiation message / `MapRequest.Version` / `RegisterRequest.Version`
   and compare it against its own floor.
2. **Do not use `ts_capabilityversion` as the source of truth for `capver`.** headscale's
   `capver_generated.go` is generated by `go run ../../tools/capver/main.go`
   (`HS hscontrol/capver/capver.go:4`) from the pinned `tailscale.com`. A Rust port must generate its
   own version↔capver table from the Go source of truth, and treat `ts_capabilityversion`'s constant
   list as a convenience only.
3. **Parsing edge cases.** `CapabilityVersion` deserialises as a `u16` newtype
   (`TSRS .../src/lib.rs:20-21` + `cfg_attr(feature = "serde", derive(Serialize, Deserialize))`), so
   values > 65535 fail to parse, whereas Go's `tailcfg.CapabilityVersion` is an `int`. headscale
   would accept and then reject such a version with a 400; a Rust port using `ts_control_serde::MapRequest`
   would fail JSON decoding instead. Also, versions 0/1/2/35 fail to construct at all.
4. **`capver` semantics headscale depends on** that a port must reproduce:
   - `TailscaleVersion(capVer) -> string` and `CapabilityVersion(versionString) -> capVer`, with
     minor-version fallback (`v1.90.1` → `v1.90`) (`HS hscontrol/capver/capver.go:56-79`).
   - `TailscaleLatestMajorMinor(n, stripV)` sorted with `cmpver.Compare` (numeric, so `v1.100` after
     `v1.98`) (`HS hscontrol/capver/capver.go:81-105`).
   - `FirstPeerMutationOnly(v)` gating in the mapper (`HS hscontrol/mapper/mapper.go:392-397`,
     `:459`) and the `withRemovals` split for pre-v1.104 clients
     (`HS hscontrol/mapper/batcher.go:185-207`).
   - Version-floor enforcement at three points: the Noise early payload
     (`HS hscontrol/noise.go:249-252`), `rejectUnsupported` on `/machine/map` and `/machine/register`
     and `/machine/set-dns` (`HS hscontrol/noise.go:293-313`), and `/key`
     (`HS hscontrol/handlers.go:239-245`).

---

## 8. Practical constraints

| Constraint | Value | Source |
| --- | --- | --- |
| License | **BSD-3-Clause** (workspace-wide) | `TSRS Cargo.toml:49`; every published crate reports `BSD-3-Clause` via `crates.io/<crate>` |
| Crates.io publication | **All published.** Latest is **0.7.1**, released 2026-11-06, none yanked | `crates.io/ts_control_serde` (`max_version: 0.7.1`, `yanked: false`, `created_at: 2026-11-06T21:52:42Z`); same for `ts_control_noise`, `ts_keys`, `ts_packetfilter_serde`, `ts_capabilityversion`, `ts_derp`, `ts_noise`, `tailscale` |
| Version in `main` | **0.8.0** — i.e. `main` is *ahead* of the published crates; anything you read on `main` may not be released | `TSRS Cargo.toml:51` (`version = "0.8.0"`) and `:112-155` (`version = "0.8.0"` on every path dep) |
| `publish` | `publish = true` at the workspace level | `TSRS Cargo.toml:50` |
| `rust-version` (hard cargo gate) | **1.92.0** | `TSRS Cargo.toml:58`; every published crate reports `rust_version: 1.92.0` via `crates.io/<crate>` |
| Stated MSRV | **1.97** — the two disagree *on purpose* | `TSRS README.md` "MSRV and Edition" section; `TSRS Cargo.toml:55-58` comment: *"This disagrees with the README's stated MSRV. That's intentional: this field causes cargo to error if the toolchain is too old, unconditionally failing the compile, while our policy is just that we only actively support the last two stables"* |
| Edition | Rust **2024** | `TSRS Cargo.toml:48` |
| MSRV policy | **Rolling** — current + previous stable | `TSRS README.md` |
| Platform support | Linux x86_64/ARM64, macOS ARM64, Windows x86_64 | `TSRS README.md` "Platform Support" |
| Stability warning | *"There are no compatibility guarantees at the moment. We may break dependent code in order to get things right"* | `TSRS README.md` "Caveats" |
| Pre-1.0 | *"Since we are pre-1.0, we make no strong backwards-compatibility guarantees"*; point releases roughly monthly | `TSRS README.md` "Versioning, Releases, and Compatibility" |
| Work-in-progress | *"This software is still a work-in-progress!"* | `TSRS README.md` "Caveats" |
| Feature gaps that matter to a server | "Unsupported" list includes **Private DERP relays**, **Tailnet Lock**, **MagicDNS**, **Split DNS**, **Subnet Routers**, **Exit Nodes**, **Node Sharing**, **Tailscale SSH**, **Application Capabilities**, **Automatic Key Rotation** | `TSRS README.md` "Unsupported features" |
| Supply chain | `cargo-vet` config present (`supply-chain/` directory) | `TSRS ARCHITECTURE.md` "Developer Tooling" |
| Notable transitive deps a server inherits | `x25519-dalek 3.0.0-pre.6` (**pre-release**), `chacha20poly1305 0.10`, `blake2 0.10`, `hkdf 0.12`, `zerocopy 0.8`, `tokio 1`, `tokio-util`, `serde_with 3`, `serde_repr 0.1`, `nom 8.0`, `ipnet 2.12`, `chrono 0.4`, `url 2`, `base64 0.22`, `yoke 0.8` | `TSRS Cargo.toml:63-110`; `TSRS crates/net/overlay/ts_packetfilter_serde/Cargo.toml:14-21`; `TSRS crates/control_plane/ts_control_serde/Cargo.toml:14-30` |
| `no_std` | `ts_control_serde`, `ts_keys`, `ts_capabilityversion`, `ts_nodecapability`, `ts_peercapability`, `ts_packetfilter_serde` are `#![no_std]` + `alloc`; **`ts_control_noise` and `ts_noise` are `std`** | `TSRS crates/control_plane/ts_control_serde/src/lib.rs:2-6`; `TSRS crates/utils/ts_keys/src/lib.rs:2-6`; `TSRS crates/capabilities/ts_capabilityversion/src/lib.rs:2-4`; `TSRS crates/net/overlay/ts_packetfilter_serde/src/lib.rs:2-3`; `TSRS crates/control_plane/ts_control_noise/Cargo.toml:22-30` |
| Zero-copy / borrowed types | Every control type is lifetime-parameterised (`Node<'a>`, `MapResponse<'a>`, `RegisterRequest<'a>`) and borrows `&'a str` / `&'a [u8]` / `&'a RawValue` from the input buffer | `TSRS crates/control_plane/ts_control_serde/src/node.rs:45`; `TSRS .../src/netmap.rs:251`; `TSRS .../src/register.rs:72` |

**The `x25519-dalek 3.0.0-pre.6` pre-release pin is the sharpest practical risk**: it is a
pre-release dependency of `ts_keys`, which is a dependency of `ts_control_serde`, `ts_control_noise`,
`ts_noise` and `ts_derp`. A server that depends on any of them inherits it.

---

## 9. Semantic traps a Rust port must reproduce

### 9.1 Go map iteration order vs. serialised output

Go's `encoding/json` **sorts map keys by their string form** before writing:

```go
slices.SortFunc(sv, func(i, j reflectWithString) int {
    return strings.Compare(i.ks, j.ks)
})
```

(`https://raw.githubusercontent.com/golang/go/master/src/encoding/json/encode.go`, `mapEncoder.encode`),
and `resolveKeyName` turns integer keys into decimal strings
(`strconv.FormatInt` / `FormatUint`).

Consequences for a Rust port:

- **String-keyed maps** (`MapResponse.PacketFilters`, `DNSConfig.Routes`, `DERPMap.Regions` keyed by
  `DERPRegionID`, `CapGrant.CapMap`, `Node.CapMap`): `BTreeMap` matches Go's lexicographic order for
  string keys. `ts_control_serde` / `ts_packetfilter_serde` already use `BTreeMap`
  (`TSRS crates/net/overlay/ts_packetfilter_serde/src/lib.rs:28`;
  `TSRS crates/control_plane/ts_control_serde/src/derp_map.rs:296-300`;
  `TSRS crates/control_plane/ts_control_serde/src/dns.rs:41`). ✅
- **Integer-keyed maps** (`MapResponse.PeerSeenChange`, `OnlineChange` — `map[NodeID]bool`): Go sorts
  `"1" < "10" < "2"`; a Rust `BTreeMap<i64, bool>` sorts `1 < 2 < 10`. **Different byte order.**
  `ts_control_serde` uses `BTreeMap<NodeId, bool>` (`TSRS crates/control_plane/ts_control_serde/src/netmap.rs:341,345`).
  headscale does not currently populate these two maps, but any port that does must emit them
  string-sorted.
- **Go's own map iteration is randomised**, so headscale deliberately sorts before building output —
  e.g. `slices.Sorted(maps.Keys(dm.Regions))` when validating a DERP map
  (`HS hscontrol/policy/v2/types.go:3608`), `slices.Sorted(maps.Keys(fams[f]))`
  (`HS hscontrol/policy/v2/compiled.go:211`), `slices.Sorted(maps.Keys(users))`
  (`HS hscontrol/policy/v2/compiled.go:999`), and `slices.SortFunc(majorSl, cmpver.Compare)` so that
  `v1.100` sorts after `v1.98` (`HS hscontrol/capver/capver.go:98-100`). A Rust port gets this for
  free from `BTreeMap`/`BTreeSet`, but must not use `HashMap` iteration for anything that reaches the
  wire.
- **Struct field order** is declaration order in both Go's `encoding/json` and serde. Field *order*
  does not affect JSON semantics but does affect byte-for-byte golden files — and headscale has a
  golden-capture harness (`HS hscontrol/types/testcapture/`). `ts_control_serde::Node`'s field order
  does **not** match `TSGO tailcfg/tailcfg.go`'s.

### 9.2 `nil` slices and maps serialise as `null`, not `[]`/`{}`

Go's `mapEncoder.encode` writes `null` for a nil map
(`https://raw.githubusercontent.com/golang/go/master/src/encoding/json/encode.go`); the slice encoder
does the same for a nil slice. `omitempty` drops empty **and** nil slices; `omitzero` (used all over
`tailcfg.Node`, `TSGO tailcfg/tailcfg.go` `type Node struct`) drops only the zero value.

Rust/serde has no `nil`-vs-empty distinction: `Vec::new()` and `Vec` both exist, but a `Vec` serialises
as `[]`, never `null`, unless you wrap it in `Option`. Traps:

- `MapResponse.PacketFilters` — headscale always sends `{"base": filter}`
  (`HS hscontrol/mapper/builder.go:257`). If `filter` is empty, Go emits `{"base": []}` (empty non-nil
  slice) — an *empty* ruleset means "block everything" per
  `TSRS crates/control_plane/ts_control_serde/src/netmap.rs:349-357`. A Rust `Option<Vec<...>>` set to
  `None` would emit `{"base": null}`, which means "delete this named filter" — a security-relevant
  difference.
- `tailcfg.Node.AllowedIPs` — Go's tag is `omitzero` with the comment *"_not_ omitempty; only nil is
  special"* (`TSGO tailcfg/tailcfg.go`, `type Node struct` field 33), and since capver 112 a client
  reads `null` as "same as `Addresses`" (`TSRS crates/control_plane/ts_control_serde/src/node.rs:85-88`).
  `ts_control_serde` models this correctly as `Option<Vec<IpNet>>` (`:89`) — but its default is `None`,
  so a Rust port must be explicit about which it means.
- `CapGrant.CapMap` `null` values (§6.2) — `ts_peercapability::Map` cannot express them.
- `opt.Bool` (`types/opt`) is a **string** type whose `MarshalJSON` returns `true`/`false`/`null`
  (`TSGO types/opt/bool.go:110-121`), and because `omitempty` on a string only drops `""`,
  `ExplicitlyUnset` (`"unset"`) survives as `null` while `Empty` (`""`) is dropped. headscale sets
  `MapResponse.CollectServices` via `opt.Bool.Set(false)` (`HS hscontrol/mapper/builder.go:148-150`).
  `ts_control_serde` models it as `Option<bool>` (`TSRS crates/control_plane/ts_control_serde/src/netmap.rs:327`),
  which cannot distinguish "omitted" from "explicit null". A Rust port needs
  `skip_serializing_if = "Option::is_none"` plus a separate `explicit_null` flag to match.

### 9.3 `go-json-experiment/json` (jsonv2)

headscale depends on `github.com/go-json-experiment/json v1.27.2` (`HS go.mod:23`) but uses it in a
**narrow** way: `HS hscontrol/types/types_view.go` (generated by `tailscale.com/cmd/viewer`) implements
**both** the v1 and v2 interfaces on every `*View` type —
`MarshalJSON`/`UnmarshalJSON` via `encoding/json` and `MarshalJSONTo`/`UnmarshalJSONFrom` via
`jsonv2` + `jsontext` (`HS hscontrol/types/types_view.go:15-16,53-90,159-192,402-436,544-577`).
Everything else — crucially the map-response writer — uses **plain `encoding/json` v1**:

```go
jsonBody, err := json.Marshal(msg)
```

(`HS hscontrol/poll.go:431`), and `HS hscontrol/noise.go` uses `json.NewDecoder` / `json.NewEncoder`
throughout.

So a Rust port does **not** need jsonv2 semantics on the control wire. What it *does* need:

- **v1 `escapeHTML` is on by default** for both `json.Marshal` and `json.NewEncoder`
  (`https://raw.githubusercontent.com/golang/go/master/src/encoding/json/encode.go`, `marshal`:
  `e.marshal(v, encOpts{escapeHTML: true})`; comment at `:367-368`: *"escapeHTML causes '<', '>', and
  '&' to be escaped in JSON strings"*). `serde_json` does **not** escape these. headscale's
  `SSHAction.HoldAndDelegate` URL is built with `url.Values.Encode()` and therefore contains `&`
  (`HS hscontrol/noise.go`, `sshActionHoldAndDelegate`), and `MapResponse.PopBrowserURL` is a URL.
  Byte-level golden captures will differ unless you enable HTML escaping.
- **v1 field-name and `omitempty`/`omitzero` semantics** as described in §9.2.
- **v1 rejects duplicate object keys last-wins**; headscale even comments on the aliasing hazard:
  *"A repeated JSON key can leave a short slice backed by a larger array"*
  (`HS hscontrol/noise.go`, `PollNetMapHandler`), and defensively calls `mapRequest.Hostinfo.Clone()`
  and `mapRequest.DebugFlags = nil`. `serde_json` also takes last-wins but does not alias, so this
  particular hazard disappears — but the defensive cloning is still needed if you hand out borrowed
  slices from a `ts_control_serde` zero-copy parse.
- The **jsonv2 path is only used for headscale's own API/log payloads** (`*View` types), so a port can
  use plain serde there.

### 9.4 Capability-version gating

Covered in §7.3. The three load-bearing behaviours:

1. Reject below `MinSupportedCapabilityVersion` at `/key`, at the Noise early payload, and at
   `/machine/register`, `/machine/map`, `/machine/set-dns` — with a **400** and a message naming both
   versions (`HS hscontrol/noise.go:246-248,293-313`; `HS hscontrol/handlers.go:239-245`).
2. **Emit different bytes for different client versions**: `FirstPeerMutationOnly`
   (`HS hscontrol/mapper/mapper.go:392-397`) splits repeated magicsock patches and resends peers;
   pre-`fullNetmapRemovalsCapVer` (148) clients get removals in a **separate** `MapResponse`
   (`HS hscontrol/mapper/batcher.go:185-207`).
3. **Panic at startup** if the floor has crossed a compat threshold, so the old emit paths are
   deleted rather than left dead (`HS hscontrol/capver/capver.go:44-52`; `HS hscontrol/serve.go:133`).

### 9.5 HuJSON policy / DERP-map / extra-records parsing

headscale reads `.json` and `.hujson` files **as HuJSON** (JSON with comments and trailing commas):

```go
case ".json", ".hujson":
    data, err = hujson.Standardize(data)
```

(`HS hscontrol/util/file.go:63-64`; error type at `HS hscontrol/util/file.go:36`;
`github.com/tailscale/hujson v0.0.0-20260727124030-b80ff77dac4f` at `HS go.mod:57`).

This applies to the **policy file** (`HS hscontrol/types/config.go:935` — `Path string
example:"\"/etc/headscale/policy.hujson\""`), the **DERP map files**
(`HS hscontrol/types/config_docs_generated.go:49`), and **DNS extra records**
(`HS hscontrol/types/config_docs_generated.go:70`). Two further details:

- The extension decides the format, **not** the content — "YAML parses JSON syntax, so sniffing
  cannot tell the two apart" (`HS hscontrol/util/file.go:38-42`).
- Strict mode uses `dec.DisallowUnknownFields()` for JSON and `dec.KnownFields(strict)` for YAML
  (`HS hscontrol/util/file.go:65-78`) — so a misspelt policy key is a hard error in strict mode and
  silently dropped otherwise. `serde` needs `#[serde(deny_unknown_fields)]` to reproduce the strict
  path.
- Error messages carry the `hujson: line N, column M:` prefix, and headscale matches on it
  (`HS hscontrol/config/keys.go:132-133`).

`tailscale-rs` has **no** HuJSON support anywhere; a Rust port must vendor or write a HuJSON
standardiser (there is no widely-used Rust equivalent; `hujson` is a Tailscale-specific dialect).

### 9.6 Other Go behaviours headscale depends on

- **`zstdframe` map-response framing.** Each `MapResponse` is `json.Marshal`ed, optionally
  `zstdframe.AppendEncode(nil, jsonBody, zstdframe.FastestCompression)`-compressed into exactly one
  zstd frame, then prefixed with a **little-endian u32** length and written; the response is flushed
  after each frame (`HS hscontrol/poll.go:430-456`). *"Tailscale clients request zstd unconditionally
  and decode every frame with it, so the compression step is not optional"*
  (`HS hscontrol/poll.go:426-429`). `tailscale-rs` has no zstd-frame helper; a Rust port needs the
  `zstd` crate plus a matching frame writer. The `FastestCompression` level maps to
  `zstd.SpeedFastest` (`TSGO util/zstdframe/options.go:19`).
- **`netip.Prefix` / `netip.AddrPort` text forms.** Go prints `100.64.0.1/32` (never bare) and
  `1.2.3.4:80`. `ts_control_serde::Node.endpoints: Vec<SocketAddr>` matches, but
  `IpRange`'s `Display` prints a host prefix bare (§6.3). Also, Go's `netip.AddrPort` **cannot** carry
  an IPv6 zone in `MapRequest.Endpoints` — headscale explicitly rejects one with a 400
  (`HS hscontrol/noise.go`, `PollNetMapHandler`: *"endpoint must not include an IPv6 zone"*). Rust's
  `core::net::SocketAddr` also has no zone, so a zoned endpoint makes the whole `MapRequest`
  fail to deserialize rather than producing headscale's specific 400. Behaviourally close, but a
  different HTTP status/message.
- **Input bounds.** headscale caps endpoints at `MaxEndpoints = 256` and routes at
  `MaxRoutableIPs = 4096` (`HS hscontrol/types/const.go:34,36`), truncating rather than rejecting
  (`HS hscontrol/noise.go`, `PollNetMapHandler`), and caps Noise request bodies at 1 MiB
  (`noiseBodyLimit`, `HS hscontrol/noise.go:78`) and c2n responses at 64 KiB
  (`maxC2NResponseBytes`, `HS hscontrol/noise.go`). A Rust port must reproduce the *truncate, don't
  reject* behaviour for endpoints/routes.
- **`views.Slice` / `HostinfoView` semantics.** headscale's `TailNode` calls `nv.Hostinfo()` and
  `types.SelfHostinfo` / `types.PeerHostinfo` to project a node's `Hostinfo` down to a subset before
  putting it on the wire (`HS hscontrol/types/node.go:1487-1655`, `SelfHostinfo`/`PeerHostinfo` at the
  end of that file). A Rust port must reproduce those projections exactly — they are a privacy
  boundary, not an optimisation.
- **`mapSession` long-poll semantics.** keep-alive interval 50 s, `stopWriteGrace` 5 s, and the
  "removed peers lead, in a response of their own" rule (`HS hscontrol/poll.go:28-33`;
  `HS hscontrol/mapper/batcher.go:185-207`).
- **A map 404 means "you were removed".** headscale deliberately answers a deleted node with a bare
  404 and *not* a netmap, because "clients reset their map backoff on every netmap, so one followed by
  the end of the stream is retried within milliseconds, forever"
  (`HS hscontrol/noise.go`, `PollNetMapHandler`, referencing
  `https://github.com/juanfont/headscale/issues/3688`). This is a wire-behaviour contract, not an
  implementation detail.

---

## Risks and unknowns

1. **`ts_control_serde` has no `Serialize` for `MapResponse` — the single biggest blocker.**
   `TSRS crates/control_plane/ts_control_serde/src/netmap.rs:249` and the docs.rs trait listing both
   confirm `Deserialize`-only. A Rust headscale cannot use this crate to *write* the map response; it
   must define its own `MapResponse` (and `RegisterResponse`, `PingRequest`, `DnsConfig`,
   `UserProfile`, `PeerChange`, `Debug`, `TkaInfo`, `ClientVersion`, `DnsRecord`) with
   `skip_serializing_if` matching Go's `omitempty`/`omitzero` tags. Verified:
   `docs.rs/ts_control_serde/struct.MapResponse.html` contains zero occurrences of "Serialize".
   **Unknown:** whether upstream intends to add server-direction derives; the
   `// TODO (dylan): MapResponse: add missing fields` marker at `netmap.rs:231` suggests the fields
   are known-missing but not the direction.

2. **`ts_control_serde::Node.addresses` is a `(Ipv4Net, Ipv6Net)` tuple** — it cannot express an
   IPv6-only node, which headscale must support for `NodeAttrDisableIPv4`
   (`HS hscontrol/types/node.go:58-69,1522-1527`). Any port using this type for peers is
   functionally incomplete.

3. **`MarshaledSignature<'a> = &'a [u8]` serialises as a JSON number array, not base64.**
   `TSRS crates/control_plane/ts_control_serde/src/node.rs:16,73` vs Go's `tkatype.MarshaledSignature
   []byte` (`TSGO types/tkatype/tkatype.go:21-22`). Only matters if you implement Tailnet Lock, but
   `tailscale-rs` README lists Tailnet Lock as **unsupported**, so it is untested territory.

4. **`ts_keys` models tailnet-lock keys as X25519; Go uses ed25519.** `TSRS crates/utils/ts_keys/src/lib.rs:167-175`
   vs `TSGO types/key/tl.go:44-47`. Silent wire incompatibility for `nlpub:`/`nlpriv:` payloads.

5. **`ts_keys` has no `ChallengePrivateKey`, `DERPMesh`, `ControlPrivate`, or
   `HardwareAttestationPublic`.** `ChallengePrivate` is required by headscale's `EarlyNoise`
   (`HS hscontrol/noise.go:107-113`); `DERPMesh` by DERP meshing.

6. **`ts_control_noise` cannot parse an incoming `Initiation` via zerocopy** (no `TryFromBytes`,
   `TSRS crates/control_plane/ts_control_noise/src/messages.rs:36-38`) and **cannot emit
   `MessageType::Error` frames** (`TSRS .../src/codec.rs:105-131`). Both are needed for a
   byte-compatible server.

7. **`ts_derp` is a client.** No server, no mesh, no verify-client, no rate limiting, no metacert, no
   HTTP surface. Roughly 3 400 lines of Go (`TSGO derp/derpserver/derpserver.go`) plus
   `net/stunserver` must be written. **Unknown:** whether `ts_derp::frame::Codec`'s
   `yoke::Yoke<RawFrame<'static>, Vec<u8>>` decode item is ergonomic enough for a server's
   per-connection frame loop; it allocates a `Vec` per frame.

8. **`ts_derp` uses `DerpServerPublicKey` (prefix `derp`) where Go uses `key.NodePublic` (prefix
   `nodekey`).** Wire bytes are identical, but headscale's `Derp-Public-Key` HTTP header
   (`HS hscontrol/derp/server/derp_server.go:297-306`) must be `nodekey:`.

9. **`null` cannot be represented in `ts_peercapability::Map` / `ts_nodecapability::Values`.**
   headscale emits `CapMap: {companion: nil}` for companion caps
   (`HS hscontrol/policy/v2/filter.go:60-75`); `ts_packetfilter_serde` would emit `[]`. Same for
   `Node.CapMap` values. Whether any Tailscale client distinguishes `null` from `[]` for these
   specific caps is **unknown** and should be tested against a real client before shipping.

10. **Capability-version drift: `ts_capabilityversion::CURRENT = V130` vs
    `tailcfg.CurrentCapabilityVersion = 150`** at headscale's pin. The crate also tops out at `V148`.
    A Rust port must not derive its `capver` table from `ts_capabilityversion`; it must generate it
    from the pinned Go source (`HS tools/capver/main.go`, invoked by `HS hscontrol/capver/capver.go:4`).

11. **Pre-1.0, no compatibility guarantees, rolling MSRV, and a `main` that is one minor ahead of the
    published crates.** `TSRS Cargo.toml:51` says `0.8.0`; crates.io says `0.7.1`. Anything read from
    `main` may not be released, and the README explicitly warns that dependent code may be broken
    ("Caveats"). For a long-lived server this argues for vendoring/forking the two or three crates you
    actually use (`ts_noise`, `ts_keys`, `ts_derp::frame`) rather than depending on them.

12. **`x25519-dalek 3.0.0-pre.6` is a pre-release dependency** of `ts_keys` (`TSRS Cargo.toml:104`),
    and therefore of every crate a server would want. Track upstream releases.

13. **`tailscale-rs` explicitly lists as unsupported** several features headscale must serve:
    Private DERP relays, Tailnet Lock, MagicDNS, Split DNS, Subnet Routers, Exit Nodes, Node Sharing,
    Tailscale SSH, Application Capabilities, Automatic Key Rotation
    (`TSRS README.md` "Unsupported features"). This means the crate's own test coverage for
    server-adjacent behaviour is thin; the wire types may be correct but are not exercised against a
    real control server in the ways headscale needs.

14. **Not verified in this research (would need a build/test harness):**
    - Whether `x25519-dalek`'s clamping matches Go's `clamp25519Private` byte-for-byte for
      *serialised private keys* (§5.2).
    - Whether `IpProto::NULL_DEFAULTS` (4 protocols, incl. ICMPv6) matches what Tailscale's Go client
      actually assumes when `IPProto` is empty (§6.2).
    - Whether `ts_control_serde`'s `MapRequest` `#[serde(flatten, with = "endpoint_serde")]` handles
      every shape a real client sends (e.g. `EndpointTypes` shorter than `Endpoints`) — it zips and
      silently drops (`TSRS crates/control_plane/ts_control_serde/src/netmap.rs:190-236`), while
      headscale clamps both slices independently (`HS hscontrol/noise.go`, `PollNetMapHandler`).
    - Whether `ts_derp::frame::Header::new` / `set_len`'s `MAX_PACKET_SIZE` (64 KiB) ceiling is
      correct for `ClientInfo`/`ServerInfo` payloads, which `ts_derp` separately caps at
      `MAX_INFO_LEN = 1 MiB` (`TSRS crates/net/underlay/ts_derp/src/frame/mod.rs:29-33`) — the two
      constants disagree, and `Header` rejects lengths above `MAX_PACKET_SIZE`
      (`TSRS .../frame/header.rs:46-52`).
    - Whether any headscale golden capture in `HS hscontrol/types/testcapture/` would pass against a
      `ts_control_serde`-derived serialiser. Almost certainly not, given §2.5 and §9.

15. **Licensing is clean** — BSD-3-Clause throughout (`TSRS Cargo.toml:49`; `crates.io/<crate>`
    reports `BSD-3-Clause` for all eight crates checked), matching headscale's own BSD-3-Clause
    `LICENSE`. No copyleft contamination risk.
