# tailcfg-rs

The server-side half of `tailscale.com/tailcfg`: the wire types a Tailscale
control **server** emits.

`ts_control_serde` (tailscale-rs) cannot be used for this half. There,
`MapResponse`, `RegisterResponse`, `DnsConfig`, `UserProfile` and the filter
rules are `Deserialize`-only, `RegisterRequest` is `Serialize`-only,
`Node.addresses` is a fixed `(v4, v6)` tuple that cannot express an IPv6-only
node, and `SSHPolicy`, `EarlyNoise` and `NetPortRange` are missing altogether
(`rust/research/tailscale-rs-coverage.md` §2.2). ADR-009 and ADR-018 therefore
write this half by hand.

## What is in the crate

| module | what it holds |
| --- | --- |
| `ids` | `CapabilityVersion`, `NodeID`, `UserID`, `LoginID`, `StableNodeID`, `StableTailnetID`, `DERPRegionID` |
| `keys` | the typed public keys: `NodeKey`, `MachineKey`, `DiscoKey`, `ChallengeKey`, `TLKey`, `HardwareAttestationKey` |
| `node` | `Node`, `Hostinfo`, `NetInfo`, `Service`, `Location`, `TPMInfo` |
| `map` | `MapRequest`, `MapResponse`, `PeerChange`, `PingRequest`, `Debug`, `ControlDialPlan`, `ClientVersion`, `DisplayMessage`, `TKAInfo` |
| `register` | `RegisterRequest`, `RegisterResponse`, `RegisterResponseAuth`, `Oauth2Token`, `SignatureType` |
| `user` | `User`, `Login`, `UserProfile` |
| `dns` | `DNSConfig`, `DNSRecord`, `Resolver` |
| `filter` | `FilterRule`, `NetPortRange`, `PortRange`, `CapGrant` |
| `ssh` | `SSHPolicy`, `SSHRule`, `SSHPrincipal`, `SSHAction`, `SSHRecorderFailureAction` |
| `derp` | `DERPMap`, `DERPRegion`, `DERPNode`, `DERPHomeParams` |
| `wire` | `EarlyNoise`, `OverTLSPublicKeyResponse`, `Endpoint`, `EndpointType` |
| `serde_util` | Go's presence rules, `Bytes` (base64), `OptBool`, `RawMessage` |

## The rules the wire obeys

Every field's *presence* is part of the contract. The Go field tags are copied
one for one and the fields are declared in Go's order, so serde writes the
bytes in Go's order:

* **no tag** — always written. A nil Go slice is `null`, an empty one `[]`.
* **`omitempty`** — dropped when the Go value is empty: `""`, `0`, `false`, a
  nil pointer, an empty slice *or an empty map*. `omitempty` never writes
  `[]`.
* **`omitzero`** — dropped when the Go value is the *zero value*: `""`, `0`,
  `false`, a nil pointer, a nil slice or a nil map. An empty non-nil slice is
  not zero, so `omitzero` writes `[]`.

The difference matters to a real client: `MapResponse.Peers` must be omitted
when there is no peer list (never `[]`), `Node.AllowedIPs` is `omitzero` (nil
means "the same as `Addresses`", empty does not), and a `null` value under
`MapResponse.PacketFilters` *deletes* the named filter.

Go's `time.Time` is an RFC 3339 string with nanosecond precision and trailing
zeros trimmed. The times here are kept as the strings Go puts on the wire, so
a value that comes off the wire goes back on it unchanged. `None` is Go's zero
time (`omitzero`) or a nil pointer (`omitempty`), depending on the field.

Go writes a float that is a whole number without its fraction (`30`, not
`30.0`) and switches to the exponent notation outside `[1e-6, 1e21)`. The
floats here are written the same way; `serde_json` alone would not.

## How it is proved

* `cargo test` — a test per type, comparing the JSON with a text written by
  hand from the Go source.
* `tests/go_reference.rs` — the same value, built with the Rust types and
  with a Go struct that has the same tags, must produce the same bytes.
* `tests/corpus.rs` — every file of the golden corpus
  (`rust/golden/corpus/`), the JSON the Go server itself wrote, is parsed
  into the Rust types and written out again: the bytes must be the same.
* `tests/serialize_golden.rs` — a map response built by hand with the Rust
  types must be the map response the Go server wrote, with the volatile
  values (the keys, the timestamps, the endpoints and the identifiers)
  replaced by placeholders on both sides.

When the corpus is regenerated, `tests/serialize_golden.rs` may need its
hand-written response updated: it mirrors the shape of the richest captured
response.

## Sources

* `tailscale.com@v1.105.0-pre.0.20261112091541-a2da5fbcaa53/tailcfg/tailcfg.go`
* `tailscale.com@v1.105.0-pre.0.20261112091541-a2da5fbcaa53/tailcfg/derpmap.go`
* `tailscale.com@v1.105.0-pre.0.20261112091541-a2da5fbcaa53/tailcfg/tka.go`
* `tailscale.com@v1.105.0-pre.0.20261112091541-a2da5fbcaa53/types/key/`
* `rust/research/spike-control-protocol.md`
