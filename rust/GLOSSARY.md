# Glossary

The original's domain terms, what they mean, and what the Rust port calls them. Every unit names
the same thing the same way; add entries as units bring new terms.

| Term | Meaning | Go | Rust |
| --- | --- | --- | --- |
| tailnet | The overlay network headscale coordinates | — | `Tailnet` (TBD) |
| node | A machine that joined the tailnet | `hscontrol/types/node.go` `Node` | `Node` |
| machine key | The node's long-lived X25519 identity used in the Noise handshake | `tailscale.com/types/key.MachinePublic` | `ts_keys::MachinePublicKey` |
| node key | The node's WireGuard public key, rotates | `key.NodePublic` | `ts_keys::NodePublicKey` |
| disco key | The node's discovery key | `key.DiscoPublic` | `ts_keys::DiscoPublicKey` |
| control key | headscale's own Noise static key (`noise_private.key`) | `key.ControlPrivate` | `ts_keys::ControlPrivateKey` (TBD) |
| capability version | Protocol feature level negotiated by a client | `hscontrol/capver` | `capver` module, own table (ADR-010) |
| TS2021 | The control connection: HTTP upgrade, then Noise IK, then HTTP/2 inside | `hscontrol/noise.go` | `control` module (TBD) |
| early payload | The `\xff\xff\xffTS` framed JSON sent inside the tunnel before HTTP/2 | `noise.go:249` | TBD |
| netmap | What a node knows about the tailnet: itself, peers, routes, DNS, filter | `tailscale.com/types/netmap` | TBD |
| map response | The server's answer to `/machine/map`; full or patch | `hscontrol/mapper` | TBD |
| patch / delta | An incremental map response | `hscontrol/mapper/batcher.go` | TBD |
| NodeStore | Single-writer actor holding the node snapshot | `hscontrol/state/node_store.go` | TBD (ADR-016) |
| State | The cross-subsystem façade over DB + NodeStore + policy | `hscontrol/state/state.go` | TBD (ADR-016) |
| change | A description of what changed, coalesced before delivery | `hscontrol/types/change` | `Change` |
| policy | The ACL/grants document and its compiled form | `hscontrol/policy/v2` | `policy` module |
| HuJSON | JSON with comments and trailing commas, used by policy files | `github.com/tailscale/hujson` | own parser (ADR-009) |
| filter | The packet-filter rules sent to clients | `tailscale.com/wgengine/filter` | TBD |
| DERP | The relay that carries packets when a direct path fails | `hscontrol/derp/server` | own relay over `ts_derp::frame` |
| DERP map | The list of relay regions handed to clients | `hscontrol/derp/derp.go` | TBD |
| STUN | The UDP service that tells a node its public address | `hscontrol/derp/server` | own server (ADR-009) |
| MagicDNS | Names for nodes inside the tailnet | `hscontrol/dns` | TBD |
| pre-auth key | A key that lets a node join without interactive login | `hscontrol/db/preauth_keys.go` | `PreAuthKey` |
| API key | A bearer key for the HTTP APIs | `hscontrol/db/api_key.go` | `ApiKey` |
| OAuth client | A credential kind with scopes | `hscontrol/db/oauth.go` | TBD |
| auth request | A pending registration or SSH check waiting for a verdict | `hscontrol/types` `AuthRequest` | `AuthRequest` |
| registration | Turning a machine key into a node | `hscontrol/auth.go` | TBD |
| tagged node | A node owned by a tag rather than a user | `types/node.go` `IsTagged()` | TBD |
| auth-id | The identifier used on the CLI to approve or reject a pending auth | `hscontrol/types` | TBD |
| IP allocator | Hands out tailnet addresses from the configured prefixes | `hscontrol/db/ip.go` | `IpAllocator` |
| extra records | DNS records served in addition to MagicDNS | `hscontrol/dns` | TBD |
| ACME DNS-01 | Proving domain ownership by publishing a TXT record | `hscontrol/dns/challenge.go` | TBD |
| exit node / subnet router | A node advertising routes for others | `hscontrol/types/node.go` | TBD |
| taildrive | A peer capability for file sharing | `hscontrol/policy/v2` | TBD |
