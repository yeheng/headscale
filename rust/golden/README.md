# Golden corpus: the Go headscale on the wire

This directory holds reference data for the Rust port of headscale: the exact
JSON the **Go** server puts on the wire for the Tailscale control protocol.

Nothing here was written by hand. Every file was produced by the Go server
(`rust/harness/bin/headscale-original`, commit `f0c10b2a`) talking to a real
`tailscaled` 1.106.3 running in userspace mode, and was copied out of the
server's own dump directory and log afterwards.

```
rust/golden/
├── make-corpus.sh          the script that produces everything below
├── README.md               this file
├── .gitignore              keeps the logs of the corpus, the global one drops *.log
└── corpus/
    ├── simple/             one user, one pre-auth key, one real node
    └── rich/               a peer, a tagged node, a router, a second client
```

## Reproduce

```sh
cd headscale
rust/harness/build-original.sh          # once, if rust/harness/bin is empty
rust/golden/make-corpus.sh              # both scenarios, ~40 s
rust/golden/make-corpus.sh simple       # one scenario only
```

The script starts from a clean state every time: a fresh database, a fresh
Noise key, a fresh policy file, an empty dump directory, and it replaces the
corpus it writes. It writes only under `rust/golden/corpus/` and under a
`mktemp -d` directory in `$TMPDIR` (which it removes on exit).

Requirements: the Go binary, `tailscaled`/`tailscale` 1.106.3, `curl`,
`openssl`, `python3` (only to slice the RegisterResponse out of the server
log) and `sh`.

Useful knobs: `HEADSCALE_BIN`, `TAILSCALED`, `TAILSCALE`, `GOLDEN_OUT`,
`GOLDEN_KEEP_WORK=1` (keep the work directory).

## What each file is

### `corpus/<scenario>/mapresponses/<nodeID>/<timestamp>-<type>.json`

Every MapResponse the server built, byte for byte as the server wrote it.
The server writes them itself, through the debug hook
`HEADSCALE_DEBUG_DUMP_MAPRESPONSE_PATH`
(`hscontrol/mapper/mapper.go:512`, `writeDebugMapResponse`), as indented
JSON. The directory is the node the response was built for; the file name is
the build time and the kind of response:

| suffix  | kind      | built by |
|---------|-----------|----------|
| `-full`   | full map | `hscontrol/mapper/mapper.go:259` — **never called**, see "Not covered" |
| `-self`   | self only | `hscontrol/mapper/mapper.go:281` (`selfMapResponse`) |
| `-change` | delta    | `hscontrol/mapper/mapper.go:343` (`buildFromChange`) |
| `-policy` | policy change | `hscontrol/mapper/mapper.go:317` (`policyChangeResponse`) |

The dump is written in `Build()` (`hscontrol/mapper/builder.go:434`), i.e.
**before** two later steps that change what reaches the wire:

* `emptyMapResponse` (`hscontrol/mapper/batcher.go:178`) drops a response that
  carries nothing but `ControlTime`. Such a frame is in the corpus but never
  reached the client.
* `withSelfDelta` (`hscontrol/mapper/node_conn.go:93`) and
  `withSSHPolicyDelta` (`hscontrol/mapper/node_conn.go:108`) drop the `Node`
  and the `SSHPolicy` of a connection that already holds an equal one. The
  dump shows the built response, the wire frame does not.

### `corpus/<scenario>/client/tailscale-status.json`

`tailscale status --json` of the first client, taken while it was connected.

### `corpus/<scenario>/client/tailscale-debug-netmap.json`

`tailscale debug netmap`: the client's own decoded view of the netmap the
server sent. Useful to check what the client made of the frames.

### `corpus/<scenario>/client/tailscaled.log`

The log of the first `tailscaled` (its stderr).

### `corpus/<scenario>/client2/…`

The same three files for the second client of the `rich` scenario.

### `corpus/<scenario>/server.log`

The server's log, `log.level=trace`, `log.format=json`. It holds the
`RegisterResponse` and the `RegisterRequest`.

### `corpus/<scenario>/register-response.json`, `register-response-2.json`

The RegisterResponse the server sent, taken verbatim out of the server's trace
log, where it is logged as the field `reg.resp`
(`hscontrol/auth.go:541-556`, `Interface("reg.resp", resp)`). The script
copies the raw JSON bytes of that field; it does not re-serialise it.
`register-response-2.json` is the second client's (the `rich` scenario has two
clients). The `RegisterRequest` the server received is captured the same way,
as `reg.req`, in `register-request.json` / `register-request-2.json`.

The client's own log does **not** carry the RegisterResponse, so the server
log is the only source. (Checked: `tailscale debug` has no command that prints
it.)

## The scenarios

### `simple`

* node 1 — `golden-1`, the real `tailscaled`, registered by alice with a
  pre-auth key.
* policy: `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`.

Commands, in order:

```sh
headscale users create alice
headscale auth keys create alice --expiry 24h
tailscaled --tun=userspace-networking --socket=… --state=…
tailscale up --login-server http://127.0.0.1:<port> --authkey <key> --hostname golden-1
```

### `rich`

* node 1 — `golden-2`, made by the CLI with `headscale debug create-node`
  (`--route 10.0.0.0/8,192.168.0.0/24`) and `headscale auth register`, its
  routes approved with `headscale nodes routes set golden-2 10.0.0.0/8,192.168.0.0/24`.
* node 2 — `golden-3`, made the same way and then tagged with
  `headscale nodes tags set golden-3 tag:server --force`.
* node 3 — `golden-1`, the real `tailscaled`, registered by alice.
* node 4 — `golden-4`, a second real `tailscaled`, registered by bob, so that
  node 3 sees a peer of another user come online.
* policy, first: allow all, with `group:admins` and `tagOwners` for
  `tag:server`.
* policy, second (after the client connected, with `headscale policy reload`):
  the same with `src: ["group:admins"]` and an `ssh` section, so that the
  server sends a policy response and a non-empty `SSHPolicy`.

Commands, in order:

```sh
headscale users create alice
headscale users create bob
headscale auth keys create alice --expiry 24h
id2="hskey-authreq-$(openssl rand -hex 12)"
headscale debug create-node --name golden-2 --key "$id2" --route 10.0.0.0/8,192.168.0.0/24
headscale auth register "$id2" alice
id3="hskey-authreq-$(openssl rand -hex 12)"
headscale debug create-node --name golden-3 --key "$id3"
headscale auth register "$id3" alice
headscale nodes tags set golden-3 tag:server --force
headscale nodes routes set golden-2 10.0.0.0/8,192.168.0.0/24
tailscale up --login-server http://127.0.0.1:<port> --authkey <alice key> --hostname golden-1 --accept-routes=true
headscale auth keys create bob --expiry 24h
tailscale up --login-server http://127.0.0.1:<port> --authkey <bob key> --hostname golden-4
headscale policy reload
```

The server is configured with the environment only (no configuration file):
`HEADSCALE_SERVER_URL`, `HEADSCALE_LISTEN_ADDR`, `HEADSCALE_UNIX_SOCKET`,
`HEADSCALE_NOISE_PRIVATE_KEY_PATH`, `HEADSCALE_PREFIXES_V4/V6`,
`HEADSCALE_DERP_URLS=[]`, `HEADSCALE_DERP_PATHS=<the repo's derp-map.json>`,
`HEADSCALE_POLICY_MODE=file`, `HEADSCALE_POLICY_PATH`,
`HEADSCALE_LOG_LEVEL=trace`, `HEADSCALE_LOG_FORMAT=json`,
`HEADSCALE_DATABASE_TYPE=sqlite`, `HEADSCALE_DATABASE_SQLITE_PATH`,
`HEADSCALE_DEBUG_DUMP_MAPRESPONSE_PATH`. The exact list is in
`rust/golden/make-corpus.sh`, in `start_server`.

## The wire facts the corpus pins down

### The MapResponse envelope

The corpus holds 20 MapResponses: 12 `change`, 5 `self`, 3 `policy`, 0
`full`. The number of `self` responses varies a little from run to run: the
server sends one when the client announces its peerapi services, which is a
moment after the first map.

Field presence, with the file that shows it:

| field | when it is there | reference |
|-------|------------------|-----------|
| `ControlTime` | always, never null | every file, e.g. `simple/mapresponses/1/*-self.json` |
| `Node` | in `self`, in the first `change` (the full map) and in `policy`; **absent** in a delta that only carries peers | `rich/mapresponses/3/*-change.json` with `PeersChanged` only |
| `DERPMap` | in the first `change` only | `rich/mapresponses/3/2026-*-change.json` (the one with `Peers`) |
| `Peers` | in the first `change` only; **absent** (not `null`, not `[]`) when there is no peer | `simple/mapresponses/1/2026-*-change.json` has no `Peers` key at all |
| `PeersChanged` | in `policy` and in the delta that adds a peer | `rich/mapresponses/3/*-policy.json`, `rich/mapresponses/3/*-change.json` with `PeersChanged` |
| `PeersChangedPatch` | in the delta that carries magicsock changes | `rich/mapresponses/3/2026-*-change.json` with `PeersChangedPatch` |
| `PacketFilters` | in the first `change` and in `policy`; a map, always with the key `base` | `rich/mapresponses/3/*-policy.json` |
| `UserProfiles` | in the first `change`, in `policy` and in the delta that adds a peer | `rich/mapresponses/3/*-policy.json` |
| `SSHPolicy` | in the first `change` and in `policy` | `rich/mapresponses/3/*-policy.json` |
| `DNSConfig` | in the first `change` only | `rich/mapresponses/3/2026-*-change.json` (the one with `Peers`) |
| `Domain` | in the first `change` only, the host of `server_url` (`"127.0.0.1"`) | same file; `hscontrol/types/config.go:1024` |
| `Debug` | in the first `change` only: `{"DisableLogTail": true}` | same file; `hscontrol/types/config.go:1292` |
| `CollectServices` | **never**: it is set to false and omitted | `hscontrol/mapper/builder.go:153` |
| `PacketFilter` (the old singular field) | **never** | — |
| `PeersRemoved` | **never in the corpus**, see "Not covered" | `hscontrol/mapper/batcher.go:198` |

The order of the keys is the order of the fields in `tailcfg.MapResponse`
(`tailcfg/tailcfg.go`, `type MapResponse struct`), not alphabetical.

### Node

Self node (`simple/mapresponses/1/*-self.json`, `rich/mapresponses/3/*-self.json`):

```json
"Node": {
  "ID": 3, "StableID": "3", "Name": "golden-1.tailnet.internal.", "User": 1,
  "Key": "nodekey:…", "DiscoKey": "discokey:…",
  "Addresses": ["100.64.0.3/32", "fd7a:115c:a1e0::3/128"],
  "AllowedIPs": ["100.64.0.3/32", "fd7a:115c:a1e0::3/128"],
  "Hostinfo": {…}, "Created": "2026-…Z", "MachineAuthorized": true,
  "CapMap": {…}
}
```

* `Addresses` is a list of prefixes, one per configured prefix, in the order
  v4 then v6; it is never null. `AllowedIPs` of the self node is the same
  list (`hscontrol/mapper/builder.go:84`, `WithSelfNode`).
* The self node never carries `Online`, `LastSeen`, `Cap` or `PrimaryRoutes`:
  they are set to nil/zero on purpose (`hscontrol/mapper/builder.go:123`).
* The self node carries `MachineAuthorized: true`; a **peer** node does not
  carry `MachineAuthorized` at all (false, and omitted).
* Once the client has announced its endpoints, the self node of a later
  response carries `Endpoints` and `HomeDERP`
  (`rich/mapresponses/3/*-policy.json`); the first map does not.
* `Created` is RFC 3339 in UTC with nanoseconds, e.g.
  `"2026-12-04T07:09:51.639223Z"`.
* A peer node carries `LastSeen` (RFC 3339 with an offset, e.g.
  `"2026-12-04T15:09:51.63911+08:00"`) and `Online` — `Online` is a pointer,
  so **`false` is written** (`"Online": false`), it is not omitted
  (`rich/mapresponses/3/2026-*-change.json`, the `Peers` entry of
  `golden-2`).
* A peer that is a subnet router carries `PrimaryRoutes`
  (`["10.0.0.0/8","192.168.0.0/24"]`) and its `AllowedIPs` holds the routes
  after its own addresses (`rich/mapresponses/3/2026-*-change.json`, the
  `Peers` entry of `golden-2`).
* A tagged peer carries `"Tags": ["tag:server"]` and `"User": 2147455555`
  (the tagged-devices user id), while its name still ends in the base domain.
* A peer created by `debug create-node` has a `Hostinfo` with only
  `"Hostname"`; a peer that is a real client has `"OS"` and `"Hostname"`
  (`rich/mapresponses/3/*-change.json`, the `PeersChanged` entry of
  `golden-4`).
* A peer that is a real client and is online carries `"Cap": 152`
  (the client's capability version) and a `DiscoKey`; a peer made by
  `debug create-node` has neither.

### Peers and PeersChanged

`Peers` and `PeersChanged` hold the same `tailcfg.Node` shape; `Peers` is
the whole visible peer set, `PeersChanged` only the peers that changed.
They are sorted by node id.

### PeerChangedPatch

`rich/mapresponses/3/2026-*-change.json` (the one with `PeersChangedPatch`):

```json
"PeersChangedPatch": [
  {"NodeID": 4, "DERPRegion": 900},
  {"NodeID": 4, "Endpoints": ["192.168.83.250:62131", …]}
]
```

Each entry is a `tailcfg.PeerChange`: `NodeID` always, and only the fields
that changed, each omitted when it is zero (`tailcfg/tailcfg.go`,
`type PeerChange struct`).

### PacketFilters

`rich/mapresponses/3/*-policy.json`, the last one (the one the policy reload
produced):

```json
"PacketFilters": {"base": [{"SrcIPs": ["100.64.0.1","100.64.0.3","100.64.0.4",
  "fd7a:115c:a1e0::1","fd7a:115c:a1e0::3","fd7a:115c:a1e0::4"],
  "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]}]}
```

* The map always has the key `base`; the old singular `PacketFilter` field
  is not used.
* A source is written as a **range** when it covers more than one address
  (`"100.64.0.0-100.115.91.255"`, `"100.115.94.0-100.127.255.255"`), and as
  a CIDR otherwise (`"fd7a:115c:a1e0::/48"`, `"10.0.0.0/8"`). See
  `simple/mapresponses/1/2026-*-change.json` for the allow-all filter.
* With `src: ["*"]` the approved routes of the routers are part of the
  source set: `rich/mapresponses/3/2026-*-change.json` (the one with
  `Peers`) has `"10.0.0.0/8"` and `"192.168.0.0/24"` in `SrcIPs`. With
  `src: ["group:admins"]` the source set is the addresses of the nodes of
  the group, one by one, and no range.
* A destination is `{"IP": "*", "Ports": {"First": 0, "Last": 65535}}`.

### SSHPolicy

The shape is `tailcfg`'s own, with **lower case** keys
(`tailcfg/tailcfg.go`, `type SSHPolicy struct`):

```json
"SSHPolicy": {"rules": []}
```

and, with an `ssh` section in the policy (the last
`rich/mapresponses/3/*-policy.json`):

```json
"SSHPolicy": {"rules": [{"principals": [{"nodeIP": "100.64.0.1"}, …],
  "sshUsers": {"*": "=", "0": "", "root": "root"},
  "action": {"accept": true, "allowAgentForwarding": true,
             "allowLocalPortForwarding": true, "allowRemotePortForwarding": true}}]}
```

`rules` is always there, even when empty; the other fields of a rule are
omitted when empty.

### DNSConfig

`rich/mapresponses/3/2026-*-change.json` (the one with `Peers`):

```json
"DNSConfig": {"Domains": ["tailnet.internal"], "Proxied": true,
              "ExitNodeFilteredSet": [".tailnet.internal"]}
```

`Domains` holds the base domain, `Proxied` says that MagicDNS is on,
`ExitNodeFilteredSet` holds the base domain with a leading dot
(`hscontrol/types/config.go:1194`, `dnsToTailcfgDNS`; the exit-node filter is
added in `hscontrol/mapper/mapper.go:142`). There are no `Resolvers`,
`Routes`, `ExtraRecords` or `SearchDomains` here: the policy sets none.

### DERPMap

`rich/mapresponses/3/2026-*-change.json` (the one with `Peers`):

```json
"DERPMap": {"Regions": {"900": {"RegionID": 900, "RegionCode": "test",
  "RegionName": "Test Region", "Nodes": [{"Name": "900a", "RegionID": 900,
  "HostName": "derp.test.invalid", "IPv4": "192.0.2.1", "STUNPort": 3478,
  "DERPPort": 443}]}}}
```

`Regions` is a map keyed by the region id **as a string**; the key is the
region id and `RegionID` repeats it.

### UserProfiles

`rich/mapresponses/3/*-policy.json`:

```json
"UserProfiles": [
  {"ID": 1, "LoginName": "alice", "DisplayName": "alice"},
  {"ID": 2, "LoginName": "bob", "DisplayName": "bob"},
  {"ID": 2147455555, "LoginName": "tagged-devices", "DisplayName": "Tagged Devices"}
]
```

A user-owned node's profile first, the users by id, and the profile of the
tagged devices last, whose id is `2147455555` and whose login name is
`tagged-devices`. A node of another user adds its own profile
(`rich/mapresponses/3/*-change.json` with `PeersChanged`:
`{"ID": 2, "LoginName": "bob", "DisplayName": "bob"}`).
`ProfilePicURL` and `Groups` are omitted.

### CapMap and Hostinfo

The self node's `CapMap` (`simple/mapresponses/1/*-self.json`):

```json
"CapMap": {
  "default-auto-update": [false],
  "https://tailscale.com/cap/file-sharing": [],
  "https://tailscale.com/cap/is-admin": [],
  "https://tailscale.com/cap/ssh": [],
  "ssh-env-vars": []
}
```

Five caps, the values are lists (the list of the capabilities the cap grants
here), the first one holds `false`. The client adds a sixth cap of its own
(`HTTPS://TAILSCALE.COM/s/DEPRECATED-NODE-CAPS#…`) to its `Capabilities`,
which the server never sends.

A peer's `CapMap` is empty (omitted): a peer carries no cap map
(`hscontrol/mapper/builder.go:355`, `policyv2.PeerCapMap`).

`Hostinfo` of the self node, with the services the client announced:

```json
"Hostinfo": {"Hostname": "golden-1", "Services": [
  {"Proto": "peerapi4", "Port": 58436},
  {"Proto": "peerapi6", "Port": 58436},
  {"Proto": "peerapi-dns-proxy", "Port": 1}]}
```

The first map a client receives carries only the dns-proxy service; the
second one (a `self` response) carries the peerapi services too, because
the client announced them in the meantime. `OS` is **not** in the self node's
hostinfo (the client's `status --json` has it, the server does not send it
for the node itself), but it is in a peer's hostinfo.

### The RegisterResponse

`simple/register-response.json`:

```json
{"User":{"ID":1,"DisplayName":"alice","Created":"2026-12-04T15:09:39.422095+08:00"},
 "Login":{"ID":1,"Provider":"","LoginName":"alice","DisplayName":"alice"},
 "NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"",
 "NodeKeySignature":null,"Error":""}
```

* Every field of `tailcfg.RegisterResponse` is there, none of them has a
  `json` tag, so `AuthURL` and `Error` are written as empty strings and
  `NodeKeySignature` as `null`.
* `Login` carries `Provider: ""` for a local user.
* A tagged node registers with the tagged-devices user instead
  (`hscontrol/auth.go:307`, `nodeToRegisterResponse`).

The `RegisterRequest` the server received is in `register-request.json`: it
holds `Version` (152), `NodeKey`, `OldNodeKey` (all zeroes the first time),
`NLKey`, `Auth`, `Expiry`, `Followup`, `Hostinfo` and `NodeKeySignature`.
The pre-auth key is masked in the log (`hskey-auth-***`), so the corpus does
**not** leak the key.

## Not covered

* **The `full` kind.** `fullMapResponse` (`hscontrol/mapper/mapper.go:259`)
  carries a `//nolint:unused`: nothing calls it. The first, complete map a
  client gets is therefore dumped as a `change`, not as a `full`. The corpus
  has no `full` file and there is none to get.
* **`PeersRemoved`.** The frame that carries it is built by hand, outside
  the builder (`hscontrol/mapper/batcher.go:198`), so the dump hook never
  sees it. The corpus has no reference for it; the port has to read
  `hscontrol/mapper/batcher.go:194` for that frame.
* **The bytes on the wire.** The dumps are `json.MarshalIndent` of the same
  struct the server writes with `json.Marshal`
  (`hscontrol/poll.go:430`, `writeMapResponse`), so the field names, the
  order and the presence are the same; only the whitespace differs. The
  frames are length-prefixed and zstd-framed when the client asks for it.
* **A frame that is dropped per connection.** `withSelfDelta` and
  `withSSHPolicyDelta` (`hscontrol/mapper/node_conn.go:93` and `:108`) remove
  `Node` and `SSHPolicy` from a response when the connection already holds an
  equal one. The corpus shows the built response, not the frame as sent: the
  `self` dump in `simple/mapresponses/1/` that has no `update sent` after it
  in `server.log` never reached the client.
* **A response with only `ControlTime`.** Such a frame is dumped but dropped
  by `emptyMapResponse` (`hscontrol/mapper/batcher.go:178`); six of the
  files in the corpus are of that kind.
* **The interactive registration.** The `RegisterResponse` of a registration
  that waits for an admin (`AuthURL`) is not logged by the server
  (`hscontrol/auth.go:436` returns it without logging), so the corpus has no
  reference for it. The same goes for the `RegisterResponse` of a node
  registered with `headscale auth register`.
* **The `full` netmap of the second client**, the SSH check flow, an
  ephemeral node, an exit node, a node with a key expiry, OIDC and the
  web UI are not covered.
