# Control protocol: what the spike proved, and how

Written from the wave 0 spike (`rust/spike/`, throwaway) after a real `tailscaled` 1.106.3 logged
in against it with a pre-auth key and stayed up on a long-poll netmap stream. Evidence:
`rust/spike/evidence/` (`README.md` there has the exact reproduction; `run-evidence.sh` reruns it).

This file is the specification the control-protocol port works from. Every claim is either a Go
source citation in the headscale repository / the pinned `tailscale.com` module, or a behaviour
observed in the spike's evidence.

## Reused from tailscale-rs

| Crate | Version | For |
| --- | --- | --- |
| `ts_noise` | 0.7.1 | `ik::ReceivedHandshake` (the Noise IK **responder**) and `core::Session` |
| `ts_control_noise` | 0.7.1 | `BiCodec`: record framing and nonces, already correct for `Role::Responder` |
| `ts_keys` | 0.7.1 (`serde`) | `X25519KeyPair`, `ChallengePublicKey`, `<prefix>:<64 hex>` encodings |
| `x25519-dalek` | 3.0.0-pre.6 | only so a key pair can be rebuilt from raw bytes |

## Written by hand, and why

- **Initiation parsing.** `ts_control_noise::Initiation` derives `IntoBytes`/`KnownLayout` only,
  so the 101-byte cleartext initiation cannot be cast from a buffer.
- **`MessageType::Error` emission.** `BiCodec::encode` always emits `Record`; there is no API for
  the unauthenticated error frame `controlbase.Server`'s `sendErr` produces. `BiCodec::decode`
  also swallows an incoming `Error` frame (`Ok(None)`), which is right for a client and wrong for
  a server: reject a non-`Record` frame from the client instead.
- **`AsyncRead`/`AsyncWrite` over the record layer.** `ts_control_noise::framed_io` is a private
  module; use `BiCodec` as a `tokio_util` `Encoder`/`Decoder` inside our own adapter.
- **`/ts2021` upgrade, early payload, outer HTTP listener.** Nothing in tailscale-rs; the
  constants exist only as private strings in `ts_control`.
- **Every outbound `tailcfg` type.** `ts_control_serde` has no `Serialize` for `MapResponse`,
  `RegisterResponse`, `DnsConfig`, `UserProfile` or filter rules, `RegisterRequest` is
  `Serialize`-only, and `Node.addresses` is a fixed `(v4, v6)` tuple that cannot express an
  IPv6-only node.
- **The zstd-frame map writer.** `tailscale.com/util/zstdframe` has no Rust counterpart.

## Wire details that cost time

1. **The prologue comes from the cleartext initiation header, not from `/key?v=`.**
   `"Tailscale Control Protocol v" + decimal(u16)` (`controlbase/handshake.go:36-42`, mixed at
   `:249` from `init.Version()`). The value is the client's
   `tailcfg.CurrentCapabilityVersion`: 152 for the client used here, 150 at headscale's pin. A
   wrong prologue makes the initiation fail to decrypt with no other symptom.
2. **Framing.** Initiation = 101 bytes: `u16 BE version | 0x01 | u16 BE 96 | 96B payload`.
   Response = 51 bytes: `0x02 | u16 BE 48 | 32B e | 16B tag`. Records =
   `0x04 | u16 BE len(plaintext + 16)`, maximum frame 4096, maximum plaintext chunk 4077. Nonce =
   4 zero bytes + BE u64 counter, no AAD on transport records
   (`controlbase/conn.go:25-33,174-190,385-396`). `ts_control_noise` matches all of it.
3. **The initiation arrives in a header.** `X-Tailscale-Handshake: base64(std, 101 bytes)` on
   `POST /ts2021` with `Upgrade: tailscale-control-protocol`; the client then waits for the
   server's response message. Plain HTTP is tried first (`controlhttp/client.go` `dialHostOpt`,
   `u80`), and with `http://127.0.0.1:<port>` the HTTPS fallback is disabled entirely
   (`ts2021/client.go:139-149`, private host ⇒ `httpsPort = ""`), so no TLS is needed.
4. **The early payload's 9-byte header must not look like an HTTP/2 frame.**
   `"\xff\xff\xffTS"` + BE u32 length + JSON `{"nodeKeyChallenge":"chalpub:<hex>"}` (camelCase
   tag, `tailcfg.go:3089-3093`), written inside the Noise session before the h2 preface
   (`ts2021/conn.go:83-160`). The client never uses `NodeKeyChallenge`, and `ts_keys` has no
   `ChallengePrivateKey`, so a random public key is byte-identical to headscale's.
5. **The version floor is 123** (`capver_generated.go:95`), enforced at `/key`
   (`handlers.go:250-262`), in `earlyNoise` (`noise.go:249-252`) and in `rejectUnsupported` on
   register and map. headscale gates *after* the handshake and drops the hijacked connection
   without uncorking, so the client only sees a reset; the spike gates *before* the handshake and
   answers with an `Error` frame, which the client reports as `server error: %q`. Same policy,
   better diagnostics.
6. **Map framing is `[u32 LE length][exactly one zstd frame]` and is not optional.** The client
   sets `MapRequest.Compress = "zstd"` unconditionally (`controlclient/direct.go:1146`) and
   decodes every frame with `zstdframe.AppendDecode` (`direct.go:1504`). The keep-alive bytes must
   be **stable**: the client memoises the compressed `{"KeepAlive":true}` (`direct.go:1461`), so
   the encoder has to be deterministic.
7. **`MapResponse` field presence that mattered:**
   - `Node` must be non-nil in the first non-keep-alive response ("initial MapResponse lacked
     node" in `controlclient/direct.go`).
   - `Peers` is `omitempty`: an empty peer list must be **omitted**, never `[]`.
   - `PacketFilters` must be `{"base": [...]}`; a `null` value **deletes** the named filter
     (`controlclient/map.go` `updateStateFromResponse`). headscale's no-policy filter is allow-all
     with sources restricted to the tailnet ranges (`policy/v2/filter.go:122-137`).
   - `Node.AllowedIPs` is `omitzero` (nil is special, empty is not); `Node.Addresses` has no tag
     and is always emitted.
   - Self node: `Cap` deliberately 0, `Online`/`LastSeen` nil, `MachineAuthorized: true`,
     `Expired: false`, `Hostinfo` reduced to `SelfHostinfo`'s four fields
     (`mapper/builder.go:84-130`, `types/node.go:1626-1637`).
   - `CapMap` baseline caps are **empty non-nil arrays** (`[]`), not `null`;
     `default-auto-update` is `["false"]` (`types/node.go:1550-1579`).
   - `SSHPolicy` must be **non-nil** — `{"rules":[]}` — because a nil policy means "keep the
     previous rules" (`policy/v2/filter.go:500-502`).
   - `CollectServices` is `opt.Bool`: `Set(false)` survives `omitempty` and marshals as `false`
     (`mapper/builder.go:148-150`).
   - `ControlTime`/`Created` are Go `time.Time`: RFC 3339 with nanoseconds and a `Z`.
   - `DERPMap.Regions` keys are decimal strings, sorted by string form.
8. **`RegisterResponse` has no json tags at all** — every field is always present, and
   `NodeKeySignature` (a `[]byte`) is `null` when unset. Permanent errors come back as **HTTP 200
   with `Error` set** (only 503 becomes a real status, with `Retry-After: 10`) so `controlclient`
   surfaces the text (`noise.go:1085-1113`).
9. **`/machine/map` 404 means "you were removed"** to clients >= 1.106 (`noise.go:826-840`): a node
   that still exists must never get one.
10. **`!Stream && OmitPeers` is a "lite" endpoint update** and must get a **bare 200 with no
    body** (`poll.go:141-168`). The client sends these constantly.
11. **The machine key comes from the Noise session, never from the body.** Key every node lookup
    on (node key, session machine key) — headscale's `machineKeyMismatch` / `getAndValidateNode`.
12. Hyper's h2 server emits one DATA frame per body chunk, so one channel chunk per map frame is
    enough to get it flushed; coalescing is harmless because the length prefix is inside the bytes.

## What the spike deliberately skipped

DERP server and STUN (it advertises a region it does not serve, so `tailscale status` warns about
the relay); TLS/ACME and the HTTPS noise fallback; persistent state (database, key material, IP
allocator); the policy engine and peer visibility; the batcher's delta, patch and `PeersRemoved`
streaming with the pre-v1.104 split; `FirstPeerMutationOnly` and `fullNetmapRemovalsCapVer`
version gating; the `capver` table generated from the pinned Go source; key rotation, expiry,
logout, ephemeral GC, single-use pre-auth keys, the auth cache and the interactive
`/register/...` flow; Tailscale SSH check mode; `/machine/set-dns`, c2n, c2n-response, whoami,
audit-log, id-token, feature/query, update-health; the WebSocket `/ts2021` variant; `/verify` DERP
admission; `HEAD /machine/ping-response`; noise-tunnel shutdown bookkeeping; request and body
limits with the truncate-don't-reject rules; and the whole HTTP API, CLI, config and metrics
surface.
