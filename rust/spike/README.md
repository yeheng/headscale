# spike — can a real `tailscaled` complete the control protocol against Rust?

**Answer: yes.** See [`evidence/`](evidence/) and `evidence/README.md`.

This is a throwaway, ~1 400-line single binary. It implements exactly the
control-plane surface a real Tailscale client needs to log in with a pre-auth
key and hold a long-poll netmap stream, and nothing else. It is not a headscale
replacement and it is not a starting point for one — it exists to retire
ADR-012's biggest risk.

```
cargo build --release
./run-evidence.sh          # builds, runs, and writes ./evidence/
```

## What it serves

| Surface | Where |
| --- | --- |
| `GET /key?v=<capver>` (plain HTTP) | `src/outer.rs` `key_handler` |
| `POST /ts2021` upgrade + Noise IK responder + early payload | `src/outer.rs` `upgrade`, `src/noise.rs` |
| HTTP/2 *inside* the Noise tunnel | `src/tunnel.rs` |
| `POST /machine/register` (pre-auth key, no interactive flow) | `src/tunnel.rs` `register` |
| `POST /machine/map` (full map + long-poll keep-alives) | `src/tunnel.rs` `map` / `map_stream` |
| `MapResponse` construction | `src/mapper.rs` |
| wire types with Go's `omitempty`/`omitzero` presence | `src/tailcfg.rs` |
| `[u32 LE len][zstd frame]` map framing | `src/zstdframe.rs` |
| in-memory node registry + IP allocation | `src/state.rs` |

## tailscale-rs usage

| Crate | Version | Used for |
| --- | --- | --- |
| `ts_noise` | 0.7.1 | `ik::ReceivedHandshake` (the Noise IK **responder**) and `core::Session` |
| `ts_control_noise` | 0.7.1 | `BiCodec` (record framing + nonces, already wired for `Role::Responder`) |
| `ts_keys` | 0.7.1 (`serde`) | `X25519KeyPair`, `ChallengePublicKey`, `<prefix>:<64 hex>` encodings |
| `x25519-dalek` | 3.0.0-pre.6 | direct dep only so `--noise-key` can rebuild an `X25519KeyPair` from bytes |

Written by hand because tailscale-rs has no server-side API for it:

* initiation parsing (`ts_control_noise::Initiation` derives `IntoBytes` only),
* `MessageType::Error` frame emission (`BiCodec::encode` only ever emits
  `Record`),
* the `/ts2021` HTTP upgrade, the early payload, the outer HTTP/1.1 listener,
* the `AsyncRead`/`AsyncWrite` record-layer adapter (`ts_control_noise`'s
  `FramedIo` is a private module),
* every outbound `tailcfg` type (`ts_control_serde` has no `Serialize` for
  `MapResponse`, `RegisterResponse`, `DnsConfig`, `UserProfile`, …),
* the zstd-frame map writer (`util/zstdframe` has no Rust counterpart).

## Deliberately skipped

No DERP server, no STUN, no TLS, no persistence, no policy engine, no peers, no
delta/patch streaming, no key rotation, no interactive login, no WebSocket
`/ts2021` variant, no `/machine/set-dns`, no c2n. See the report for the list.
