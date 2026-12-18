# Evidence — a real `tailscaled` against the Rust spike

Produced by `../run-evidence.sh` on the machine described in `versions.txt`.

## What was run

| | |
| --- | --- |
| spike listen address | `127.0.0.1:18080` (plain HTTP, no TLS) |
| login server | `http://127.0.0.1:18080` |
| pre-auth key | `spike-auth-key` |
| client | `/opt/homebrew/bin/tailscaled` 1.106.3, `--tun=userspace-networking --socket=/tmp/spike-ts.sock --state=/tmp/spike-ts.state` |
| node hostname | `spike-1` |
| tailnet addresses handed out | `100.64.0.1/32`, `fd7a:115c:a1e0::1/128` |

## Reproduce

```sh
cd /Users/yeheng/workspaces/headscale-rust/headscale/rust/spike
./run-evidence.sh                       # PORT=18080 AUTHKEY=spike-auth-key by default
# or, by hand:
cargo build --release
./target/release/spike --listen 127.0.0.1:18080 --auth-key spike-auth-key \
    --keepalive-secs 10 --log-file /tmp/spike.log &
/opt/homebrew/bin/tailscaled --tun=userspace-networking \
    --socket=/tmp/spike-ts.sock --state=/tmp/spike-ts.state &
/opt/homebrew/bin/tailscale --socket=/tmp/spike-ts.sock up \
    --login-server http://127.0.0.1:18080 --hostname=spike-1 --authkey=spike-auth-key
/opt/homebrew/bin/tailscale --socket=/tmp/spike-ts.sock status
/opt/homebrew/bin/tailscale --socket=/tmp/spike-ts.sock status --json
```

`tailscale up` prints nothing on success. The pre-auth key is the *only*
credential: no interactive `/register/...` page is involved, because the server
answers `/machine/register` synchronously with `AuthURL: ""`.

## Files

| File | What it shows |
| --- | --- |
| `spike.log` | the spike's own log: `/key` fetch, `/ts2021` upgrade, Noise handshake (protocol, client machine key, negotiated capability version), early payload, register request/response, map requests, the full first `MapResponse`, its framing, and the first keep-alive |
| `status.txt` / `status.json` | `tailscale status` and `status --json` after login |
| `status-after-restart.txt` / `.json` | same, after `tailscaled` was killed and restarted — it re-registered with `Auth: nil` and got a fresh netmap |
| `register-request.json`, `register-response.json`, `map-request.json`, `map-response-1.json` | the exact wire payloads, extracted from `spike.log` |
| `tailscaled.log` | the client's own verbose log |
| `tailscale-up.txt` | stdout of `tailscale up` (empty = success) |
| `versions.txt` | client / toolchain versions and the run's UTC timestamp |

## What the acceptance criteria look like in these files

1. **Node is up/connected with the address the spike handed it.**
   `status.json`: `"BackendState": "Running"`, `"TailscaleIPs": ["100.64.0.1",
   "fd7a:115c:a1e0::1"]`, `Self.Online: true`, `Self.DNSName:
   "spike-1.tailnet.internal."`, `Self.InNetworkMap: true`.
   `status.txt`: `100.64.0.1  spike-1  spike@  macOS  -`.

2. **`/key` fetch** — `spike.log`:
   `outer: 127.0.0.1:NNNNN -> GET /key?v=152` followed by
   `outer: /key?v=152 -> publicKey=mkey:…`.

3. **`/ts2021` upgrade** — `outer: … -> POST /ts2021 (upgrade=Some("tailscale-control-protocol"))`
   then `outer: …: /ts2021 -> 101 Switching Protocols`.

4. **Noise handshake completing** —
   `outer: …: initiation ok: 101 bytes, type=1, len=96, client capability version (protocol version) = 152`
   and
   `outer: …: noise handshake complete: protocol=Noise_IK_25519_ChaChaPoly_BLAKE2s peer machine key=mkey:…`.

5. **Early payload** —
   `outer: …: early payload (104 bytes): {"nodeKeyChallenge":"chalpub:…"}`.

6. **Register request/response** — `tunnel: register request (N bytes): {…}`,
   `tunnel: registered node id=1 …`, `tunnel: register response (N bytes): {…}`.

7. **At least one map response delivered** —
   `tunnel: map response #1 (1262 bytes json): {…}` and
   `tunnel: map response #1 framed: 749 bytes (4 prefix + 745 body, compress="zstd")`.

8. **The long poll is really streaming** — `tunnel: map keep-alive #1 sent to node 1`.

## Expected, deliberate failure in these files

`status.txt` shows one health warning:

```
# Health check:
#     - Tailscale could not connect to the 'Spike Local' relay server. …
```

The spike advertises one DERP region pointing at itself but runs **no DERP
server** (out of scope). The client picks it as its home DERP and cannot reach
it; `tailscaled.log` shows the TLS ClientHello landing on the spike's HTTP
listener, which logs
`not an HTTP request (first byte 0x16 = TLS ClientHello); looks like a TLS/DERP
probe of the advertised DERP port`. This does **not** stop the node from
reaching `Running`, and `status.json` reports `"Health": []` at the moment it
was captured (the warning appears a few seconds later).

There are no peers, so there is no data plane to exercise; `RxBytes`/`TxBytes`
are 0 and `"Peer": null`.
