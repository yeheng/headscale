# Headscale server-side surface — inventory for a Rust reimplementation

Repo root: `/Users/yeheng/workspaces/headscale-rust/headscale`
Commit inspected: `f0c10b2a` ("dns: add Google Cloud DNS challenge provider"), on top of
`6351737e` ("capver: regenerate for Tailscale v1.106").

All paths below are absolute; line numbers are from the files as read at that commit.
Nothing in the repo was modified to produce this document.

Two global facts up front, because they shape every section:

* **There is no gRPC and no protobuf anywhere in the server.** `find . -name '*.proto' -o -name '*.pb.go'`
  returns nothing. The former gRPC/gRPC-gateway v1 API has been re-implemented in-process on
  **Huma v2 + chi** (`hscontrol/api/v1/api.go:1-11`), and the newest API (`hscontrol/api/headscale/v0`)
  is plain REST. The only surviving gRPC artefacts are *wire-compatibility shims*
  (`hscontrol/api/v1/errors.go:22-118`, `hscontrol/api/v1/api.go:247-300`).
* **Headscale's server process is not self-contained.** It links `tailscale.com` (a very large
  module) and uses it as a library for the Noise handshake, the DERP relay protocol, the STUN
  server, `tsnet` (an entire tailscaled inside the process), `tailcfg` wire types, and key types.
  `go.mod:94` pins `tailscale.com v1.105.0-pre.0.20261112091541-a2da5fbcaa53`.

---

## 1. Entry points and process shape

### 1.1 `main`

`/Users/yeheng/workspaces/headscale-rust/headscale/cmd/headscale/headscale.go:16-24` — `main()` does
almost nothing: install a coloured zerolog console logger on stderr
(`cmd/headscale/log.go:17-31`), build an "env" that carries a GitHub-releases fetcher
(`headscale.go:30-64`), and `os.Exit(command.Run(cli.Tree(), os.Args[1:], env))`.

The CLI is **not** cobra/pflag. It is a bespoke command-tree framework in
`/Users/yeheng/workspaces/headscale-rust/headscale/cmdline/` (10,578 non-test LOC) plus the
spec/builder layer in `cmd/headscale/cli/command/` (2,493 LOC). The tree is a literal slice in
`cmd/headscale/cli/cli.go:10-22`:

```
serve, version, check (group), generate (group), completion,
nodes (group), users (group), auth (group), api (group),
policy (group), debug (group)
```

### 1.2 Subcommands (all server-relevant ones)

| Command | File:line | Notes |
|---|---|---|
| `serve` | `cmd/headscale/cli/serve.go:14-94` | The server. Loads config, `hscontrol.RunServer`. Exits 78 (`EX_CONFIG`) for an unloadable config file, 1 otherwise (`serve.go:60-72`). |
| `version` | `cmd/headscale/cli/version.go:27` | |
| `check config` / `check policy` / `check derp-map` / `check extra-records` / `check all` | `cmd/headscale/cli/check.go:38,74,117,144,171` | Offline validators. |
| `generate private-key`, `generate config` | `cmd/headscale/cli/generate.go:51,67` | `generate config --running` renders the running config with secrets redacted. |
| `completion` | `cmd/headscale/cli/completion.go:15` | |
| `nodes list/get/set/expire/delete/update-client`, `nodes tags list/set`, `nodes routes list/set` | `cmd/headscale/cli/nodes.go:231,266,309,387,408,440,464,633,677` | |
| `users list/get/create/set/delete` | `cmd/headscale/cli/users.go:91,127,154,199,270` | |
| `auth keys list/get/create/delete`, `auth register`, `auth approve`, `auth reject` | `cmd/headscale/cli/authkeys.go:13-20`, `cmd/headscale/cli/authrequests.go:20,78,107` | |
| `api keys list/get/create/delete`, `api oauth-clients list/get/create/delete`, `api whoami` | `cmd/headscale/cli/api.go:14-41,205,243,267,327,416,456,479,534` | |
| `policy get/set/reload` | `cmd/headscale/cli/policy.go:28,72,180` | |
| `debug health`, `debug create-node`, `debug mockoidc` | `cmd/headscale/cli/debug.go:28,108,163` | |

The CLI talks to the server over the **unix socket with no credential**, or over a remote
`cli.address` with `cli.api_key` (`hscontrol/types/config.go:263-270`); the Go client wrapper is
`client/client.go:1-22` (version check before first write, redirect refusal, per-request timeout,
unix-socket dial with backoff — `client/transport.go:23-80`, `client/client.go:76-120`).
`headscale debug mockoidc` embeds a mock OIDC provider at `cmd/headscale/mockoidc/`.

### 1.3 `serve` startup sequence

`cmd/headscale/cli/serve.go:42-72` → `hscontrol/serve.go:36-63` (`RunServer`) → `NewHeadscale`
→ `app.Serve`.

`NewHeadscale` (`hscontrol/app.go:113-283`), in order:

1. `config.Warnings(cfg)` then `config.Validate(cfg)` — an invalid config returns *before*
   anything is read or written (`app.go:117-125`).
2. Optional block-profile rate (`app.go:127-129`).
3. Resolve `oidc.client_secret` through `types.ResolveSecret` (supports `file:<path>`)
   — `app.go:132-139`, `hscontrol/types/secret.go:12-19`.
4. Read-or-create the **Noise machine private key** at `noise.private_key_path`, mode `0600`
   (`app.go:141-145`, `app.go:285-322`).
5. Build the ACME **DNS-01 provider** if `dns.challenge.provider` is named (`app.go:147-154`);
   if it implements `dns.Isolator` and `dns.certificates` is on, run `CheckIsolation`
   (`app.go:157-171`).
6. `cfg.StartDNS(provider)` — freezes a live `tailcfg.DNSConfig` behind an RWMutex
   (`app.go:173`, `hscontrol/types/config.go:1232-1236`).
7. `state.NewState(ctx, cfg)` — DB open + migrations + NodeStore + policy manager
   (`app.go:175-179`, `hscontrol/state/state.go:482-697`).
8. On any later failure, `closeOIDC()` and `state.Close()` (`app.go:186-192`).
9. `dns.NewChallenges(...)` if node certificates are enabled (`app.go:198-205`).
10. `trustedProxyRealIP` middleware if `trusted_proxies` is non-empty (`app.go:207-212`).
11. `db.NewEphemeralGarbageCollector` with a callback that re-checks liveness/ephemerality
    before deleting (`app.go:215-268`).
12. `newAuthProvider` — Web unless `oidc.issuer` is set; OIDC discovery has a 30 s budget and
    can fall back to CLI auth (`app.go:270-273`, `app.go:386-419`).
13. If `derp.server.enabled`: read-or-create the **DERP node private key** (must differ from the
    Noise key — `app.go:277-284`), optionally register the DERP client-verify transport
    (`app.go:286-288`), and build `derpserver.New` (`app.go:290-304`).

`Headscale` itself (`hscontrol/app.go:65-101`) holds: `cfg`, `*state.State`, the Noise private
key, the ephemeral GC, three `http.Handler`s built once under a `sync.Once`
(`legacyAPI`, `tailscaleAPI`, `headscaleAPI` — `app.go:146-169`), the embedded `DERPServer`, the
optional real-IP middleware, `dns.Challenges`, `extraRecordMan`, `authProvider`,
`*mapper.Batcher`, the `sessions` and `noiseTunnels` registries, and a `ready atomic.Bool`.

### 1.4 `Serve` — listeners and ports

`hscontrol/serve.go:126-299`. There is no `net.Listen` fan-out helper; every listener is an
`httpListener{name, srv, ln}` (`serve.go:305-311`) started in an `errgroup` with a
`sync.OnceFunc` stop (`serve.go:331-345`).

Startup order (each step's stop is deferred, so shutdown runs in reverse):

| # | Listener / component | Bind | File:line |
|---|---|---|---|
| 1 | Map batcher (`startMapSessions`) | — | `serve.go:188`, `serve.go:732-747` |
| 2 | **STUN** (UDP) via `stunserver` | `derp.server.stun_listen_addr` | `serve.go:191`, `serve.go:657-699`; `hscontrol/derp/server/derp_server.go:389-403` |
| 3 | Initial DERP map load (must precede listeners) | — | `serve.go:196`, `hscontrol/tasks.go:257-277` |
| 4 | Extra-records file watcher | — | `serve.go:201`, `serve.go:518-542` |
| 5 | **Unix socket** (3 APIs, no auth) | `unix_socket` (default `/var/run/headscale/headscale.sock`, mode `unix_socket_permission` default `0770`) | `serve.go:212-217`, `serve.go:361-395` |
| 6 | TLS bundle / ACME client | — | `serve.go:219-223`, `serve.go:569-586` |
| 7 | **Main HTTP/HTTPS** (control + API + web) | `listen_addr` (default `0.0.0.0:8080`); TLS when `tls.cert_path` or `tls.acme.hostname` set | `serve.go:225-232`, `serve.go:397-435` |
| 8 | **Insecure TLS** (debug only) | `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR` | `serve.go:234-239`, `serve.go:437-472` |
| 9 | **ACME HTTP-01** challenge server | `tls.acme.http_listen` (default `:http`) | `serve.go:241-243`; `hscontrol/tls.go:159-177` |
| 10 | certmagic `ManageAsync` (after binds) | — | `serve.go:245-251` |
| 11 | **Metrics + debug** (`/metrics`, `/debug/...`) | `metrics_listen_addr`; empty disables | `serve.go:253-259`, `serve.go:474-499` |
| 12 | TailSQL (embedded tsnet node + in-memory control listener) | in-memory `127.0.0.1:80`; tailsql serves `:80`/`:443` inside the tailnet | `serve.go:261-265`; `hscontrol/tailsql.go:157-190` |
| 13 | Ephemeral GC | — | `serve.go:269-271`, `serve.go:501-516` |
| 14 | Policy file watcher | — | `serve.go:273-277`; `hscontrol/tasks.go:26-71` |
| 15 | Scheduled tasks | — | `serve.go:279-281`, `serve.go:749-762` |
| 16 | SIGHUP reload (TLS cert + policy) | — | `serve.go:283-285`, `serve.go:764-790` |
| 17 | `sdNotify("READY=1")`, `ready=true` | — | `serve.go:287-289` |

**Control plane (`/ts2021`) is not a separate port.** It is a path on the main router
(`hscontrol/router.go:73-74`) that hijacks the TCP connection and runs a private HTTP/2 server
per tunnel (`hscontrol/noise.go:222-243`). Likewise **embedded DERP** is `/derp` on the main
router (`router.go:97-101`) and hijacks too.

### 1.5 Shutdown

`hscontrol/serve.go:290-299` + `serve.go:173-186`: one `drainDeadline` context
(`serve.go:713-730`) bounded by `shutdownTimeout = types.HTTPShutdownTimeout = 25s`
(`serve.go:301`, `hscontrol/types/const.go:6-10`) is shared by every deferred stop; its clock
starts at the first stop that asks. Order on the way out (reverse of the defers):

1. `stopReload`, `stopTasks`, `stopPolicyWatch`, `stopGC` — things that call `Change`/write state.
2. `stopTailSQL`, metrics, ACME, insecure TLS, main HTTP, unix socket — each `srv.Shutdown(drain())`
   then `srv.Close()` (`serve.go:331-359`).
3. `stopExtraRecords`, `stopDERP` (cancels STUN, waits, then `DERPServer.Close()` which
   disconnects hijacked DERP clients — `serve.go:657-699`, `derp_server.go:85-87`).
4. `stopMapSessions` — refuses new map sessions, closes the batcher (which ends open streams),
   waits up to the drain for them to save last state, then closes the Noise tunnels
   (`serve.go:732-747`).
5. `closeChallenges` (removes pending ACME TXT records, bounded by the drain — `serve.go:588-594`),
   `closeOIDC` (`serve.go:626-630`), then **last** `closeState`: `VACUUM` (10 s cap,
   `serve.go:597`) then `state.Close()` (`serve.go:601-624`).

Signals: `serveSignals` (`serve.go:631-655`) ignores SIGHUP until `Serve` installs its own
handler, and cancels the context on the first SIGINT/SIGTERM (a second one hits Go's default and
kills the process). SIGQUIT keeps Go's default (stack dump).
`/ready` reports `ready`; `/health` is liveness (`router.go:77-78`).

Also of note: `hscontrol/app.go:52-58` installs `go-deadlock` when `HEADSCALE_DEBUG_DEADLOCK`
is set, and `serve.go:136-151` can start a `pkg/profile` CPU profile when
`HEADSCALE_DEBUG_PROFILING_ENABLED` is set; `HEADSCALE_DEBUG_DUMP_CONFIG` dumps the config and
continues (`serve.go:153-163`).

---

## 2. Control protocol (the hard part)

### 2.1 `/ts2021` Noise handshake

`hscontrol/noise.go:94-224` — `(*Headscale).NoiseUpgradeHandler`.

* The router registers **both** `GET` and `POST` on `/ts2021` because the browser/WASM client
  uses a WebSocket `GET` upgrade while native `tailscaled` uses an HTTP `POST` upgrade; the
  handler dispatches on the `Upgrade` header only (`router.go:68-74`, `noise.go:101-115`).
* Handshake is delegated wholesale to Tailscale:
  `controlhttpserver.AcceptHTTP(ctx, w, r, *h.noisePrivateKey, ns.earlyNoise)`
  (`noise.go:118-126`), importing `tailscale.com/control/controlhttp/controlhttpserver` and
  `tailscale.com/control/controlbase` (`noise.go:26-27`).
* **Early payload** (`noise.go:249-284`): the server writes a 9-byte header
  `"\xff\xff\xffTS"` + big-endian uint32 length, then JSON `tailcfg.EarlyNoise{NodeKeyChallenge}`.
  The magic is chosen so it cannot be mistaken for an HTTP/2 settings frame.
  `isSupportedVersion` rejects `capVer < capver.MinSupportedCapabilityVersion` **here**, before
  any key material is used (`noise.go:249-252`, `noise.go:286-288`).
* The accepted `*controlbase.Conn` is wrapped in a `trackedConn` and registered in
  `h.noiseTunnels`; if shutdown already closed the registry the conn is closed immediately
  (`noise.go:129-136`, `noise.go:1148-1241`).
* A **private `chi` router + `http.Server` per tunnel** is then served over
  `netutil.NewOneConnListener` (`noise.go:139-243`). `newNoiseHTTPServer` (`noise.go:231-243`)
  sets `ReadHeaderTimeout`/`ReadTimeout`/`IdleTimeout` = `types.HTTPTimeout` (30 s), leaves
  `WriteTimeout` unset (long polls), and enables **unencrypted HTTP/2** (`SetUnencryptedHTTP2(true)`).
* Middleware inside the tunnel (`noise.go:147-176`): `h.noiseTunnels.handler` (refuses new
  requests after shutdown, counts in-flight requests), a 1 MiB body limit
  (`noiseBodyLimit`, `noise.go:78`, `noise.go:152-159` — the handshake accepts *any* machine
  key, so every tunnel endpoint is unauthenticated), `go-chi/metrics`, `requestID`,
  `overrideRemoteAddr` (pins the outer request's resolved client IP across the hijack),
  request logger, recoverer.

### 2.2 `/machine/*` routes inside the tunnel

`hscontrol/noise.go:178-219`:

| Method | Path | Handler | Status |
|---|---|---|---|
| POST | `/machine/register` | `RegistrationHandler` (`noise.go:1006`) | implemented |
| POST | `/machine/map` | `PollNetMapHandler` (`noise.go:810`) | implemented |
| GET | `/machine/ssh/action/{src_node_id}/to/{dst_node_id}` | `SSHActionHandler` (`noise.go:442`) | implemented |
| GET | `/machine/whoami` | `NotImplementedHandler` | 501 |
| POST | `/machine/set-dns` | `SetDNSHandler` (`noise.go:897`) | implemented (ACME DNS-01 for `tailscale cert`) |
| PATCH | `/machine/set-device-attr` | `NotImplementedHandler` | 501 |
| POST | `/machine/audit-log` | `NotImplementedHandler` | 501 |
| POST | `/machine/id-token` | `NotImplementedHandler` | 501 |
| POST | `/machine/feature/query` | `NotImplementedHandler` | 501 |
| POST | `/machine/update-health` | `NotImplementedHandler` | 501 |
| (empty) | `/machine/webclient/*` | — | no routes |
| POST | `/machine/c2n` | `NotImplementedHandler` | 501 |
| POST | `/machine/c2n-response` | `C2NResponseHandler` (`noise.go:342`) | implemented |

Outside the tunnel, on the public router: `HEAD /machine/ping-response`
(`router.go:122`, `noise.go:394-419`) — the unguessable ping ID is the only authentication;
and `POST /verify` for DERP client admission (`router.go:94`, `handlers.go:171-214`).

### 2.3 Registration flow

`hscontrol/noise.go:1006-1117` → `hscontrol/auth.go:51-179` (`handleRegister`).

Order of operations in the handler (this ordering is load-bearing — the comments say so):

1. `rejectUnsupported` on `registerRequest.Version` **before** anything is written
   (`noise.go:1074-1077`; comment at `noise.go:1070-1073`).
2. Decode; if `Followup != ""`, strip the request down to only what a follow-up needs
   (`noise.go:1029-1042`).
3. Clamp `Hostinfo.RoutableIPs` to `types.MaxRoutableIPs` (4096) and drop
   `NetInfo.DERPLatency` (`noise.go:1044-1058`, `hscontrol/types/const.go:31-36`).
4. `types.ValidateHostinfo` before caching anything (`noise.go:1061-1064`).
5. `handleRegister`:
   * `types.ValidateExpiry(req.Expiry)` (`auth.go:54-60`).
   * **Logout is checked first**, before auth keys — a past expiry wins even if `Auth` is set
     (`auth.go:64-100`).
   * `Auth == nil` + known NodeKey → `machineKeyMismatch` guard, then either
     `nodeToRegisterResponse` (restart, zero expiry) or `handleLogout` (`auth.go:102-152`).
   * `Followup != ""` → `waitForFollowup` (`auth.go:155-161`, `auth.go:334-417`).
   * `isAuthKey(req)` → `handleRegisterWithAuthKey` (`auth.go:163-171`, `auth.go:495-556`).
   * else → `handleRegisterInteractive` (`auth.go:173-179`, `auth.go:558-592`).
6. The response is written as `application/json`, HTTP 200 even for permanent errors
   (controlclient surfaces `RegisterResponse.Error`); only `503` becomes a real status, with
   `Retry-After: 10` (`noise.go:1085-1113`).

**Pre-auth key path** (`auth.go:495-556`): `state.HandleNodeFromPreAuthKey` →
`hscontrol/state/state.go:4701-4917`. Registration per machine key is serialised by a
ref-counted per-machine-key lock (`state.go:401-433`) plus a 64-slot mutex array for
single-use keys (`state.go:387-389`). Error mapping is explicit: `state.ErrNodeKeyExpired` →
`NodeKeyExpired:true`; `gorm.ErrRecordNotFound` / `types.PAKError` → 401;
`state.ErrRequestedTagsInvalidOrNotPermitted` → 400 with the text shown to the user
(`auth.go:508-535`). Ephemeral nodes get an inactivity timer armed immediately
(`auth.go:501-504`).

**Interactive path** (`auth.go:558-592`): mint `types.AuthID` (`hskey-authreq-` + 24 hex,
38 chars — `hscontrol/types/common.go:41-46`), build a minimal
`types.RegistrationData` (`auth.go:461-492`), `state.SetAuthCacheEntry`, return
`RegisterResponse{AuthURL: authProvider.RegisterURL(authID)}`.

**Follow-up polling** (`auth.go:334-417`): the follow-up URL is authenticated *only* by the auth
ID, so it fails closed unless the Noise session's machine key equals the one that opened the
registration (`auth.go:352-366`). It prefers a completed registration over a context expiry
(a plain `select` would randomly discard a success — `auth.go:368-387`), supports being
*superseded* by a newer follow-up via `AuthRequest.Park()` (`auth.go:380-385`,
`types/common.go:194-196`), and re-issues a fresh auth ID if the verdict is gone
(`auth.go:396-416`, `auth.go:419-446`).

**Web auth provider** (`handlers.go:344-441`): `/register/{auth_id}` and `/auth/{auth_id}` render
an HTML page telling the operator to run `headscale auth register <id> USERNAME` or
`headscale auth approve <id>`.

**Auth cache** (`state.go:287-298`, `state.go:669-695`): a `hashicorp/golang-lru/v2/expirable.LRU`
with `register_cache_max_entries` (default 1024) + a 64-entry reserve for SSH checks; eviction
records `ErrRegistrationExpired` on the request. `types.AuthRequest`
(`types/common.go:151-197`) holds an owned serialized registration payload capped at 64 KiB
(`types/registration.go:14`, `types/common.go:222-241`) plus a `done` channel, a 1-slot `claim`
channel, an `expiry atomic.Pointer[AuthVerdict]`, and a `waiter` channel for supersession.

### 2.4 SSH check mode (Tailscale SSH)

`hscontrol/noise.go:442-808`. This is a stateful, blocking, cross-request protocol:

* The **destination** node's Noise session must own `dst_node_id` — otherwise anyone with a
  throwaway machine key could pollute `lastSSHAuth` for arbitrary pairs (`noise.go:480-517`).
* Check parameters come from **the server's policy**, never from URL params
  (`noise.go:553-559`, `state.SSHCheckParams` at `state.go:2597`).
* Four cases (`noise.go:566-579`): no check rule → 200 `Reject` (not an HTTP error — tailssh
  retries errors for 30 min); auto-approve within `checkPeriod`; hold-and-delegate with an auth
  session bound to `(src,dst)`; follow-up waiting on the verdict.
* The follow-up blocks on `auth.WaitForAuth()`, `auth.Park()` (supersession) or `ctx.Done()`
  (`noise.go:722-748`), and a verdict is **consumed once** — a replay re-decides
  (`noise.go:750-760`).
* OIDC drives the user-facing half: `/register/confirm/{auth_id}` GET+POST
  (`router.go:86-87`, `hscontrol/oidc.go:881`, `oidc.go:988`).

### 2.5 The long-lived map stream

`hscontrol/noise.go:810-895` → `hscontrol/poll.go`.

`PollNetMapHandler` (`noise.go:810-895`):
1. Decode `tailcfg.MapRequest`; `rejectUnsupported` (`noise.go:822`).
2. `getAndValidateNode` — NodeKey lookup **and** machine-key equality; a 404 here is read by
   clients ≥1.106 as *removal from the tailnet*, so a node that still exists must never get one
   (`noise.go:826-840`, `noise.go:1119-1136`).
3. Keep preferred endpoints first, cap at `types.MaxEndpoints` (256), reject IPv6-zoned endpoints
   (`noise.go:842-852`).
4. Clamp `RoutableIPs`, drop `DERPLatency`, `types.ValidateHostinfo`, clone `Hostinfo`, nil
   `DebugFlags` (`noise.go:854-879`).
5. `recordLastControlAddress` (`noise.go:882`, `noise.go:1139-1150`, `state.go:127-150`).
6. `newMapSession(...)`; `Stream == false` → `serve()`, else `serveLongPoll()`
   (`noise.go:884-893`).

`mapSession` (`poll.go:42-63`): `ch chan *tailcfg.MapResponse` sized
`tuning.node_mapsession_buffered_chan_size` (default 30), a `cancelCh` + `cancelChClosed
atomic.Bool`, a `writing atomic.Bool`, a jittered keepalive ticker
(`keepAliveInterval = 50s` + 0–9 s jitter, `poll.go:27`, `poll.go:66-68`).

`serve()` (`poll.go:141-168`) — the **lite/endpoint update** path (`!Stream && OmitPeers`):
`UpdateNodeFromMapRequest`, `Change`, and a bare `200`.

`serveLongPoll()` (`poll.go:173-397`) — the real stream:

1. `h.clientStreams.add()` (refuses after shutdown) with a deferred `done()`
   (`poll.go:176-182`).
2. A deferred cleanup that: `stopFromBatcher()`, `mapBatcher.RemoveNode`, optionally waits up to
   **15 s** for a reconnect (so mobile flapping does not move HA primaries), then
   `state.Disconnect(id, connectGen)` and `Change(...)` (`poll.go:190-266`).
3. `UpdateNodeFromMapRequest` **before** `state.Connect` — routes must be in the NodeStore before
   primary-route election reads `SubnetRoutes` (`poll.go:277-296`).
4. `state.Connect(id)` returns `(changes, epoch)`; the epoch is the "Connect ran" sentinel for
   the cleanup (`poll.go:299-303`, `state.go:1564-1623`). Ephemeral GC is cancelled only after
   Connect succeeds (`poll.go:305-309`).
5. `mapBatcher.AddNode(id, ch, capVer, stopFromBatcher)` — a blocking 5 s initial-map send
   (`poll.go:321-334`).
6. The loop (`poll.go:355-396`) selects on `cancelCh`, `ctx.Done()`, `m.ch`, and the keepalive
   ticker.

`writeMap` / `writeMapResponse` (`poll.go:400-459`): JSON-marshal, optionally
**zstd-frame** via `tailscale.com/util/zstdframe.AppendEncode(..., zstdframe.FastestCompression)`
when `MapRequest.Compress == util.ZstdCompression` (clients request it unconditionally), then a
**4-byte little-endian length prefix** (`reservedResponseHeaderSize = 4`, `handlers.go:20`) and a
flush. `stopFromBatcher` (`poll.go:103-127`) additionally sets a response write deadline
(`stopWriteGrace = 5s`) because a channel close cannot interrupt a write blocked on HTTP/2 flow
control.

Shutdown bookkeeping: `sessions` (`poll.go:468-510`) counts open streams and refuses new ones;
`tunnels` (`noise.go:1151-1241`) tracks hijacked conns plus in-flight requests and closes them.

### 2.6 MapResponse / patch / delta streaming

Three layers.

**Layer 1 — `change.Change`** (`hscontrol/types/change/change.go:19-58`): a compact description
of what must land in a `MapResponse` — content flags (`IncludeSelf`, `IncludeDERPMap`,
`IncludeDNS`, `IncludeDomain`, `IncludePolicy`, `SendAllPeers`,
`RequiresRuntimePeerComputation`), `TargetNode`/`OriginNode`, `PeersChanged`, `PeersRemoved`,
`PeerPatches []*tailcfg.PeerChange`, `DeletedNodes`, and `PingRequest`.
Algebra: `Merge` (`change.go:74-131`, panics on merging two different `TargetNode`s),
`IsEmpty`/`IsSelfOnly`/`IsFull`/`Type` (`change.go:133-203`), `CollapseToFull`
(`change.go:246-263`, keeps only targeted pings), `SplitTargetedAndBroadcast` (`change.go:266`),
`DedupePolicyChanges` (`change.go:298`), and `CoalescePeerDeltas` (`change.go:355-411`) which
hoists deletions and folds adjacent peer-delta runs into one change. Constructors include
`FullUpdate`, `FullSelf`, `SelfUpdate`, `PolicyChange`, `PolicyAndPeers`, `NodeOnline`,
`NodeOffline`, `KeyExpiry`, `NodeAdded`, `NodeRemoved` (returns one targeted teardown change plus
one per peer — `change.go:577-600`), `NodeKeyRotated` (minimal `PeerChange` — `change.go:624-663`),
`EndpointOrDERPUpdate`, `UserAdded`/`UserRemoved` (both full), `PingNode`, `ExtraRecords`.

**Layer 2 — `mapper.Batcher`** (`hscontrol/mapper/batcher.go`, 973 LOC):
* `nodes *xsync.Map[types.NodeID, *multiChannelNodeConn]`; `workCh chan work` sized
  `workers*200`; `tick = tuning.batch_change_delay` (default **800 ms**); a `done` channel and
  `sync.Once`; `wg` for the dispatcher + workers (`batcher.go:49-61`, `batcher.go:277-303`).
* `AddWork` drops empty changes and counts them (`batcher.go:519-531`).
* `addToBatch` (`batcher.go:736-808`): tears down `DeletedNodes` entries from `b.nodes`
  (issue #2924/#3410), then either collapses every node's pending to a full update when any
  change `IsFull`, or splits into targeted vs broadcast and appends.
* `processBatchedChanges` (`batcher.go:810-843`) runs on each tick: skips nodes with a bundle
  already `inFlight`, drains pending, coalesces/dedupes, and queues **one** `work` item per node
  so per-node ordering is preserved.
* `worker` (`batcher.go:600-734`) handles two shapes: a synchronous `resultCh` path used by
  `AddNode` for the initial map, and an async bundle path that holds `nc.workMu`, retries on
  `errNoReadyConnections`/`errConnectionBackpressure` by `prependPending`, and clears
  `inFlight`.
* `AddNode` (`batcher.go:306-481`) is the delicate one: register the connection with
  `pendingInitial=true`, `xsync.Map.Compute` to add atomically, generate the initial full map
  through the worker pool, blocking-send it with a 5 s timeout, then record `lastSentPeers`,
  `lastSelf`, `lastSSHPolicy`, `trackedInitialMaps`, `markConnected()` and finally clear
  `pendingInitial` — with special handling for a concurrent second stream.
* `cleanupOfflineNodes` (`batcher.go:845-895`) evicts entries offline > 15 min via
  `xsync.Map.Compute` to avoid a TOCTOU race with reconnect.
* `generateMapResponse` (`batcher.go:84-176`) picks `policyChangeResponse` /
  `selfMapResponse` / `buildFromChange`, computes peer removals via `computePeerDiff`, drops
  responses that carry nothing but `ControlTime` (`emptyMapResponse`, `batcher.go:178-188` —
  reflection-based, allocation-free, hot path), and returns removals **in their own leading
  frame** (`withRemovals`, `batcher.go:194-206`) because clients before v1.104 only report
  `PeersRemoved` from delta-applied responses.

**Layer 3 — `multiChannelNodeConn`** (`hscontrol/mapper/node_conn.go`, 735 LOC):
* Up to `maxConcurrentMapSessionsPerNode = 4` overlapping sessions per node; the oldest is
  stopped and replaced (`node_conn.go:26`, `node_conn.go:238-263`).
* Per-connection `lastSelf` / `lastSSHPolicy` pointers; `withSelfDelta` / `withSSHPolicyDelta`
  (`node_conn.go:93-118`) strip an unchanged `Node`/`SSHPolicy` because either forces a full
  client netmap rebuild.
* Pending backlog with amortised folding: `minPendingFold = 64`, `pendingFoldAt = 2×last`,
  `maxPendingSize = 256` then collapse-to-full (`node_conn.go:22-58`, `node_conn.go:360-397`).
* `send` (`node_conn.go:467-610`) snapshots connections under RLock, refuses if any connection
  is still `pendingInitial` (`errNoReadyConnections`), sends unlocked, tracks
  `sendBlocked` nanoseconds, and only write-locks to evict failures. A newest-accepted stream
  supersedes blocked siblings.
* `connectionEntry.send` (`node_conn.go:612-665`) waits `connectionSendWait = 50 ms` for channel
  room; a connection that makes no progress for `connectionStallTimeout = 5 s` is evicted as
  stale.
* `lastSentPeers` + `partialPeers` xsync maps drive `computePeerDiff`
  (`node_conn.go:709-733`) and `updateSentPeers` (`node_conn.go:679-707`).

**Builders** (`hscontrol/mapper/mapper.go`, `builder.go`):
`fullMapResponse` (`mapper.go:259-278`), `selfMapResponse` (`mapper.go:281-306` — sets
`Peers = nil` so the client does not read it as a new peer list),
`policyChangeResponse` (`mapper.go:317-341` — `PeersChanged` + filters + SSH policy + self,
deliberately **no** `DNSConfig`), `buildFromChange` (`mapper.go:343-433`).
`MapResponseBuilder` (`builder.go:21-27`, `builder.go:41-53`) is a fluent builder with
`WithSelfNode` (`builder.go:84-130`, which applies `taggedSelfUserID`, `PrimaryRoutes`,
`MachineAuthorized=true`, `Expired=false`, zeroes `Cap/Online/LastSeen`, and wraps `Hostinfo` in
`types.SelfHostinfo`), `WithDERPMap`, `WithDomain`, `WithCollectServicesDisabled`,
`WithDebugConfig`, `WithSSHPolicy` (fails closed to an empty policy — `builder.go:166-189`),
`WithDNSConfig`, `WithUserProfiles`, `WithPacketFilters` (`map[string][]FilterRule{"base": …}`),
`WithPeers`/`WithPeerChanges`/`buildTailPeers` (`builder.go:293-388`: per-peer
`RoutesForPeer`, `PeerCapMap`, `PeerHostinfo`, `disable-ipv4` address stripping, expired-peer
endpoint stripping, sorted by `Node.ID`, and one bad peer is dropped with a fix hint rather than
blanking the map), `WithPingRequest`, `WithPeerChangedPatch`, `WithPeersRemoved`, `Build`.
`generateDNSConfig` (`mapper.go:104-152`) applies NextDNS profile/metadata and
`ExitNodeFilteredSet`. `filterVisiblePeerPatches` (`mapper.go:435-460`) drops patches for peers
the recipient cannot see. `splitRepeatedMagicsockPatches` (`mapper.go:462-489`) works around
tailscale/tailscale#16271.

Debug: `HEADSCALE_DEBUG_DUMP_MAPRESPONSE_PATH` writes every built response as JSON under
`<path>/<nodeID>/<ts>-<type>.json` (`mapper.go:33`, `mapper.go:512-543`) and
`/debug/mapresponses` reads them back (`mapper.go:545-608`).

### 2.7 Key types

* `tailscale.com/types/key`: `key.MachinePrivate`/`MachinePublic` (Noise identity and the
  machine key), `key.NodePrivate`/`NodePublic` (DERP server key and the node key),
  `key.DiscoPublic`, `key.ChallengePrivate`/`Public` (the early-payload challenge).
* `tailscale.com/tailcfg`: `MapRequest`, `MapResponse`, `Node`, `PeerChange`, `FilterRule`,
  `CapGrant`, `NodeCapMap`, `PeerCapMap`, `SSHPolicy`/`SSHRule`/`SSHAction`, `RegisterRequest`,
  `RegisterResponse`, `EarlyNoise`, `OverTLSPublicKeyResponse`, `DERPMap`/`DERPRegion`/`DERPNode`,
  `Hostinfo`, `NetInfo`, `PingRequest`, `SetDNSRequest`/`SetDNSResponse`,
  `DERPAdmitClientRequest`/`Response`, `CapabilityVersion`, `NodeID`, `UserID`, `StableNodeID`.
* Headscale's own: `types.NodeID`, `types.Node`/`types.NodeView` (`hscontrol/types/node.go:135-…`,
  generated immutable views in `types/types_view.go`), `types.User`/`UserView`
  (`types/users.go`), `types.AuthID`/`AuthRequest`/`RegistrationData`/`AuthVerdict`
  (`types/common.go`, `types/registration.go`), `types.Credential` (`types/credential.go`),
  `types.PreAuthKey` (`types/preauth_key.go`), `types.OAuthClient`/`OAuthAccessToken`
  (`types/oauth.go`), `change.Change`.
* `types.NodeView.TailNode` (`types/node.go:1487-…`) is the single place a `types.Node` becomes a
  `tailcfg.Node`: FQDN, `ValidateExpiry`, `disable-ipv4`, `AllowedIPs` = own addresses + sorted
  routes, `PrimaryRoutes` (non-exit only), baseline caps (`nodecap.SSH`, `SSHEnvironmentVariables`,
  `Admin` for untagged, `FileSharing`, `HTTPS`, `DefaultAutoUpdate`) overlaid with policy caps.

### 2.8 Capability version handling

`hscontrol/capver/capver.go` + `capver_generated.go` (generated by `tools/capver`):
* `tailscaleToCapVer` / `capVerToTailscaleVer` maps, v1.24 (32) … v1.106 (152).
* `MinSupportedCapabilityVersion = 123` (Tailscale **v1.86**) — the floor enforced at
  `/key` (`handlers.go:250-262`, issue #3380), in `earlyNoise` (`noise.go:249-252`) and in
  `rejectUnsupported` for `MapRequest`/`RegisterRequest`/`SetDNSRequest`.
* `FirstPeerMutationOnly(v)` — `116 < v < 133` (v1.86…v1.94), the tailscale/tailscale#16271
  workaround (`capver.go:25-33`).
* `fullNetmapRemovalsCapVer = 148` (v1.104) — the tailscale/tailscale#15660 workaround.
* `CanOldCodeBeCleanedUp()` **panics at startup** if the floor has crossed either threshold
  (`capver.go:41-52`, called from `serve.go:136`).
* `TailscaleVersion`, `CapabilityVersion` (accepts `v1.90.1` and `v1.90`),
  `TailscaleLatestMajorMinor` (`capver.go:55-105`).

### 2.9 Exact `tailscale.com` packages per step

| Step | Package |
|---|---|
| Noise handshake + early payload | `control/controlhttp/controlhttpserver`, `control/controlbase` (`noise.go:26-27`) |
| One-conn listener for the tunnel | `net/netutil` (`noise.go:28`) |
| Wire types | `tailcfg` (165 non-test import sites) |
| Key types | `types/key` (59 sites) |
| Map compression | `util/zstdframe` (`poll.go:23`) |
| Immutable views | `types/views` (30 sites) |
| Address ranges | `net/tsaddr` (27 sites) |
| Capability names | `tailcfg/nodecap`, `tailcfg/peercap`, `cap/relay`, `cap/relay-target`, `cap/drive`, `cap/drive-sharer`, `cap/secrets`, `cap/tailsql` |
| DNS resolver type | `types/dnstype` |
| DERP relay | `derp`, `derp/derpserver`, `net/wsconn` (`derp_server.go:22-26`) |
| STUN | `net/stunserver`, `net/stun` |
| Debug access gate | `tsweb` (`debug.go:21`) |
| Env knobs | `envknob` (7 sites) |
| Embedded node | `tsnet`, `client/local`, `ipn`, `ipn/store`, `net/netx`, `net/memnet`, `util/backoff`, `types/logger` (`embedded.go:17-24`) |
| Deep hashing for policy caches | `util/deephash` (`policy/v2/policy.go:28`) |
| Version compare | `util/cmpver`, `util/set`, `util/mak`, `util/multierr`, `util/rands`, `util/truncate`, `util/dnsname`, `util/slicesx` |

---

## 3. Embedded DERP + STUN

### 3.1 What is served

`hscontrol/derp/server/derp_server.go` (431 LOC) wraps `tailscale.com/derp/derpserver`:

* `NewDERPServer` (`derp_server.go:62-83`) calls `derpserver.New(key.NodePrivate, logf)`; with
  `derp.server.verify_clients` it sets `SetVerifyClientURL("headscale-derp-verify://verify")` and
  `SetVerifyClientURLFailOpen(false)`.
* `/derp` (`derp_server.go:179-212`) requires `Upgrade: websocket` or `Upgrade: derp`, else
  `426 Upgrade Required`. With `Sec-Websocket-Protocol: derp` it goes to `serveWebsocket`
  (`derp_server.go:214-255`, `github.com/coder/websocket`, compression disabled because DERP
  carries incompressible WireGuard frames, subprotocol must be `derp`), otherwise `servePlain`
  (`derp_server.go:257-311`) which hijacks and writes a `101 Switching Protocols` with
  `Derp-Version` and `Derp-Public-Key` unless `Derp-Fast-Start: 1` is present.
* `/derp/probe` and `/derp/latency-check` → `DERPProbeHandler` (`derp_server.go:313-341`):
  `HEAD`/`GET` → 200 with `Access-Control-Allow-Origin: *` (for js/wasm clients that cannot do
  UDP STUN).
* `/bootstrap-dns` → `DERPBootstrapDNSHandler` (`derp_server.go:343-387`): resolves every DERP
  node hostname in the *current* map and returns `{hostname: [ips]}`; called per request so map
  updates are served.
* **STUN** — `ListenSTUN` (`derp_server.go:389-403`) uses `tailscale.com/net/stunserver` on
  `derp.server.stun_listen_addr` (UDP). It is a separate listener started from `Serve`
  (`serve.go:657-699`); it is fatal for `derp.server.enabled` to be true with an empty STUN addr
  (`app.go:35`, `serve.go:663-665`).
* `Close` (`derp_server.go:85-87`) disconnects all DERP clients — their connections are hijacked
  and out of the HTTP servers' reach.

### 3.2 Client verification

`hscontrol/app.go:358-380` — `registerDERPVerify` stores the handler in an
`atomic.Pointer` and registers a **process-wide** `http.DefaultTransport` protocol scheme
(`headscale-derp-verify`) backed by `NewDERPVerifyTransport` (`derp_server.go:405-431`). The
handler is `(*Headscale).handleVerifyRequest` (`handlers.go:171-194`), which decodes
`tailcfg.DERPAdmitClientRequest`, looks the node up by **NodeKey** (index, not a scan), and
answers `DERPAdmitClientResponse{Allow: ok && nv.Valid()}` — expiry, tags and ephemerality do
*not* gate admission (`handlers.go:196-214`). `/verify` on the public router caps the body at
4 KiB (`handlers.go:157-159`, `handlers.go:206`). There is an explicit `shortcut:` comment that
with several servers in one process the newest server answers every embedded DERP server's
verify (`app.go:359-362`).

### 3.3 How the DERP map is built

`hscontrol/derp/derp.go` (390 LOC):

* `ValidateRegion` (`derp.go:45-76`) — region ID must equal its key, must have ≥1 node, no null
  node, each node's `RegionID` must match. Applied to **every** source (`derp.go:78-88`).
* Sources: `cfg.DERPMap` (Go-only), `derp.urls` (fetched with a `types.HTTPTimeout` budget;
  non-200 is an error because an error page can be JSON decoding to an empty map —
  `derp.go:141-175`), and `derp.paths` (opened `O_NONBLOCK` and checked `IsRegular()` so a pipe
  or device cannot block the read — `derp.go:95-121`; format by extension via
  `util.UnmarshalByExtStrict`, unknown keys rejected).
* `mergeDERPMaps` (`derp.go:192-232`) — later sources win; each region is **cloned** to avoid
  aliasing a previously served map; a `null` region deletes an earlier one; `HomeParams.RegionScore`
  is merged and then pruned of non-positive / NaN / Inf values (they would break JSON encoding of
  every MapResponse).
* `ApplyPolicy` (`derp.go:239-264`) — SaaS semantics for a policy `derpMap`:
  `OmitDefaultRegions` drops all base regions, a null region removes one, others are added, the
  policy's `HomeParams` are dropped and base's kept. Applied on every policy change
  (`state.go:727-750`).
* `GetDERPMap` (`derp.go:271-331`) — a failing source is skipped (a `derp.urls` server is often a
  third party's), errors are joined, and unread sources after `ctx` ends join `context.Cause`.
* `shuffleDERPMap` (`derp.go:334-369`) — deterministic per-tailnet node order seeded by
  `cfg.DERPShuffleSeed()` (`types/config.go:1005-1020`: `dns.base_domain`, else the `server_url`
  host), CRC64-ISO of the seed, cached in a mutex-guarded package var. Clients close their home
  relay when node order changes, so a no-op refresh must not reorder anything.
* Startup: `loadInitialDERPMap` (`tasks.go:257-277`) — merges sources, adds the embedded region,
  `state.SetDERPMap`, and is **fatal only if zero regions remain**
  (`errEmptyInitialDERPMap`, `app.go:43-45`).
* Periodic refresh: `refreshDERPMap` (`tasks.go:222-255`) every `derp.update_frequency`
  (default 3 h, `config/default.go:38-40`) with `cenkalti/backoff/v5` exponential retry, then
  `state.SetDERPMap` + `change.DERPMap()`.
* Embedded region: `addEmbeddedRegion` (`tasks.go:280-295`) +
  `DERPServer.GenerateRegion` (`derp_server.go:89-177`) — derives host/port from `server_url`
  (443/80 defaults), STUN port from `derp.server.stun_listen_addr`, and honours
  `HEADSCALE_DEBUG_DERP_USE_IP` and `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR` (which forces
  `InsecureForTests: true` and rejects port 0 — `derp_server.go:117-131`).

### 3.4 External Go packages

`tailscale.com/derp`, `tailscale.com/derp/derpserver`, `tailscale.com/net/stunserver`,
`tailscale.com/net/wsconn`, `tailscale.com/envknob`, `tailscale.com/tailcfg`,
`tailscale.com/types/key`, `github.com/coder/websocket`. `tailscale.com/derp/derphttp` and
`tailscale.com/net/stun` appear only in tests.

A Rust port needs a DERP relay implementation (frame protocol, client verification, mesh) and a
STUN server; neither is trivial, and the DERP wire protocol is versioned
(`derp.ProtocolVersion` in the 101 response).

---

## 4. HTTP API surface

### 4.1 The three APIs

`hscontrol/router.go:146-177` builds all three once per server, in this order, and both the TCP
router and the unix socket serve the same instances:

| API | Package | Mount | Auth | CORS |
|---|---|---|---|---|
| legacy **v1** | `hscontrol/api/v1` (3,040 LOC) | `/api/v1/*` | bearer API key; socket bypasses | **none** |
| **v2** (Tailscale-compatible) | `hscontrol/api/v2` (2,985 LOC) | `/api/v2/*` | HTTP Basic (key as username) or Bearer; API key = all-access, OAuth access token = scope-checked | yes |
| **v0** (Headscale's own) | `hscontrol/api/headscale/v0` (7,083 LOC) | `/api/headscale/v0` and `/api/headscale/v0/*` | Bearer API key or OAuth access token, with per-operation declared access | yes |

Huma config details: v1 (`api/v1/api.go:56-124`) — OpenAPI at `/api/v1/openapi`, docs at
`/api/v1/docs`, `$schema` suppressed, **every operation marked `Deprecated: true`** with
`x-deprecated-reason`, errors transformed into the 0.29 gRPC-gateway `Status` body
(`api/v1/errors.go:108-118`), plus `queryMiddleware`/`bodyMiddleware` that reproduce
grpc-gateway/protojson parsing rules (`api/v1/api.go:247-300`, `api/v1/api.go:400-…`).
v2 (`api/v2/api.go:66-96`) — OpenAPI at `/api/v2/openapi`, errors transformed into the Tailscale
`{message,data,status}` shape (`api/v2/errors.go:20-70`), accepts `application/hujson` bodies.
v0 (`api/headscale/v0/api.go:75-104`) — OpenAPI at `/api/headscale/v0/openapi`, docs at
`/api/headscale/v0/docs`, `RejectUnknownQueryParameters`, a `problemTransformer`, a HuJSON body
format, and `VersionHeaders` on every answer (`api.go:191-217`).

### 4.2 v0 routes (current, `/api/headscale/v0`)

All registered through a bespoke `register[I,O]` (`api/headscale/v0/api.go:349-406`) which
**panics if an operation declares no access** — an undeclared operation is refused for every
caller including the socket (`api/headscale/v0/auth.go:116-130`).

| Method | Path | OperationID | File:line |
|---|---|---|---|
| GET | `/version` | `getVersion` (public) | `server.go:113` |
| GET | `/me` | `getMe` (any credential) | `server.go:123` |
| GET | `/health` | `getHealth` (any credential) | `server.go:138` |
| GET | `/config` | `getConfig` (`scope.All`) | `server.go:176` |
| GET | `/users` | `listUsers` | `users.go:174` |
| GET | `/users/{id}` | `getUser` | `users.go:220` |
| POST | `/users` | `createUser` | `users.go:242` |
| PATCH | `/users/{id}` | `updateUser` | `users.go:278` |
| DELETE | `/users/{id}` | `deleteUser` | `users.go:325` |
| GET | `/nodes` | `listNodes` | `nodes.go:257` |
| GET | `/nodes/{id}` | `getNode` | `nodes.go:325` |
| PATCH | `/nodes/{id}` | `updateNode` | `nodes.go:347` |
| DELETE | `/nodes/{id}` | `deleteNode` | `nodes.go:418` |
| POST | `/nodes/{id}/expire` | `expireNode` | `nodes.go:444` |
| POST | `/nodes/{id}/update-client` | `updateNodeClient` | `nodes.go:471` |
| PUT | `/nodes/{id}/tags` | `setNodeTags` | `nodes.go:503` |
| PUT | `/nodes/{id}/routes` | `setNodeRoutes` | `nodes.go:598` |
| GET | `/tags` | `listTags` | `tags.go:36` |
| GET | `/auth-keys` | `listAuthKeys` | `authkeys.go:185` |
| GET | `/auth-keys/{id}` | `getAuthKey` | `authkeys.go:232` |
| POST | `/auth-keys` | `createAuthKey` | `authkeys.go:265` |
| DELETE | `/auth-keys/{id}` | `deleteAuthKey` | `authkeys.go:286` |
| GET | `/api-keys` | `listAPIKeys` | `apikeys.go:150` |
| GET | `/api-keys/{id}` | `getAPIKey` | `apikeys.go:197` |
| POST | `/api-keys` | `createAPIKey` | `apikeys.go:224` |
| DELETE | `/api-keys/{id}` | `deleteAPIKey` | `apikeys.go:275` |
| GET | `/oauth-clients` | `listOAuthClients` | `oauthclients.go:201` |
| GET | `/oauth-clients/{id}` | `getOAuthClient` | `oauthclients.go:237` |
| POST | `/oauth-clients` | `createOAuthClient` | `oauthclients.go:260` |
| DELETE | `/oauth-clients/{id}` | `deleteOAuthClient` | `oauthclients.go:279` |
| GET | `/auth-requests/{id}` | `getAuthRequest` | `authrequests.go:225` |
| POST | `/auth-requests/{id}/register` | `registerAuthRequest` | `authrequests.go:243` |
| POST | `/auth-requests/{id}/approve` | `approveAuthRequest` | `authrequests.go:314-358` |
| POST | `/auth-requests/{id}/reject` | `rejectAuthRequest` | `authrequests.go:314-358` |
| POST | `/debug/nodes` | `createDebugNode` | `authrequests.go:364` |
| GET | `/policy` | `getPolicy` | `policy.go:124` |
| PUT | `/policy` | `setPolicy` | `policy.go:135` |
| POST | `/policy/reload` | `reloadPolicy` | `policy.go:251` |

v0 specifics worth porting:
* Errors are RFC 9457 `Problem`s with a stable `Code` (`problem.go:24-58`, 32 codes from
  `unauthorized` to `internal`); every operation names the codes it can answer and a code the
  document does not list cannot leave (`api.go:329-345`).
* `access` (`api.go:222-311`): `public` / `anyCredential` / `needs(scopes...)`, plus
  `withTokenRules(...)` and `withParamScopes(param, scopes...)` (a boolean query parameter adds
  scopes when true). Seven token rules (`auth.go:187-195`) refuse OAuth tokens things their
  scopes would otherwise allow.
* `If-Match`/ETag preconditions, `application/merge-patch+json` PATCH bodies, `Optional` fields
  for clearable values (`optional.go`), signed HMAC page tokens with a per-process key
  (`page.go:41-58`), `strictQuery` rejecting unknown/duplicated query params
  (`api.go:118`, `query.go`), `requestChecks`, and a `hujsonNotAnswered` wrapper so HuJSON is a
  request format only (`api.go:135-155`).

### 4.3 v1 routes (deprecated, removed in 0.33)

`DeprecationHeaders` (`api/v1/api.go:136-163`) sets `Deprecation: @<unix>` and a
`Link: …; rel="deprecation"` on every answer under `/api/v1` (including 404s and redirects),
and `warnOnce()` logs the first v1 call after startup (`api.go:165-179`). It is mounted
outermost on the router (`router.go:66`) and around the socket mux (`router.go:196-203`).

| Method | Path | OperationID | File:line |
|---|---|---|---|
| GET | `/api/v1/health` | `health` | `health.go:28` |
| POST | `/api/v1/apikey` | `createApiKey` | `apikeys.go:83` |
| POST | `/api/v1/apikey/expire` | `expireApiKey` | `apikeys.go:103` |
| GET | `/api/v1/apikey` | `listApiKeys` | `apikeys.go:124` |
| DELETE | `/api/v1/apikey/{prefix}` | `deleteApiKey` | `apikeys.go:152` |
| POST | `/api/v1/auth/register` | `authRegister` | `auth.go:68` |
| POST | `/api/v1/auth/approve` | `authApprove` | `auth.go:108` |
| POST | `/api/v1/auth/reject` | `authReject` | `auth.go:124` |
| GET | `/api/v1/node/{nodeId}` | `getNode` | `nodes.go:326` |
| GET | `/api/v1/node` | `listNodes` | `nodes.go:350` |
| DELETE | `/api/v1/node/{nodeId}` | `deleteNode` | `nodes.go:399` |
| POST | `/api/v1/node/{nodeId}/expire` | `expireNode` | `nodes.go:427` |
| POST | `/api/v1/node/{nodeId}/rename/{newName}` | `renameNode` | `nodes.go:506` |
| POST | `/api/v1/node/{nodeId}/tags` | `setTags` | `nodes.go:532` |
| POST | `/api/v1/node/{nodeId}/approve_routes` | `setApprovedRoutes` | `nodes.go:580` |
| POST | `/api/v1/node/register` | `registerNode` | `nodes.go:635` |
| POST | `/api/v1/node/backfillips` | `backfillNodeIPs` | `nodes.go:675` |
| POST | `/api/v1/debug/node` | `debugCreateNode` | `nodes.go:704` |
| GET | `/api/v1/policy` | `getPolicy` | `policy.go:60` |
| PUT | `/api/v1/policy` | `setPolicy` | `policy.go:108` |
| POST | `/api/v1/policy/check` | `checkPolicy` | `policy.go:137` |
| POST | `/api/v1/preauthkey` | `createPreAuthKey` | `preauthkeys.go:89` |
| POST | `/api/v1/preauthkey/expire` | `expirePreAuthKey` | `preauthkeys.go:139` |
| DELETE | `/api/v1/preauthkey` | `deletePreAuthKey` | `preauthkeys.go:161` |
| GET | `/api/v1/preauthkey` | `listPreAuthKeys` | `preauthkeys.go:184` |
| POST | `/api/v1/user` | `createUser` | `users.go:69` |
| POST | `/api/v1/user/{oldId}/rename/{newName}` | `renameUser` | `users.go:105` |
| DELETE | `/api/v1/user/{id}` | `deleteUser` | `users.go:137` |
| GET | `/api/v1/user` | `listUsers` | `users.go:165` |

### 4.4 v2 routes (Tailscale-compatible, `/api/v2`)

| Method | Path | OperationID | Scope | File:line |
|---|---|---|---|---|
| GET | `/api/v2/tailnet/{tailnet}/acl` | `getACL` | `policy_file:read` | `acl.go:77` |
| POST | `/api/v2/tailnet/{tailnet}/acl` | `setACL` | `policy_file` | `acl.go:99` |
| POST | `/api/v2/tailnet/{tailnet}/acl/validate` | `validateACL` | `policy_file` | `acl.go:184` |
| GET | `/api/v2/device/{id}` | `getDevice` | devices | `devices.go:210` |
| GET | `/api/v2/device/{id}/attributes` | `getDevicePostureAttributes` | posture | `devices.go:227` |
| GET | `/api/v2/tailnet/{tailnet}/devices` | `listDevices` | devices | `devices.go:244` |
| DELETE | `/api/v2/device/{id}` | `deleteDevice` | `devices:core` | `devices.go:276` |
| POST | `/api/v2/device/{id}/authorized` | `authorizeDevice` | `devices:core` | `devices.go:301` |
| POST | `/api/v2/device/{id}/name` | `setDeviceName` | `devices:core` | `devices.go:329` |
| POST | `/api/v2/device/{id}/tags` | `setDeviceTags` | `devices:core` | `devices.go:355` |
| POST | `/api/v2/device/{id}/expire` | `expireDevice` | `devices:core` | `devices.go:450` |
| POST | `/api/v2/device/{id}/key` | `setDeviceKey` | `devices:core` | `devices.go:477` |
| POST | `/api/v2/device/{id}/routes` | `setDeviceRoutes` | `devices:routes` | `devices.go:503` |
| GET | `/api/v2/device/{id}/routes` | `getDeviceRoutes` | `devices:routes:read` | `devices.go:534` |
| POST | `/api/v2/device/{id}/update-client` | `updateDeviceClient` | `devices:core` | `devices.go:555` |
| GET | `/api/v2/device/{id}/update-status` | `getDeviceUpdateStatus` | `devices:core:read` | `devices.go:595` |
| POST | `/api/v2/tailnet/{tailnet}/keys` | `createKey` | multiplexed | `keys.go:140` |
| GET | `/api/v2/tailnet/{tailnet}/keys` | `listKeys` | multiplexed | `keys.go:174` |
| GET | `/api/v2/tailnet/{tailnet}/keys/{keyId}` | `getKey` | multiplexed | `keys.go:191` |
| DELETE | `/api/v2/tailnet/{tailnet}/keys/{keyId}` | `deleteKey` | multiplexed | `keys.go:235` |
| GET | `/api/v2/tailnet/{tailnet}/settings` | `getTailnetSettings` | `feature_settings:read` | `settings.go:62` |
| PATCH | `/api/v2/tailnet/{tailnet}/settings` | `updateTailnetSettings` | `feature_settings` (ignored) | `settings.go:89` |
| GET | `/api/v2/users/{id}` | `getUser` | users | `users.go:70` |
| GET | `/api/v2/tailnet/{tailnet}/users` | `listUsers` | users | `users.go:87` |
| POST | `/api/v2/oauth/token` | *(plain handler, not a Huma op)* | client credentials | `oauth.go:26` |

Notes: `requireDefaultTailnet` rejects anything but `"-"` with 404 so the Tailscale SDK's
`IsNotFound` behaves (`api/v2/api.go:265-272`). The keys resource multiplexes `keyType: "auth"`
(pre-auth key) vs `"client"` (OAuth client) and finishes the scope/tag check in the handler
because the static middleware cannot (`api/v2/api.go:180-192`, `keys.go:26-80`).
`updateDeviceClient` is the c2n round-trip (`devices.go:551-592` →
`state.RequestClientUpdate` → `state/client_update.go:193-247`). `getACL` serves a documented
allow-all default and supports `If-Match: "ts-default"` (`acl.go:33-42`).
`POST /api/v2/oauth/token` is a hand-written RFC 6749 client-credentials endpoint with
form-encoded body, 16 KiB cap, 1-hour tokens, scope/tag narrowing, and RFC 6749 §5.2 error
bodies (`oauth.go:15-165`).

### 4.5 Auth

* **API keys** — `hskey-api-` prefix, 12-char identifier + secret, SHA-256 hash (legacy
  bcrypt/Argon2id until next use) stored in the unified `credentials` table
  (`db/api_key.go:17-49`, `types/credential.go:114-180`). v1/v2 call
  `state.ValidateAPIKey`/`AuthenticateAPIKey`; v0 uses the context-aware
  `AuthenticateAPIKeyContext` (`api/headscale/v0/auth.go:280-297`).
* **OAuth clients** — `hskey-oauth-…` / Tailscale-compatible prefix; client-credentials grant
  mints `types.AccessTokenPrefix`-prefixed access tokens (`types/credential.go:26-38`,
  `api/v2/oauth.go`). Tokens are told apart from all-access API keys **by prefix** so a scoped
  token can never be mistaken for an admin key (`api/v2/api.go:172-179`,
  `api/headscale/v0/auth.go:246-252`).
* **Scopes** — `hscontrol/scope/scope.go` (137 LOC): Tailscale's vocabulary (`all`, `all:read`,
  `auth_keys`, `oauth_keys`, `devices:core`, `devices:routes`,
  `devices:posture_attributes`, `policy_file`, `feature_settings`, `users`, each with a
  `:read` twin) and the `Grants`/`satisfies` predicate (`scope.go:97-121`).
* **Socket** — `WithLocalTrust` marks a request as locally trusted in v1, v2 and v0; access to
  the socket *is* the credential (`router.go:179-203`, `api/v1/api.go:216-231`,
  `api/v2/api.go:150-163`, `api/headscale/v0/auth.go:97-108`).
* **OIDC** is a *node login* mechanism, not an API auth mechanism — see §8.

### 4.6 Generated clients

* `gen/client/headscale/v0/client.gen.go` — 22,762 LOC, `oapi-codegen v2.8.2`, package
  `clientv0`, plus `client/shape` (349 LOC) for strict decoding. Wrapped by
  `client/client.go` + `client/transport.go` (966 LOC total).
* `gen/client/v2/client.gen.go` — 6,884 LOC, generated from `apiv2.ClientSpec()` which strips
  `additionalProperties: true` so oapi-codegen does not emit marshalers that drop a nil required
  list (`api/v2/api.go:135-149`).
* `cmd/gen-openapi` emits the specs. Note `gen/` is **29,646 non-test LOC** — the single
  largest directory in the repo, and it is machine-generated.

---

## 5. State and storage

### 5.1 `hscontrol/db` (6,412 non-test LOC)

* **GORM** + `go-gormigrate/gormigrate/v2` + `glebarez/sqlite` (pure-Go SQLite) +
  `gorm.io/driver/postgres` (`db/db.go:18-26`).
* `HSDatabase` (`db.go:42-53`) = `*gorm.DB` + cfg + a lock + `asIs`/`othersOpen` flags.
* **Exclusive server lock** — SQLite: `flock(LOCK_EX|LOCK_NB)` on `<path>.lock`
  (`db/lock_unix.go:12-34`); PostgreSQL: `pg_try_advisory_lock(0x68656164736361)` on a dedicated
  connection (`db/lock.go:16-40`). A second server gets `ErrDatabaseInUse` (`db/lock.go:12-14`).
* `NewHeadscaleDatabase` (`db.go:58-70`) → `newHeadscaleDatabase` (`db.go:71-240`):
  lock → `openDB` → `checkMinimumMigration` → `checkVersionUpgradePath` → `gormigrate` with
  `migrationList()` → `setDatabaseVersion` (non-dev builds) → **squibble schema validation**
  against the embedded `schema.sql` (SQLite only, `db.go:192-231`, `db.go:29-31`).
* `migrationList()` (`db.go:564-…`) has 13 migrations, all starting at v0.29.0; older databases
  must upgrade one minor release at a time (`db.go:566-570`, `db/versioncheck.go:29-33`).
  Rules are spelled out at `db.go:571-575`: never `AutoMigrate`, never disable FKs, handle all
  errors.
* `openDB` (`db.go:984-1097`): SQLite gets `MaxIdleConns(1)`/`MaxOpenConns(1)` and **no
  `PrepareStmt`** (its cache can deadlock with a transaction's single connection —
  `db.go:1024-1028`); pragmas come from `db/sqliteconfig`. Postgres gets the configured pool
  and resolves `database.postgres.pass` through `types.ResolveSecret` (`db.go:1065-1071`).
* `runMigrations` (`db.go:1101-1158`) runs `PRAGMA foreign_key_check` after SQLite migrations.
* `Vacuum` (`db.go:1175-1182`) — SQLite + WAL only, skippable for `OpenAsIs`.
* `OpenAsIs` (`db.go:308-…`) for the offline CLI path, with `ErrDatabaseMissing`,
  `ErrNotHeadscale`, `ErrSchemaOlder`, `ErrSchemaUnknown`, `ErrInUse`, `ErrNeedsRecovery`;
  `othersHoldWAL` probes the `-shm` `UNIX_SHM_DMS` byte with `F_GETLK`
  (`db/shm_unix.go:15-41`).
* `schema.sql` (`hscontrol/db/schema.sql`) is the source of truth: `migrations`, `users` (with
  three partial/compound unique indexes implementing the local-vs-provider identity model),
  `credentials` (unified, kind-discriminated, `CHECK` constraints on kind and hash format),
  `nodes`, `policies`, `database_versions`.
* Other files: `node.go` (664), `preauth_keys.go` (720), `users.go` (473), `ip.go` (438, the
  `IPAllocator` with `netipx.IPSetBuilder` and sequential/random strategies), `api_key.go` (429),
  `oauth.go` (409), `migrate_credentials.go` (374), `versioncheck.go` (341), `credential.go`
  (266), `secret.go` (247), `text_serialiser.go` (113), `policy.go` (106).

### 5.2 `hscontrol/state` (9,956 non-test LOC)

`state.go` alone is **5,921 LOC**; `node_store.go` is 1,596.

`State` (`state.go:220-390`) owns:

* `nodeStore *NodeStore` — copy-on-write in-memory store.
* `db *hsdb.HSDatabase`, `ipAlloc *hsdb.IPAllocator`.
* `derpMap atomic.Pointer[tailcfg.DERPMap]` + `configDERPMap` under `derpMu`.
* `polMan policy.PolicyManager` and a `policyMu sync.RWMutex` with a documented lock order
  (`state.go:247-255`): registration lock → `policyMu` → `ownersMu` → everything else, never
  `policyMu` twice.
* `policyDoc atomic.Pointer[PolicyDocument]`, `policyFacts`, `policySourceErr`,
  `policyNotStored`, `policyFileRetry chan struct{}`.
* `authCache *expirable.LRU[types.AuthID, *types.AuthRequest]` + `authCacheMu` +
  `authCacheClosed` + `authCacheRegularEntries`.
* `pings *pingTracker` — pending pings, c2n requests and started client updates
  (`state/ping.go:20-52`).
* `sshCheckAuth map[sshCheckPair]sshCheckAuthRecord` under `sshCheckMu`.
* `persistMu` (serialises node-row writes so the DB converges on the NodeStore —
  `state.go:327-334`), `userUpdateMu`, `ownersMu` (orders node↔user writes against user
  deletion — `state.go:339-349`), `policyUsersMu`, `selfRefreshMu`.
* `registerLocks *xsync.Map[key.MachinePublic, *registerLock]` with refcounts
  (`state.go:392-433`) and `singleUseKeyLocks [64]sync.Mutex`.

`NodeStore` (`node_store.go:126-147`) — the concurrency core:

* `data atomic.Pointer[Snapshot]` — **reads never block**.
* `writeQueue chan work` (unbuffered) + a single writer goroutine started by `Start()`
  (`node_store.go:657-659`).
* `processWrite` (`node_store.go:681-723`) batches until `batchSize` or `batchTimeout`
  (defaults 100 / 500 ms — `config/default.go:82-84`), then `applyBatch`.
* `applyBatch` (`node_store.go:726-…`) copies `nodesByID`, applies each `work` op
  (`put`, `del`, `rebuildPeerMaps`, `setName`, `updateMulti`, `updateIf`, `beginDelIf`,
  `cancelDel`, `delMulti` — `node_store.go:44-54`), tracks `relationChanged` / `electionChanged`,
  runs `peersFunc` when relations changed, and atomically swaps the snapshot. Each write item
  blocks until its batch is applied.
* `Snapshot` (`node_store.go:215-240`): `nodesByID`, `nodeViewsByID`, `nodesByNodeKey`,
  `nodesByMachineKey map[MachinePublic]map[UserID]NodeView`, `peersByNode`, `nodesByUser`,
  `allNodes`, `routes map[netip.Prefix]NodeID`, `isPrimaryRoute`, and a lazily built
  `index atomic.Pointer[SnapshotIndex]`.
* `PeersFunc` (`node_store.go:246`) — `policyPeersFunc` (`state.go:686-706`) feeds the nodes
  being built to the policy manager *first*, then builds the peer map, on the writer goroutine.
* Ops: `PutNode`, `UpdateNode`, `UpdateNodeDiff`, `UpdateNodes`, `DeleteNode`, `DeleteNodes`,
  `SetGivenName`, `UpdateNodeIf` (revision-guarded), `BeginDeleteIf`/`CancelDelete`,
  `RebuildPeerMaps`, plus read helpers `GetNode`, `GetNodeByNodeKey`,
  `GetNodesByMachineKeyAllUsers`, `ListNodes`, `ListPeers`, `ListPeerIDs`, `Snapshot`, `Index`,
  `HANodes`, `IsNodeHealthy`, `RouterSession`, `PrimaryRoutes*`.
* Prometheus metrics for operations, batch size/duration, snapshot builds, peer calculation,
  queue depth, node count (`node_store.go:57-108`).

Change notification: every mutating `State` method returns `change.Change` / `[]change.Change`
(or the caller constructs one), and the server funnels them through
`(*Headscale).Change(cs ...change.Change)` (`app.go:325-335`), which cancels the ephemeral GC
for `DeletedNodes` and appends `state.DrainSelfRefreshes()` (`state.go:5365`) before handing
everything to `mapBatcher.AddWork`.

Key `State` methods (file:line): `NewState` 482, `Connect` 1564, `Disconnect` 1639,
`HandleNodeFromPreAuthKey` 4701, `HandleNodeFromAuthPath`/`…By` 4252/4272,
`UpdateNodeFromMapRequest` 5522 (with `mapRequestDelta` classification in
`state/maprequest.go:26-78`), `ReloadPolicy` (`state/policy.go:289`), `SetAuthCacheEntry` 3418,
`AnswerAuthRequest` 3496, `FilterForNode` 2610, `MatchersForNode` 2615, `NodeCapMap(s)` 2622-2639,
`SSHPolicy` 2591, `SSHCheckParams` 2597, `RoutesForPeer` 2747, `AutoApproveRoutes` 2653,
`SetDERPMap` 727, `Vacuum` 699, `Close` 704.

Other files: `policy.go` (737 — policy mode file/db, `PolicyDocument`, `InvalidPolicyError`,
prepare/install/restore, `policyStoreTimeout = 10s`, `policyReloadAttempts = 3`),
`debug.go` (388 — the `/debug/*` renderers), `ha_health.go` (261 — `HAHealthProber`, pings HA
subnet routers and triggers failover), `client_update.go` (247 — c2n client updates),
`ping.go` (260), `node_health.go` (157 — pluggable stored-data health checks),
`client_versions.go` (102), `tags.go` (83), `maprequest.go` (192).

### 5.3 `hscontrol/types` (8,327 non-test LOC)

`node.go` (1,668) — `Node` (`node.go:135-…`) with GORM serialisers (`serializer:text` for keys
and addresses, `serializer:json` for `Hostinfo`/`Endpoints`/`Tags`/`ApprovedRoutes`), plus
runtime-only fields marked `gorm:"-"` (`IsOnline`, `Unhealthy`, `ActiveSessions`, `SessionEpoch`,
`SessionStart`, `CapVer`), `NodeView` and its ~100 accessor methods, and `TailNode`
(`node.go:1487`).
`config.go` (1,328) — the whole configuration model.
`types_view.go` (653) and `types_clone.go` (241) — **generated** by `tailscale.com/cmd/viewer`
(`types/common.go:1-5`).
`users.go` (530), `common.go` (530 — `AuthID`, `AuthRequest`, `AuthVerdict`,
`SSHCheckBinding`, `PendingRegistrationConfirmation`), `change/change.go` (689),
`config_values.go` (277), `preauth_key.go` (243), `credential.go` (215), `config_errors.go` (171),
`oauth.go` (163), `config_docs_generated.go` (157), `listener.go` (97), `version.go` (78),
`config_fields.go` (70), `api_key.go` (63), `registration.go` (59), `slices.go` (46),
`const.go` (38), `secret.go` (19), `policy.go` (20), `debug_routes.go` (22).
`types/testcapture` (594 LOC) is a test fixture format for SaaS-capture comparisons.

---

## 6. Policy

### 6.1 `hscontrol/policy/v2` (11,624 non-test LOC)

The largest single subsystem after `state`. Files: `types.go` **3,831**, `policy.go` **2,667**,
`compiled.go` 1,359, `test.go` 1,073, `filter.go` 796, `sshtest.go` 790, `report.go` 783,
`tailnet_state_caps.go` 183, `utils.go` 142.

**Parsing (HuJSON).** `CheckPolicyText` (`policy.go:49-71`) is the single answer for "is this
text a policy": NUL byte → `ErrPolicyNUL` (placed), empty/whitespace → `ErrPolicyEmpty`,
non-object → `ErrPolicyNotObject`, unparseable → nil (the parse says why).
`unmarshalPolicy` (`types.go:3512-…`) is the only entry point:
`hujson.Parse(bytes.Clone(b))` → `stripMetadataMembers` → `ast.Standardize()` →
`json.Unmarshal(ast.Pack(), &policy, policyJSONOpts...)`, with placed errors for duplicate names,
unknown fields (`ErrUnknownField`), non-tag `grant.via` (`ErrGrantViaNotATag`) and bad tag names.
`ParsePolicy` (`types.go:3505-3508`) is the syntax-only entry point.

**Model** (`types.go:2163-2193`): `groups`, `hosts`, `tagOwners`, `acls`, `grants`, `nodeAttrs`,
`autoApprovers`, `ssh`, `tests`, `sshTests`, `randomizeClientPort`, `derpMap`.
Supporting types: `Username` (449), `Group` (607), `Tag` (685), `Host` (764), `Prefix` (813),
`AutoGroup` (891), `Alias`/`AliasWithPorts`/`AliasEnc` (1018/1038/1237), `ProtocolPort` (1098),
`AutoApprover(s)` (1331/1337), `Owner(s)` (1399/1422), `Groups` (1470), `Hosts` (1582),
`TagOwners` (1657), `AutoApproverPolicy` (1671), `Action`/`SSHAction` (1767/1774),
`Protocol` (1834), `ACL` (2005), `Grant` (2012), `NodeAttrGrant` (2049), `SSHCheckPeriod` (3174),
`SSH` (3226), `SSHUser` (3396).

**Compilation.** `PolicyManager` (`policy.go:75-167`) is an RWMutex-guarded struct with
`deephash.Sum` caches for `filter`, `tagOwnerMap`, `exitSet`, `autoApproveMap`, plus lazy
`xsync.Map` caches for per-node SSH policies, per-node filter rules and per-node matchers,
`compiledGrants []compiledGrant`, `nodeAttrsMap` + `nodeAttrsHashes` + an append-only
`nodeAttrsChanged` buffer drained by `NodesWithChangedCapMap()`, and `nodesGen atomic.Uint64`.
`NewPolicyManager` (`policy.go:310-…`) parses, warns about ambiguous users
(`validateUserReferences`, `policy.go:186-196`), runs `updateLocked`, warns about malformed
NextDNS attrs.
`Policy.withNodesByTag` (`types.go:2199-2216`) and `withResolvedGroups` (`types.go:2227-…`)
build a compile-local index and pre-resolved group IPSets so compilation is not quadratic.
`compiledGrant` (`compiled.go:41-…`) classifies each grant as `grantCategoryRegular` /
`Self` / `Via` and pre-resolves sources once; `selfGrantData` and `viaGrantData` carry the
per-node work.
`filter.go` handles `tailcfg.FilterRule` generation including **companion capabilities**
(`filter.go:27-75`: `peercap.Taildrive`→`TaildriveSharer`, `peercap.Relay`→`RelayTarget`, emitted
as reversed rules so `ReduceFilterRules` distributes them to the source side).

**Policy tests.** `test.go` (1,073) and `sshtest.go` (790) implement the `tests` / `sshTests`
blocks; `report.go` (783) is `Explain` / placed-error rendering used by API v0 to point at the
offending policy location.

### 6.2 `hscontrol/policy` (facade, 282 LOC)

`policy.go` (94) — `ReduceRoutes`, `ApproveRoutesWithPolicy` (never removes an already-approved
route; only auto-approves new ones).
`pm.go` (188) — the `PolicyManager` interface (~50 methods: `Filter`, `FilterForNode`,
`MatchersForNode`, `BuildPeerMap`, `SSHPolicy`, `SSHCheckParams`, `SetPolicy`, `PolicyInForce`,
`InstallPolicy`, `RestorePolicy`, `DERPMap`, `SetUsers`, `SetNodes`, `NodesGeneration`,
`NodeCanHaveTag`, `UserCanHaveTag`, `TagExists`, `PolicyTags`, `UndefinedTag`,
`TagOwnedByTags`, `TagsOwnedByTags`, `NodeCanApproveRoute`, `NodeNeedsPeerRecompute`,
`NodeIsViaTarget`, `ViaRoutesForPeer`, `SetRouterSession`, `NodeCapMap(s)`,
`NodeCapMapsForPeers`, `NodesWithChangedCapMap`, `AmbiguousUsers`, `Version`, `DebugString`),
plus `NewPolicyManager`, `ValidatePolicy`, `PreparePolicy`.

### 6.3 `hscontrol/policy/matcher` (191 LOC)

`Match` (`matcher.go:13-23`) = source `*netipx.IPSet` + destination `*netipx.IPSet` (union of
`DstPorts` and `CapGrant.Dsts`) + precomputed sorted `[]netipx.IPRange` for both, plus
`internet`/`capInternet` flags. `MatchFromFilterRule` (`matcher.go:71-83`),
`MatchFromFilterRuleSrcs` (`matcher.go:86-104`), `ParseSrcs`, `buildIPSet` (unparseable entries
are dropped **fail-open-narrow**, never wider). Queries: `SrcsContainsIPs`, `DestsContainsIP`,
`SrcsOverlapsPrefixes`, `DestsOverlapsPrefixes`, `SrcsOverlapsRanges`, `DestsOverlapsRanges`,
`DestsIsTheInternet`, `CapDestsIsTheInternet`. `overlaps` uses a binary search over sorted
ranges (`matcher.go:159-171`).

### 6.4 `hscontrol/policy/policyutil` (179 LOC)

`ReduceFilterRules` (`reduce.go:22-88`) — narrows a **global** filter to one node; explicitly
documented as *not* for per-node (`autogroup:self`) filters. `destReachesNode`
(`reduce.go:91-111`) treats `"*"` specially and parses everything else as a single
`netipx.IPRange`, failing closed. `reduceCapGrantRule` (`reduce.go:118-170`) narrows broad
`CapGrant.Dsts` prefixes to the node's `/32`/`/128`, and deliberately gives a router no
capability for a subnet it merely routes.

---

## 7. Config

`hscontrol/config` — 5,342 non-test LOC. `load.go` 1,718, `validate.go` 1,237, `reference.go` 549,
`schema.go` 465, `nixos.go` 371, `check.go` 235, `generate.go` 227, `files.go` 219, `keys.go` 211,
`default.go` 92, `marshal.go` 18.

### 7.1 Loader

* **koanf v2** (`github.com/knadh/koanf/v2`) with `confmap` (defaults), `yaml` and `json`
  parsers, plus `go-viper/mapstructure/v2` for decoding (`load.go:23-29`).
* Layering: defaults → file → environment, in that order (`load.go:475-500`).
* File formats: `.json`, `.hujson` (standardised in place so line numbers survive —
  `load.go:521-526`), `.yaml`, `.yml`. `.toml`, `.dotenv`, `.env` are *found but rejected by
  name* (`load.go:39-42`, `load.go:141-146`).
* Search order when no `--config`: `/etc/headscale`, `$XDG_CONFIG_HOME/headscale`, each
  `$XDG_CONFIG_DIRS` entry + `/headscale`, `~/.headscale`, `.` (`load.go:78-116`), each
  directory searched for `config.json`, `config.toml`, `config.yaml`, `config.yml`,
  `config.hujson`, `config.dotenv`, `config.env` in that order (`load.go:39-42`).
* `Load` / `LoadData` / `LoadFile` return `Loaded{Config, File, Warnings}` (`load.go:425-447`).
  `Load` **does not validate** — that is `Validate` (`load.go:435-437`).
* Env vars: `HEADSCALE_` + uppercased key with `.` → `_` (`load.go:69-71`). Reserved prefixes
  that never warn: `HEADSCALE_DEBUG_`, `HEADSCALE_INTEGRATION_`, `HEADSCALE_TEST_`,
  `HEADSCALE_DNS_CHALLENGE_PROVIDER_`, `HEADSCALE_SERVICE_`, `HEADSCALE_PORT`; reserved names:
  `HEADSCALE_CONFIG`, `HEADSCALE_UPDATE_GOLDEN` (`load.go:45-53`).
* Key matching: a config key is matched **only as written, in lower case**; open maps keep
  their own case rule — `oidc.extra_params` is case-sensitive, everything else lowercases
  (`load.go:150-165`). Case collisions are errors (`load.go:552-555`).
* Dotted keys are expanded (`expandDottedKeys`, `load.go:385-405`).
* Unknown file keys are **errors** (`checkKeys`); removed keys are errors with a migration hint
  — `removedKeys` (`keys.go:154-211`) lists ~60 of them (`acl_policy_path`, `dns_config.*`,
  `grpc_listen_addr`, `db_*`, `tls_letsencrypt_*`, `preauth_keys`, …).
* Key positions are recovered from the YAML AST (JSON and standardised HuJSON are valid YAML)
  so errors can say `line N, column M` without quoting values that may be secrets
  (`keys.go:19-102`, `keys.go:110-155`).
* `null` values are tracked separately (`findNulls`, `nullWarnings`) because they clear
  defaults rather than being absent.

### 7.2 Defaults

`config.Default()` (`default.go:13-92`): `listen_addr 0.0.0.0:8080`, unix socket
`/var/run/headscale/headscale.sock` mode `0770`, noise key
`/var/lib/headscale/noise_private.key`, prefixes `100.64.0.0/10` +
`fd7a:115c:a1e0::/48` sequential, policy mode `file`, log `info`/`text`, ephemeral inactivity
30 m, HA probe 10 s / timeout 5 s, revoked-credential retention 168 h, DERP
`verify_clients=true`, `automatically_add_embedded_derp_region=true`,
`urls=["https://controlplane.tailscale.com/derpmap/default"]`, auto-update 3 h, SQLite
`/var/lib/headscale/db.sqlite` WAL with `wal_autocheckpoint=1000`, MagicDNS on with the
private-use default base domain, override-local-DNS on, ACME HTTP-01 on `:http`, OIDC
`only_start_if_oidc_is_available=true` + PKCE S256 + `email_verified_required=true`, taildrop on,
tailsql state dir `/var/lib/headscale/tailsql`, CLI timeout 5 s, and tuning: batch change delay
**800 ms**, session chan **30**, NodeStore batch **100 / 500 ms**, register cache
**1024 / 15 m**.

### 7.3 Validation, warnings, schema, reference

* `Validate` (`validate.go:42-…`, 1,237 LOC) — exhaustive cross-field validation.
* `Warnings` (`validate.go:981-…`) — non-fatal findings.
* `schema.go` (465) / `reference.go` (549) / `generate.go` (227) — the config reference and
  `headscale generate config` / `GET /api/headscale/v0/config` rendering, with secrets
  `<redacted>` and `file:` references preserved (`api/headscale/v0/server.go:170-200`).
* `nixos.go` (371) — NixOS module key mapping.
* `files.go` (219) — `ReadPrivateKey`, `ReadPublicKey` via `tailscale.com/types/key`.
* `marshal.go` — `Marshal(cfg, ext)` used by `/debug/config` and `HEADSCALE_DEBUG_DUMP_CONFIG`.
* `types.Config.MarshalJSON` (`types/config.go:1105-1111`) redacts secrets and URL userinfo
  (`URLKeys`, `RedactedURLs`, `types/config.go:1039-1103`).

### 7.4 Reload / watch behaviour

* **SIGHUP** → `startReload` (`serve.go:764-790`) → `(*Headscale).reload` (`serve.go:544-567`):
  reload the TLS certificate from disk (keeping the old one on error) and `state.ReloadPolicy()`.
  A failed step logs and keeps what was in force.
* **Policy file watch** — `startPolicyWatch` (`tasks.go:26-71`) uses
  `util.WatchFile` (`hscontrol/util/watch.go:44-…`), an fsnotify watcher that watches *the
  directories of the file and every symlink on the way to it* (so a Kubernetes ConfigMap swap or
  NixOS `/etc/static` works), settles for 500 ms (`watchSettle`) and caps a burst at 3 s
  (`watchLatest`), compares SHA-256 of the file (an unreadable file is a distinct "content"), and
  calls `changed` on one goroutine, never twice at once. A refused file leaves the last valid
  policy and `GET /health` reports it; a retry goroutine re-reads when users change
  (`tasks.go:41-53`).
* **Extra records** — `dns.NewExtraRecordsManager` (`dns/extrarecords.go:33-…`) watches the file
  with its own fsnotify watcher and pushes updates on a channel consumed by `scheduledTasks`
  (`tasks.go:160-168`).
* **DERP map** — periodic reload, §3.3.
* **Client versions** — `refreshClientVersions` every 6 h (`tasks.go:196-220`).

### 7.5 Files read at runtime

| Path | Read by | When |
|---|---|---|
| `noise.private_key_path` | `readOrCreatePrivateKey` (`app.go:285`) | startup, created if absent |
| `derp.server.private_key_path` | same | startup |
| `policy.path` | `loadPolicy` (`state/policy.go:84`) + `util.WatchFile` | startup + continuous |
| `dns.extra_records_path` | `dns.NewExtraRecordsManager` | startup + continuous |
| `derp.paths[]` | `loadDERPMapFromPath` (`derp/derp.go:95`) | startup + every `derp.update_frequency` |
| `tls.cert_path` / `tls.key_path` | `getTLSSettings` (`tls.go:203-…`) | startup + SIGHUP |
| `tls.acme.cache_dir` | certmagic `FileStorage` (`tls.go:139-142`) | startup + renewal |
| `database.sqlite.path` (+ `.lock`, `-shm`) | `openDB`, `lockSQLite`, `othersHoldWAL` | startup, continuously, shutdown |
| `oidc.client_secret`, `database.postgres.pass`, any `dns.challenge.provider.*` | `types.ResolveSecret` / `dns.NewProvider` | startup (and provider calls) |
| `tailsql.state_dir` | `newEmbeddedNode` (`embedded.go:52-56`) | startup |

---

## 8. Extras a port must decide about

### 8.1 OIDC — `hscontrol/oidc.go` (1,250 LOC)

`github.com/coreos/go-oidc/v3/oidc` + `golang.org/x/oauth2`. `AuthProviderOIDC`
(`oidc.go:70-86`): an `expirable.LRU[string, AuthInfo]` (1024 + 64 SSH reserve, 15 min TTL) for
state/nonce, a `userMu` making lookup-then-create atomic, and an `oidc.Provider` +
`oauth2.Config`. Discovery has a 30 s budget at startup (`app.go:391-393`); failure falls back to
CLI auth unless `only_start_if_oidc_is_available` (`app.go:400-411`).
Flow: `authHandler` (`oidc.go:180-265`) builds the authorization URL with PKCE and sets
state/nonce cookies (cookie names splice a 6-char prefix of the state — `oidc.go:41-45`,
`oidc.go:1210-1217`); `OIDCCallbackHandler` (`oidc.go:266-400`) extracts code+state, exchanges,
verifies the ID token, merges email claims (`oidc.go:411-425`), validates
`allowed_domains`/`allowed_groups`/`allowed_users`/`email_verified_required`
(`oidc.go:499-556`), then either completes an SSH check (`sshCheckSource`, `oidc.go:757-822`) or
`beginConfirmation` (`oidc.go:823-880`) and renders an interstitial at
`GET /register/confirm/{auth_id}` with a one-shot CSRF cookie+form token; only the
`POST /register/confirm/{auth_id}` finalises (`oidc.go:881-1131`). Success/error pages come from
`hscontrol/templates`. `types.OIDCUserInfo` lives in `types/users.go`.

### 8.2 ACME / TLS — `hscontrol/tls.go` (294 LOC)

* **certmagic** (`caddyserver/certmagic`) + `mholt/acmez/v3/acme`. `acmeTLSSettings`
  (`tls.go:69-178`) builds a `certmagic.ACMEIssuer` with `TestCA: ""`, a `certmagic.Cache`
  (stopped once), `FileStorage` at `tls.acme.cache_dir`, and `magic.TLSConfig()` with `h2`
  prepended and `MinVersion: TLS1.2`. `Manage` is `magic.ManageAsync(ctx, [hostname])` and must
  run *after* the listeners bind, because certmagic binds a challenge port itself
  (`serve.go:245-251`).
* Challenge types: **DNS-01** (`tls.go:90-103`) via `dns01Solver` (`tls.go:181-196`), which wraps
  `certmagic.DNS01Solver` and overrides `Wait` to use headscale's own propagation check
  (`dns.AwaitTXT`) rather than certmagic's "first nameserver that answers" logic;
  **TLS-ALPN-01** (`tls.go:105-115`, needs `listen_addr` on 443); **HTTP-01**
  (`tls.go:117-130`, keeps TLS-ALPN-01 on too, plus a dedicated challenge listener on
  `tls.acme.http_listen` — `tls.go:159-177`).
* File certificates: `getTLSSettings` (`tls.go:198-270`) loads the keypair and installs it behind
  a `GetCertificate` closure over an `atomic.Pointer[tls.Certificate]`, so SIGHUP swaps it
  without touching `Certificates` (crypto/tls prefers `Certificates` for no-SNI clients).
  `reload` validates `NotBefore`/`NotAfter` and refuses a not-yet-valid or expired cert rather
  than turning a bad deploy into an outage (`tls.go:239-260`).
* `selfSignedTLSConfig` (`tls.go:274-294`) for `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR`.
* **libdns DNS-01 providers** — `hscontrol/dns/provider.go` (581 LOC) has a compiled-in registry
  (`provider.go:49-75`): `acmedns`, `cloudflare`, `gigahost` (`kradalby/libdns-gigahost`),
  `googleclouddns`, `hetzner`, `powerdns`, `rfc2136`. The `Provider` interface is
  append+delete only (`provider.go:38-42`) because a wildcard order puts two values on one name.
  Settings decode by `json` tag via mapstructure with `ErrorUnused: true`; any setting may be
  `file:<path>`; `Isolator`/`CheckIsolation` (`provider.go:26-35`) stop a node from publishing
  another node's challenge through a shared acme-dns registration; the `acmeDNS` wrapper
  (`provider.go:378-…`) serialises updates 1.1 s apart because acme-dns overwrites on a
  same-second stamp.
* **Node certificates** — `dns.Challenges` (`dns/challenge.go:44-…`): per-node cap of 4
  concurrent challenges, `challengeLifetime = 10 min` + propagation timeout, 30 s provider
  timeout, 5 s `caLookupDelay`, one mutex held across provider calls, nothing persisted. Wired
  to `/machine/set-dns` (`noise.go:897-995`) with strict validation (`validateSetDNS`,
  `noise.go:998-1004`: only the node's own `_acme-challenge.<certdomain>`, only `TXT`, only a
  43-char base64url value).

### 8.3 DNS / Magic DNS

`hscontrol/dns` (1,535 non-test LOC): `challenge.go` 305, `extrarecords.go` 262,
`propagation.go` 237, `provider.go` 581.
`types.DNSConfig` (`types/config.go:325-373`): `magic_dns`, `base_domain`, `override_local_dns`,
`nameservers` (global + split), `search_domains`, `extra_records` / `extra_records_path`
(mutually exclusive), `certificates` (zone), `challenge` (provider + resolvers +
propagation timeout).
`dnsToTailcfgDNS` and `Config.StartDNS`/`CloneTailcfgDNSConfig`/`SetExtraRecords`/
`HasExtraRecord`/`TailcfgDebug` live in `types/config.go:1225-1328`; the live `tailcfg.DNSConfig`
is behind an RWMutex so extra-record reloads are safe against concurrent map builds.
`hscontrol/dns/dnstest` is a test DNS server.
Magic DNS names come from `NodeView.GetFQDN` / `CertDomain` (`types/node.go`), and given names
are validated and de-duplicated in `NodeStore` (`node_store.go:29-31`, `node_store.go:160-205`),
including a `reservedLabel` hook that reserves extra-record names (`state.go:626-629`).

### 8.4 Metrics

`hscontrol/metrics.go` (41 LOC) — `mapResponseSent`, `mapResponseEndpointUpdates`,
`mapResponseEnded`, and a high-cardinality `mapResponseLastSentSeconds` behind
`HEADSCALE_DEBUG_HIGH_CARDINALITY_METRICS`. Plus `promauto` metrics in `mapper/batcher.go:35-46`
(`mapresponse_generated_total`, `mapper_changes_dropped_total`) and `state/node_store.go:57-108`
(8 NodeStore metrics), and `go-chi/metrics` request collectors on both the main router
(`router.go:48-54`) and the Noise tunnel router (`noise.go:161-167`). Served by
`promhttp.Handler()` at `/metrics` on `metrics_listen_addr` (`debug.go:238-239`).

### 8.5 Debug endpoints

`hscontrol/debug.go` (473 LOC) — `debugHTTPServer` (`debug.go:118-252`) wraps `tsweb.Debugger`
and mounts, on `metrics_listen_addr`: `overview`, `config`, `policy`, `filter`, `ssh`, `derp`,
`nodestore`, `registration-cache`, `routes`, `policy-manager`, `mapresponses`, `batcher`,
`ping` (POST form or `GET ?node=`), `/debug/statsviz/` + `/debug/statsviz/ws`
(`github.com/arl/statsviz`), and `/metrics`. Two gates: `protectedDebugHandler`
(`debug.go:28-49`) allows `tsweb.AllowDebugAccess` **plus** RFC1918/RFC4193 private addresses;
`debugHostGuard` (`debug.go:76-116`) allows `/metrics` unconditionally and otherwise only
`localhost`, an IP literal, the `server_url` host or the `metrics_listen_addr` host.
`WriteTimeout: 0` on the debug server (`debug.go:246-251`).
`doPing` (`debug.go:394-473`) registers a `tailcfg.PingRequest` whose callback URL is
`server_url + /machine/ping-response?id=…` (deliberately **not** the Noise URL) and waits 30 s.
pprof: not mounted directly; `HEADSCALE_DEBUG_PROFILING_ENABLED` starts `pkg/profile` and sets
the block profile rate (`app.go:127-129`, `serve.go:138-151`).

### 8.6 TailSQL — `hscontrol/tailsql.go` (199 LOC) + `hscontrol/embedded.go` (209 LOC)

An **entire `tsnet` node inside the server process**, joined to headscale's own tailnet with a
self-minted 5-minute tagged pre-auth key (`embedded.go:31`, `embedded.go:112-121`), reaching
control through an in-memory `tailscale.com/net/memnet` listener at `127.0.0.1:80` that shares
the main `http.Server` (`tailsql.go:157-170`). It serves `github.com/tailscale/tailsql` over a
read-only SQLite DSN with an extra statement deny-list for `ATTACH`/`VACUUM`/`PRAGMA`
(`tailsql.go:33-46`), on `:80` and `:443` (when cert domains exist), authorised by
`tailsql/authorizer.ACLGrants`. `keepEmbeddedNodeJoined` (`embedded.go:137-…`) watches the IPN
bus and re-joins with a fresh key on `NeedsLogin`, with backoff. **This is the single hardest
thing to port** — it needs a full Tailscale client (WireGuard, magicsock, DERP, netstack,
LocalAPI) inside the server.

### 8.7 Templates — `hscontrol/templates` (1,135 LOC)

`design.go` 270, `general.go` 189, `apple.go` 198, `register_confirm.go` 178, `ping.go` 165,
`auth_success.go` 60, `auth_error.go` 37, `windows.go` 21, `auth_web.go` 17. Rendered by
`handlers.go` (blank page, auth web, error page), `oidc.go` (registration confirm, success),
`platform_config.go` (Apple `.mobileconfig` via `text/template`, Windows instructions),
`debug.go` (ping page). `hscontrol/assets` embeds the favicon.

### 8.8 Offline mode — `hscontrol/offline/offline.go` (366 LOC)

Works on the database of a server that is **not running**: loads and validates the config as
`serve` does, refuses if a server answers on the configured socket (`*RunningError` /
`*SocketError`), opens the DB with `hsdb.OpenAsIs` (read-only unless `write`), and runs the
server's own policy checks so refusals read as API v0 answers. `Sessions` counts other Postgres
sessions before a write. This is the CLI's rescue path for a policy in the DB that stops the
server from starting.

### 8.9 `hscontrol/servertest` (1,981 non-test LOC + 24,648 test LOC)

An in-process harness: `server.go` (568) wires a real `hscontrol.Headscale` over
`tailscale.com/net/memnet` (no real sockets) plus a real unix socket for the APIs;
`client.go` (1,093) drives real `tailscale.com/control/controlclient.Direct` instances
(importing `netmon`, `tsdial`, `types/netmap`, `types/persist`, `wgengine/filter`,
`feature/c2n`, `health`, `util/eventbus`); `harness.go` (176) orchestrates N clients and waits
for a full mesh; `assertions.go` (144). `README.md` documents `TestScale` up to 10,000 nodes.
A Rust port will want an equivalent — the wire-level conformance suite is the only practical
way to validate a control-plane reimplementation, and it is currently written against Go's
`controlclient`.

### 8.10 Other

* **Embedded node** — `hscontrol/embedded.go` (209) is generic; tailsql is its first user.
* **`hscontrol/testhooks.go`** (58) — test-only seams.
* **`hscontrol/util`** (1,657) — `watch.go` (238), `util.go` (324), `addr.go` (173), `file.go`
  (139), `net.go` (86, `tsaddr` helpers), `log.go` (88, `TSLogfWrapper`), `sdnotify.go` (34),
  `dns.go` (62), `prompt.go` (24), `key.go`, `race.go`/`norace.go`, `test.go`;
  `util/zlog` (420) for zerolog field names and `tailcfg` object marshalling.
* **`client/`** (966) + **`client/shape`** (349) — the Go client for v0.
* **`cmdline/`** (10,578) — the bespoke CLI framework (reader, script, argtest, table,
  command, duration).
* **`tools/`** (5,444) — `capver` (regenerates `capver_generated.go`), `configgen`, `bump`.
* **`integration/`** (10,770 non-test) — Docker-based integration tests (`hsic`, `tsic`, `dsic`,
  `k3sic`, `androidic`, `wasmic`, `tsric`).
* **Debug env knobs** worth knowing: `HEADSCALE_DEBUG_DEADLOCK`,
  `HEADSCALE_DEBUG_DEADLOCK_TIMEOUT`, `HEADSCALE_DEBUG_PROFILING_ENABLED`,
  `HEADSCALE_DEBUG_PROFILING_PATH`, `HEADSCALE_DEBUG_DUMP_CONFIG`,
  `HEADSCALE_DEBUG_DUMP_MAPRESPONSE_PATH`, `HEADSCALE_DEBUG_HIGH_CARDINALITY_METRICS`,
  `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR`, `HEADSCALE_DEBUG_DERP_USE_IP`.

---

## 9. Concurrency model — what a tokio port must redesign, not translate

### 9.1 Goroutine inventory (non-test)

| Area | `go func` / `wg.Go` | `sync.Mutex`/`RWMutex`/`WaitGroup`/`Once` | `chan` | `atomic.` |
|---|---|---|---|---|
| `hscontrol` (root) | 22 | 71 | 91 | 39 |
| `hscontrol/state` | 1 (+ the NodeStore writer) | 15 | 31 | 11 |
| `hscontrol/mapper` | 1 (+ N workers) | 6 | 9 | 17 |
| `hscontrol/db` | 2 | 4 | 7 | 0 |
| `hscontrol/policy/v2` | 0 | 5 | 0 | 2 |
| `hscontrol/dns` | 2 | 6 | 5 | 1 |
| `hscontrol/types` | 0 | 3 | 16 | 2 |

### 9.2 Long-lived goroutines / streams

1. **NodeStore writer** — one goroutine, unbuffered `writeQueue`, batching by size/timeout,
   atomic snapshot swap. Writes *block* until their batch is applied (`node_store.go:657-723`).
2. **Batcher dispatcher + N workers** — `doWork` ticks and fans out one `work` bundle per node;
   `worker(i)` processes bundles (`batcher.go:576-734`). Worker count is
   `tuning.batcher_workers` or ~¾ of the CPU cores (`types/config.go:996-1003`).
3. **One `mapSession.serveLongPoll` per node stream** — a `select` over `cancelCh`, `ctx.Done()`,
   the response channel and the keepalive ticker (`poll.go:355-396`).
4. **One HTTP/2 server per Noise tunnel** — a goroutine per hijacked connection
   (`noise.go:222-223`).
5. **One goroutine per embedded DERP connection** (inside `derpserver`).
6. `scheduledTasks` + `refreshDERPMap` + `refreshClientVersions` + HA prober ticks
   (`tasks.go:74-193`).
7. `util.WatchFile` (fsnotify), `dns.ExtraRecordsMan.Run`, `db.EphemeralGarbageCollector.Start`,
   `expirable.LRU` TTL sweeper (started by `NewLRU`, stopped only by `Close` —
   `state.go:665-668`), `certmagic` maintenance, `tsnet` for tailsql, signal handlers
   (`serveSignals`, `startReload`).
8. `errgroup` in `Serve` — one goroutine per `httpListener.serve`, plus STUN and tailsql.

### 9.3 Locks and their documented order

`State` (`state.go:220-390`) has **12 mutexes** with an explicitly documented global order
(`state.go:247-255`, `state.go:339-349`): machine registration lock → `policyMu` (shared for
checks, exclusive for a policy change) → `ownersMu` → everything else; never `policyMu` twice
by one goroutine. Plus `persistMu` (node-row writes), `userUpdateMu`, `policyUsersMu`,
`authCacheMu`, `sshCheckMu`, `derpMu`, `selfRefreshMu`, and a 64-slot `singleUseKeyLocks` array.
`go-deadlock` can be enabled to catch violations (`app.go:52-58`).

`multiChannelNodeConn` uses three distinct locks for three distinct jobs
(`node_conn.go:120-176`): `mutex` (RWMutex over the connection slice), `pendingMu` (pending
backlog, deliberately *not* the connection mutex so appends do not contend with sends), and
`workMu` (serialises change processing across ticks so two workers cannot deliver tick N+1
before tick N or race `lastSentPeers`). `inFlight` is an atomic that guarantees at most one
bundled work item per node exists at a time — the comment explains that a non-FIFO mutex cannot
reorder bundles that never coexist (`node_conn.go:150-158`).

### 9.4 Channels as the load-bearing primitive

* `mapSession.ch` — a buffered `chan *tailcfg.MapResponse` (default 30) is the *only* path from
  the batcher to the HTTP writer. Backpressure is expressed by "the channel is full for 50 ms"
  (`errConnectionBackpressure`) vs "no progress for 5 s" (`ErrConnectionSendTimeout`)
  (`node_conn.go:612-665`).
* `AuthRequest.done` / `.claim` (1-slot) / `.expired` / `.waiter` — four channels implement
  one-shot verdicts, single-claim admission, timeouts and supersession
  (`types/common.go:176-197`).
* `sessions`/`tunnels` registries — a mutex + `closed` flag + `sync.WaitGroup` used purely to
  make shutdown refuse new work and wait for in-flight work (`poll.go:468-510`,
  `noise.go:1151-1241`).
* `pingTracker` — mutex + maps of 1-buffered channels, no server-side TTL; the caller must
  `defer cancel` (`state/ping.go:56-115`).
* `policyFileRetry chan struct{}` (cap 1), `selfRefresh []NodeID` under a mutex,
  `publishing map[NodeID]UpdateNodeFunc` under `persistMu`.
* `NodeStore.writeQueue` — unbuffered, so a writer blocks until the batcher picks it up; each
  `work` carries its own result channel.

### 9.5 What must be redesigned for tokio

1. **The NodeStore writer is a single-threaded actor with blocking writes.** In Rust this maps
   reasonably well to a dedicated task owning the snapshot behind an `ArcSwap`/`arc-swap` +
   an mpsc command channel with per-command `oneshot` replies, *or* to a `RwLock` if the
   batching benefit is dropped. The current design deliberately trades write latency
   (up to 500 ms) for amortised peer-map rebuilds — that trade must be preserved or the
   fan-out cost explodes.
2. **`sync.Mutex` held across blocking I/O is everywhere.** `dns.Challenges.mu` is held across
   provider HTTP calls (`dns/challenge.go:56-59`); `multiChannelNodeConn.workMu` is held across
   `nc.change(ch)` which does full map generation and channel sends; `State.persistMu` is held
   across GORM writes. In tokio these must become `tokio::sync::Mutex` (with the understanding
   that it is not fair) or, better, restructured so no lock spans an await. The `workMu`
   pattern in particular is a per-node serialisation point that in Rust wants a per-node
   "render queue" actor.
3. **`xsync.Map` and `sync.Map`-style lock-free reads** (`batcher.nodes`, `lastSentPeers`,
   `partialPeers`, `registerLocks`) map to `dashmap` or `ArcSwap`, but `Compute`-based
   atomic check-and-delete (`batcher.go:845-895`, `node_conn.go` add-with-limit) has no direct
   equivalent — use `dashmap`'s `entry` API or a `parking_lot::RwLock<HashMap>`.
4. **Blocking DB + blocking HTTP in the same runtime.** GORM/`database/sql` is blocking; the
   Go code gets away with it because goroutines are cheap and the pool is 1 connection for
   SQLite. A Rust port must either use `sqlx`/`sea-orm` async, or put the DB behind
   `tokio::task::spawn_blocking` with a bounded pool — and SQLite with `MaxOpenConns(1)` plus
   the "no PrepareStmt" workaround (`db.go:1024-1028`) is a real hazard to reproduce.
5. **Cancellation semantics are hand-rolled.** `mapSession.stopFromBatcher` closes a channel
   *and* sets an HTTP write deadline because a channel close cannot interrupt a blocked write
   (`poll.go:103-127`). Tokio has cooperative cancellation, but the *half-cancelled* state
   (a write in flight that must be allowed to finish cleanly) does not exist — the Rust port
   needs explicit `CancellationToken` + a select that prefers completion, and must reproduce
   "an idle session sees cancelCh, a write the client keeps reading finishes first".
6. **Shutdown is an ordered, deadline-shared drain** with a single 25 s budget starting at the
   first stop (`serve.go:713-730`) and ~16 deferred stops in reverse order. Tokio has no
   `defer`; this must become an explicit `tokio::select!`/`JoinSet` shutdown ladder with a
   `CancellationToken` and a shared deadline. Getting the order wrong is a correctness bug
   (the code has comments about exactly this: state must close *last*, GC/tasks/policy-watch
   must stop *first*).
7. **`http.Hijacker` + a per-connection `http.Server` + `netutil.NewOneConnListener`** for the
   Noise tunnel has no direct hyper/axum analogue. In Rust this becomes a raw TCP upgrade:
   take the `TcpStream` out of the connection, run the Noise handshake, then drive
   `hyper::server::conn::http2::Builder` (h2c, no TLS) over it. Same for `/derp` plain mode and
   for the unix socket.
8. **The `controlbase`/`controlhttpserver` handshake is a Tailscale library.** Rust needs a
   `snow`-based implementation of the TS2021 Noise variant (`Noise_IK_25519_ChaChaPoly_BLAKE2s`
   with Tailscale's prologue/early-payload framing) plus the WebSocket upgrade path. This is
   the single largest protocol risk and is not portable from Go.
9. **`tailcfg` is a Go struct package with custom JSON, `views`, and `Clone` methods.** Every
   `MapResponse` field's presence/absence semantics matter (empty slice vs nil vs omitted).
   A Rust port needs `serde` types that reproduce `omitempty`-style behaviour *exactly* —
   see `emptyMapResponse` (`batcher.go:178-188`), which is a reflection-based "is everything
   but ControlTime zero" test on the hot path.
10. **Debounce/coalesce logic is subtle and stateful**: `CoalescePeerDeltas`,
    `DedupePolicyChanges`, `CollapseToFull`, `prependPending` retry ordering, the
    `trackedInitialMaps` counter, `partialPeers`. These encode hard-won bug fixes
    (issues #2924, #3346, #3382, #3385, #3410, #3688 are all cited in comments). They must be
    ported as a unit and tested with the concurrency suite
    (`hscontrol/mapper/batcher_concurrency_test.go`, 2,003 LOC; `batcher_test.go`, 3,738 LOC).
11. **`expirable.LRU` eviction callbacks run on the sweeper goroutine** and mutate
    `AuthRequest` state (`state.go:669-695`). In Rust, use `moka` with an expiry listener, and
    be careful that the listener does not deadlock against the map's own lock.
12. **`sync.OnceFunc` / `sync.OnceValues` everywhere** for idempotent stops — maps to
    `std::sync::Once` / `OnceLock`.
13. **fsnotify watchers + settle timers** (`util/watch.go`) — `notify` crate + `tokio::time`.
14. **`tsnet` inside the process** — see §8.6. There is no Rust equivalent; this feature
    almost certainly has to be dropped or redesigned.

---

## 10. Sizes — non-test Go lines per area

Measured with `git ls-files '<dir>/*.go' | grep -v '_test\.go$' | xargs wc -l`.

| Area | Non-test LOC | Files | Test LOC | Notes |
|---|---:|---:|---:|---|
| `hscontrol` **total (recursive)** | **73,501** | 188 | 164,465 | The server. |
| `hscontrol` root only | 7,421 | 20 | — | `noise.go` 1,241, `oidc.go` 1,250, `serve.go` 790, `auth.go` 593, `poll.go` 510, `debug.go` 473, `handlers.go` 460, `app.go` 420, `tls.go` 294, `tasks.go` 308, `router.go` 256, `embedded.go` 209, `tailsql.go` 199, `platform_config.go` 147, `realip.go` 121, `cors.go` 51, `metrics.go` 41, `testhooks.go` 58 |
| `hscontrol/policy/v2` | **11,624** | 9 | 28,623 | `types.go` 3,831, `policy.go` 2,667, `compiled.go` 1,359, `test.go` 1,073, `filter.go` 796, `sshtest.go` 790, `report.go` 783 |
| `hscontrol/state` | **9,956** | 12 | 21,697 | `state.go` 5,921, `node_store.go` 1,596, `policy.go` 737, `debug.go` 388, `ha_health.go` 261, `ping.go` 260, `client_update.go` 247, `maprequest.go` 192, `node_health.go` 157 |
| `hscontrol/types` (+`change`, `testcapture`) | **8,327** + 689 + 594 | 29 | 7,515 | `node.go` 1,668, `config.go` 1,328, `types_view.go` 653, `common.go` 530, `users.go` 530 |
| `hscontrol/api/headscale/v0` | **7,083** | 16 | 11,463 | `api.go` 1,148, `nodes.go` 1,123, `problem.go` 805, `authkeys.go` 526, `authrequests.go` 495, `users.go` 581, `policy.go` 398, `oauthclients.go` 405, `auth.go` 353, `server.go` 354, `apikeys.go` 330 |
| `hscontrol/db` | **6,412** | 19 | 9,889 | `db.go` 1,274, `preauth_keys.go` 720, `node.go` 664, `users.go` 473, `ip.go` 438, `api_key.go` 429, `oauth.go` 409, `migrate_credentials.go` 374, `versioncheck.go` 341 |
| `hscontrol/config` | **5,342** | 11 | 8,510 | `load.go` 1,718, `validate.go` 1,237, `reference.go` 549, `schema.go` 465, `nixos.go` 371 |
| `hscontrol/api/v1` | 3,040 | 11 | 107 | Deprecated; removed in 0.33. `nodes.go` 885, `api.go` 639 |
| `hscontrol/api/v2` | 2,985 | 9 | 223 | `devices.go` 809, `keys.go` 714, `api.go` 356, `acl.go` 333 |
| `hscontrol/mapper` | 2,755 | 4 | 13,510 | `batcher.go` 973, `node_conn.go` 735, `mapper.go` 608, `builder.go` 439 |
| `hscontrol/servertest` | 1,981 | 4 | 24,648 | `client.go` 1,093, `server.go` 568 |
| `hscontrol/util` (+`zlog`) | 1,657 + 420 | 24 | 2,336 | |
| `hscontrol/dns` | 1,535 | 5 | 1,527 | `provider.go` 581, `challenge.go` 305 |
| `hscontrol/templates` | 1,135 | 9 | 26 | |
| `hscontrol/derp` (+`server`) | 390 + 431 | 3 | 1,191 | |
| `hscontrol/offline` | 366 | 1 | 294 | |
| `hscontrol/policy` (facade) | 282 | 2 | — | `pm.go` 188, `policy.go` 94 |
| `hscontrol/policy/matcher` | 191 | 1 | 661 | |
| `hscontrol/policy/policyutil` | 179 | 2 | 1,440 | |
| `hscontrol/capver` | 248 | 3 | 29 | mostly generated |
| `hscontrol/scope` | 137 | 1 | 345 | |
| **Server-side subtotal (`hscontrol` + `cmd/headscale` + `cmdline`)** | **~91,000** | | ~205,000 | |
| `cmd/headscale` (all) | 6,629 | 26 | 23,754 | `cli` 6,355 (`nodes.go` 720, `api.go` 592, `users.go` 383, `policy.go` 352, `check.go` 326, `authkeys.go` 279, `authrequests.go` 248, `generate.go` 186, `debug.go` 181, `version.go` 127, `serve.go` 94), `cli/command` 2,493 (`api.go` 737, `problem.go` 764, `entities.go` 371, `command.go` 269), `mockoidc` 175 |
| `cmdline` | 10,578 | 32 | 17,047 | CLI framework; not server-side. |
| `gen/` | **29,646** | 2 | 0 | Machine-generated clients (v0 22,762 + v2 6,884). Do **not** port. |
| `client/` (+`shape`) | 966 + 349 | 4 | 942 | Go client wrapper. |
| `tools/` | 5,444 | 24 | 1,734 | `capver`, `configgen`, `bump`. |
| `integration/` | 10,770 | 24 | 27,849 | Docker-based integration harness. |

### Suggested sequencing

1. **Foundation (~6k LOC of Rust):** `types` (Node/User/Credential/AuthID/AuthRequest),
   `capver`, `scope`, `change.Change` + its algebra, config loader/validator. These are
   pure data + logic and unblock everything.
2. **Storage (~6k):** schema + migrations + the `IPAllocator`. SQLite first; Postgres later.
3. **Policy (~12k, the biggest single chunk):** HuJSON parse → model → compile → filter →
   reduce → matchers → SSH policy → policy tests. Fully unit-testable against the existing
   `hscontrol/policy/v2/testdata` golden trees.
4. **State (~10k):** `NodeStore` snapshot actor + `State` methods. Needs the lock-order
   discipline from §9.3.
5. **Mapper (~3k, highest bug density):** batcher + node_conn + builder. Port with the
   concurrency suite; this is where the 13,510 lines of batcher tests earn their keep.
6. **Control protocol (~3k + a Noise implementation):** `/key`, `/ts2021`, `/machine/register`,
   `/machine/map`, `/machine/ssh/action`, `/machine/set-dns`, `/machine/c2n-response`,
   ping. Needs `tailcfg` types and the zstd framing.
7. **DERP + STUN (~1k + a relay implementation):** `/derp` (plain + websocket), STUN, DERP map
   merge/shuffle/apply-policy, `/verify`, `/bootstrap-dns`.
8. **APIs (~13k):** v0 first (it is the future), v2 second, v1 last (deprecated — decide
   whether to port it at all).
9. **Extras:** OIDC, ACME/TLS, DNS-01 providers, extra records, templates, metrics, debug,
   offline, CLI. Skip TailSQL/tsnet or redesign it.

---

## Hardest parts, ranked

**1. The TS2021 Noise handshake and the tunnel transport
(`hscontrol/noise.go:94-284`).**
The whole control plane sits behind `controlhttpserver.AcceptHTTP`, which is a Tailscale
library implementing a specific Noise variant, an early-payload framing trick (a 9-byte
`\xff\xff\xffTS` header deliberately shaped so it cannot be mistaken for an HTTP/2 settings
frame), and a WebSocket upgrade path for browser/WASM clients. Then the accepted connection is
**hijacked out of the HTTP server** and given its own HTTP/2 server over
`netutil.NewOneConnListener`, with `SetUnencryptedHTTP2(true)` because Noise already encrypts.
Rust has no `http.Hijacker`, so hyper/axum must be bypassed entirely for this path: accept the
TCP stream, run `snow` with the right Noise pattern and prologue, then drive
`hyper::server::conn::http2` over the resulting stream. Every correctness detail — the
capability-version gate *inside* `earlyNoise` before any key use, the body-size limit that
exists because the handshake accepts any machine key, pinning `RemoteAddr` across the hijack,
per-tunnel read/idle timeouts with no write timeout — has to be reproduced exactly. Get this
wrong and nothing else matters.

**2. The map-stream delivery machinery
(`hscontrol/mapper/batcher.go`, `node_conn.go`, `hscontrol/poll.go`).**
This is ~2,800 lines of very dense, very stateful code whose comments are a catalogue of
production bugs: a delta must never be a stream's first frame (`pendingInitial`,
`errNoReadyConnections`); removals must lead in their own frame for clients before v1.104
(`withRemovals`); a full peer list is authoritative only when non-empty; an unchanged `Node` or
`SSHPolicy` must be stripped per connection because either forces a full client rebuild
(`withSelfDelta`/`withSSHPolicyDelta`); peer tracking must only be recorded after *confirmed*
delivery or `computePeerDiff` corrupts itself; a blocked newer stream supersedes its blocked
siblings; `inFlight` guarantees bundles never coexist so a non-FIFO mutex cannot reorder them;
`trackedInitialMaps` detects a second stream recording its map in the gap; pending backlogs
fold amortised and collapse to full past 256. The change algebra
(`types/change/change.go`: `CoalescePeerDeltas`, `DedupePolicyChanges`, `CollapseToFull`,
`prependPending` retry ordering) is a second, independent state machine. And the shutdown path
must interrupt a write blocked on HTTP/2 flow control *without* breaking a healthy stream
(`stopFromBatcher`'s 5 s write deadline). This is the part most likely to be subtly wrong in a
port, and the 13,510 lines of batcher tests are the specification.

**3. Policy compilation (`hscontrol/policy/v2`, 11,624 LOC).**
Not because any one piece is conceptually hard, but because it is a large, deeply
SaaS-behaviour-matching surface: HuJSON parsing with *placed* errors, a type system of ~30
alias types with custom unmarshalling, grants with `autogroup:self` and `via` that require
per-node expansion, companion capabilities (`Taildrive`→`TaildriveSharer`,
`Relay`→`RelayTarget`) emitted as reversed rules, node attributes and peer caps with
SaaS-matching emission conditions, SSH policy with principal lists, a policy-test engine
(`tests`/`sshTests`), `deephash`-based change detection, and an `Explain` renderer that API v0
uses to point at the offending line. Correctness here is defined by matching Tailscale SaaS
byte-for-byte in netmaps, and the only practical oracle is the existing golden test data.

**4. The NodeStore snapshot actor + State lock discipline
(`hscontrol/state/node_store.go`, `state.go`).**
A single writer goroutine batches writes, rebuilds peer adjacency through the policy manager
*on the writer goroutine*, and swaps an immutable snapshot atomically so reads never block.
`State` layers 12 mutexes on top with a documented global order
(registration lock → `policyMu` → `ownersMu` → rest) that exists because the operations are
genuinely cross-cutting: a login must claim an auth request, take the machine's registration
lock, take `policyMu`, then `ownersMu`, then persist. `persistMu`/`publishing` exist so the DB
converges on the NodeStore rather than being clobbered by a stale snapshot. A tokio port has to
redesign this — probably as a single owning task with an `ArcSwap` snapshot and per-command
`oneshot` replies — while preserving the batching trade (100 writes / 500 ms) that keeps
peer-map rebuilds amortised.

**5. `tailcfg` fidelity.**
165 non-test import sites. Every `MapResponse`/`Node`/`PeerChange`/`FilterRule` field's
presence semantics matter: nil vs empty slice vs omitted mean different things to different
client versions, `emptyMapResponse` is a reflection-based "is everything but `ControlTime`
zero" test on the hot path, `PeerChange` has no field for `Hostinfo` or `Expired` (so some
changes *must* send the whole node — see `NodeKeyRotated`'s doc comment), and capability
versions gate emit paths that will panic at startup once the floor moves
(`capver.CanOldCodeBeCleanedUp`). A Rust port needs serde types that reproduce Go's
`omitempty`/`omitzero` behaviour exactly, plus a regenerated capability-version table.

**6. Embedded DERP + STUN (`hscontrol/derp/server`, 431 LOC of glue + a whole relay).**
The glue is small; the dependency is not. `tailscale.com/derp/derpserver` implements the relay
frame protocol, client verification, and mesh; `net/stunserver` implements STUN. The port needs
both, plus the plain-`Upgrade: DERP` 101 handshake (including `Derp-Fast-Start`), the
WebSocket-with-`derp`-subprotocol variant (compression disabled), the `derp-verify` URL scheme
hack that routes client verification through `http.DefaultTransport`, and the deterministic
per-tailnet node shuffle that clients depend on (a reorder closes their home relay). Plus
`/bootstrap-dns` and the probe endpoints.

**7. Shutdown ordering and the shared drain deadline (`hscontrol/serve.go:126-299`,
`713-730`).**
Sixteen deferred stops in a specific reverse order, all sharing one 25 s deadline whose clock
starts at the first stop that asks: tasks/policy-watch/GC first (they call `Change` and write
state), then the HTTP servers, then DERP and map sessions, then ACME challenge cleanup and
OIDC, and state last (after a 10 s-capped `VACUUM`). The map-session stop alone is a five-step
dance (refuse new sessions → close the batcher → wait for open streams to save → close the
Noise tunnels → wait for in-flight tunnel requests). There is no `defer` in Rust; this must
become an explicit, testable shutdown ladder, and getting the order wrong produces
use-after-close writes to the database.

**8. OAuth scopes, credential storage and the three-API auth matrix.**
Four credential kinds in one table with sparse columns, SHA-256 hashes plus a legacy
bcrypt/Argon2id upgrade path, prefix-based kind discrimination (so a scoped token can never be
mistaken for an all-access key), a scope vocabulary with a non-trivial `Grants` predicate
(`all` ⊇ everything, `all:read` ⊇ every `:read`, a write scope ⊇ its own `:read`), seven
token rules that refuse OAuth tokens things their scopes allow, per-parameter scope additions,
and three different auth middlewares (v1 pure gate, v2 basic-or-bearer + scope, v0
declared-access with an undeclared-means-refused default) plus a socket that bypasses all of
them. v0's `register` panics if an operation forgets to declare access — a deliberate
fail-closed design that must survive the port.

**9. TailSQL / the embedded tsnet node (`hscontrol/embedded.go`, `tailsql.go`).**
A complete Tailscale client (WireGuard, magicsock, DERP, netstack, LocalAPI, IPN bus) running
inside the server process, joined to its own tailnet over an in-memory listener, with
self-minted 5-minute pre-auth keys and an auto-rejoin watch loop. There is no Rust equivalent
of `tsnet`. This must be dropped or fundamentally redesigned (e.g. a separate sidecar, or a
read-only SQL endpoint authenticated as a normal API operation).

**10. ACME DNS-01 for node certificates (`hscontrol/dns/*`, 1,535 LOC + 7 libdns providers).**
Seven compiled-in providers with per-provider required-setting and env-fallback tables,
`file:`-indirected settings (including non-string ones read as JSON), an `Isolator` contract
that stops one node publishing another's challenge through a shared acme-dns registration, an
acme-dns wrapper that serialises updates 1.1 s apart because the service overwrites on
same-second stamps, a propagation checker that queries *every* authoritative nameserver (and
never the system resolver, which would answer for MagicDNS itself), per-node challenge caps
with timers, and a shutdown path that removes pending TXT records. Plus certmagic for
headscale's own certificate with three challenge types and a SIGHUP-reloadable file path.
Mechanically tedious, security-sensitive, and easy to get subtly wrong.

**11. The OIDC registration-confirm interstitial (`hscontrol/oidc.go`, 1,250 LOC).**
A two-phase flow: the callback resolves identity and stores a `PendingRegistrationConfirmation`
with a one-shot CSRF token in both a cookie and a hidden form field, and only the confirm POST
finalises the registration or SSH check. Combined with the SSH check-mode auth sessions
(`noise.go:442-808`) — which block a request for up to the register-cache expiry, must survive
supersession, must consume a verdict exactly once, and must re-decide if the policy changed
while the user was authenticating — this is the most intricate request-scoped state machine in
the server.

**12. The config loader (`hscontrol/config`, 5,342 LOC).**
Not conceptually hard but full of behaviour an operator will notice: koanf layering, five
accepted file formats with two rejected-by-name, a six-directory search order, key matching
only as written in lower case with per-open-map case rules, dotted-key expansion, ~60 removed
keys with migration hints, unknown-key rejection, YAML-AST-derived line/column errors that must
not quote secret values, `null`-means-clear-default semantics, `file:` secrets, and a
generated reference/schema used by `generate config` and `GET /api/headscale/v0/config`. A Rust
port will want `figment` or `config-rs` plus a hand-written validator; the *error messages* are
part of the product.
