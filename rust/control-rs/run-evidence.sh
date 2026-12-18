#!/usr/bin/env bash
# Reproduce the evidence against a real tailscaled: the control server of
# this crate, an in-memory state, a client that logs in with a pre-auth key,
# joins the netmap and stays on the long poll — then restarts and
# re-registers with no auth key at all, as every tailscaled restart does.
#
#   ./run-evidence.sh                 # port 18080, keep-alive every 5 s
#   PORT=19090 ./run-evidence.sh
#
# Everything runs in userspace: no root, no TUN, nothing changed outside this
# directory and a temporary work directory that is removed on exit.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-18080}"
AUTHKEY="${AUTHKEY:-hskey-auth-evidence-0123456789ab-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff}"
KEEPALIVE="${KEEPALIVE:-5}"
EV="$HERE/evidence"
WORK="$(mktemp -d)"
SOCK="$WORK/tailscaled.sock"
STATE="$WORK/tailscaled.state"
TAILSCALED="${TAILSCALED:-/opt/homebrew/bin/tailscaled}"
TAILSCALE="${TAILSCALE:-/opt/homebrew/bin/tailscale}"

cleanup() {
  set +e
  [[ -n "${TS_PID:-}" ]] && kill "$TS_PID" 2>/dev/null
  [[ -n "${SERVER_PID:-}" ]] && kill "$SERVER_PID" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "== building"
cargo build --release --manifest-path "$HERE/Cargo.toml"

echo "== resetting"
rm -rf "$EV"
mkdir -p "$EV/mapresponses"

echo "== starting the control server on 127.0.0.1:$PORT"
"$HERE/target/release/control-rs-server" \
  --listen "127.0.0.1:$PORT" \
  --auth-key "$AUTHKEY" \
  --key-file "$WORK/noise_private.key" \
  --dump-dir "$EV/mapresponses" \
  --keep-alive-secs "$KEEPALIVE" \
  2>"$EV/server.log" &
SERVER_PID=$!
for _ in $(seq 1 40); do
  curl -fsS "http://127.0.0.1:$PORT/key?v=150" >/dev/null 2>&1 && break
  sleep 0.25
done

echo "== /key"
curl -sS "http://127.0.0.1:$PORT/key?v=150" | tee "$EV/key.json"
echo
echo -n "GET /key?v=100 -> " | tee "$EV/key-too-old.txt"
curl -sS -o "$EV/key-too-old.body" -w '%{http_code}\n' "http://127.0.0.1:$PORT/key?v=100" | tee -a "$EV/key-too-old.txt"
cat "$EV/key-too-old.body" >> "$EV/key-too-old.txt"; rm -f "$EV/key-too-old.body"
{
  echo "noise_private.key: $(cut -c1-8 "$WORK/noise_private.key")… (mode $(stat -f '%Lp' "$WORK/noise_private.key"))"
} | tee "$EV/control-key.txt"

echo "== starting tailscaled (userspace)"
"$TAILSCALED" --tun=userspace-networking --socket="$SOCK" --state="$STATE" --verbose=1 \
  >"$EV/tailscaled.log" 2>&1 &
TS_PID=$!
for _ in $(seq 1 40); do [[ -S "$SOCK" ]] && break; sleep 0.25; done
[[ -S "$SOCK" ]] || { echo "tailscaled's socket never appeared; see $EV/tailscaled.log"; exit 1; }

wait_running() {
  for _ in $(seq 1 80); do
    state="$("$TAILSCALE" --socket="$SOCK" status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("BackendState",""))' 2>/dev/null || true)"
    [[ "$state" == "Running" ]] && return 0
    sleep 0.25
  done
  echo "tailscaled never reached Running (last: $state)"; return 1
}

echo "== tailscale up (pre-auth key)"
"$TAILSCALE" --socket="$SOCK" up \
  --login-server "http://127.0.0.1:$PORT" \
  --hostname=golden-1 \
  --authkey="$AUTHKEY" >"$EV/tailscale-up.txt" 2>&1 || true
cat "$EV/tailscale-up.txt"
wait_running

echo "== letting two keep-alives pass ($((KEEPALIVE * 2 + 12)) s)"
sleep $((KEEPALIVE * 2 + 12))

echo "== tailscale status"
"$TAILSCALE" --socket="$SOCK" status | tee "$EV/status.txt"
"$TAILSCALE" --socket="$SOCK" status --json >"$EV/status.json"
"$TAILSCALE" --socket="$SOCK" debug netmap >"$EV/tailscale-debug-netmap.json"

echo "== restart: tailscaled comes back with no auth key"
kill "$TS_PID" 2>/dev/null || true
wait "$TS_PID" 2>/dev/null || true
"$TAILSCALED" --tun=userspace-networking --socket="$SOCK" --state="$STATE" --verbose=1 \
  >>"$EV/tailscaled.log" 2>&1 &
TS_PID=$!
for _ in $(seq 1 40); do [[ -S "$SOCK" ]] && break; sleep 0.25; done
wait_running
sleep $((KEEPALIVE + 2))
"$TAILSCALE" --socket="$SOCK" status | tee "$EV/status-after-restart.txt"
"$TAILSCALE" --socket="$SOCK" status --json >"$EV/status-after-restart.json"

echo "== the map responses the server dumped"
find "$EV/mapresponses" -type f | sort | sed "s|$EV/||" | tee "$EV/mapresponses.txt"
echo "keep-alives written: $(grep -c "a keep-alive" "$EV/server.log" || true)"
grep -E 'a register request|a map request|the node re-registered|unsupported|refused' "$EV/server.log" | head -20 | tee "$EV/server-requests.txt"

echo "== versions"
{
  echo "tailscale: $("$TAILSCALE" version | head -1)"
  echo "cargo:     $(cargo --version)"
  echo "rustc:     $(rustc --version)"
  echo "date:      $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} | tee "$EV/versions.txt"

echo "== the shape of the netmap, against the Go server's"
python3 "$HERE/compare-netmap.py" "$EV" "$HERE/../golden/corpus" | tee "$EV/netmap-shape.txt"

echo
echo "evidence written to $EV"
ls -la "$EV"
