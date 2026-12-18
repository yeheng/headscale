#!/usr/bin/env bash
# Reproduce the spike end to end against a real tailscaled, and drop the
# evidence into ./evidence/.
#
#   ./run-evidence.sh            # uses port 18080 and auth key spike-auth-key
#   PORT=19090 AUTHKEY=abc ./run-evidence.sh
#
# Everything runs in userspace; no root, no TUN, no changes outside this
# directory (plus /tmp/spike-ts.{sock,state}).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-18080}"
AUTHKEY="${AUTHKEY:-spike-auth-key}"
HOSTNAME_="${HOSTNAME_:-spike-1}"
SOCK=/tmp/spike-ts.sock
STATE=/tmp/spike-ts.state
EV="$HERE/evidence"
TAILSCALED=/opt/homebrew/bin/tailscaled
TAILSCALE=/opt/homebrew/bin/tailscale

cleanup() {
  set +e
  [[ -n "${TS_PID:-}" ]] && kill "$TS_PID" 2>/dev/null
  [[ -n "${SPIKE_PID:-}" ]] && kill "$SPIKE_PID" 2>/dev/null
  wait 2>/dev/null
}
trap cleanup EXIT

echo "== building"
cargo build --release --manifest-path "$HERE/Cargo.toml"

echo "== resetting state"
pkill -f "$HERE/target/release/spike" 2>/dev/null || true
pkill -f "socket=$SOCK" 2>/dev/null || true
sleep 1
rm -f "$SOCK" "$STATE"
rm -rf "$EV"
mkdir -p "$EV"

echo "== starting spike on 127.0.0.1:$PORT"
"$HERE/target/release/spike" \
  --listen "127.0.0.1:$PORT" \
  --auth-key "$AUTHKEY" \
  --keepalive-secs 10 \
  --log-file "$EV/spike.log" \
  >/tmp/spike.stdout 2>&1 &
SPIKE_PID=$!
sleep 1

echo "== starting tailscaled (userspace)"
"$TAILSCALED" --tun=userspace-networking --socket="$SOCK" --state="$STATE" --verbose=1 \
  >"$EV/tailscaled.log" 2>&1 &
TS_PID=$!
for _ in $(seq 1 40); do [[ -S "$SOCK" ]] && break; sleep 0.25; done
[[ -S "$SOCK" ]] || { echo "tailscaled socket never appeared; see $EV/tailscaled.log"; exit 1; }

echo "== tailscale up (pre-auth key, no interactive login)"
"$TAILSCALE" --socket="$SOCK" up \
  --login-server "http://127.0.0.1:$PORT" \
  --hostname="$HOSTNAME_" \
  --authkey="$AUTHKEY" \
  >"$EV/tailscale-up.txt" 2>&1
cat "$EV/tailscale-up.txt"

echo "== waiting for the long poll to settle (and for at least one keep-alive)"
sleep 14

echo "== tailscale status"
"$TAILSCALE" --socket="$SOCK" status | tee "$EV/status.txt"
"$TAILSCALE" --socket="$SOCK" status --json >"$EV/status.json"

echo "== restart phase: tailscaled restarts and re-registers with no auth key"
kill "$TS_PID" 2>/dev/null || true
wait "$TS_PID" 2>/dev/null || true
"$TAILSCALED" --tun=userspace-networking --socket="$SOCK" --state="$STATE" --verbose=1 \
  >>"$EV/tailscaled.log" 2>&1 &
TS_PID=$!
for _ in $(seq 1 40); do [[ -S "$SOCK" ]] && break; sleep 0.25; done
sleep 8
"$TAILSCALE" --socket="$SOCK" status | tee "$EV/status-after-restart.txt"
"$TAILSCALE" --socket="$SOCK" status --json >"$EV/status-after-restart.json"

echo "== versions"
{
  echo "tailscale: $("$TAILSCALE" version | head -1)"
  echo "cargo:     $(cargo --version)"
  echo "rustc:     $(rustc --version)"
  echo "date:      $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} | tee "$EV/versions.txt"

echo "== extracting the wire payloads the log recorded"
python3 - "$EV" <<'PY'
import json, pathlib, re, sys

ev = pathlib.Path(sys.argv[1])
log = (ev / "spike.log").read_text()

def grab(pattern, out):
    m = re.search(pattern, log)
    if not m:
        print(f"!! no match for {out}; see spike.log")
        return
    (ev / out).write_text(json.dumps(json.loads(m.group(1)), indent=2) + "\n")
    print(f"wrote {out}")

grab(r"register request \(\d+ bytes\): (\{.*\})", "register-request.json")
grab(r"register response \(\d+ bytes\): (\{.*\})", "register-response.json")
grab(r"map request \(\d+ bytes\): (\{.*\})", "map-request.json")
grab(r"map response #1 \(\d+ bytes json\): (\{.*\})", "map-response-1.json")
PY

echo
echo "evidence written to $EV"
ls -la "$EV"
