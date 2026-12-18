#!/bin/sh
# Build the golden corpus: the exact JSON the Go headscale puts on the wire for
# the Tailscale control protocol.
#
# Nothing here is written by hand: every file in rust/golden/corpus comes from
# the Go server (rust/harness/bin/headscale-original) or from a real
# tailscaled 1.106.3 running in userspace mode.
#
# Usage:
#   rust/golden/make-corpus.sh [scenario ...]
#
#   scenarios:  simple  rich      (default: both)
#
# Environment:
#   HEADSCALE_BIN   path to the Go binary
#                   (default: rust/harness/bin/headscale-original)
#   TAILSCALED      path to tailscaled  (default: /opt/homebrew/bin/tailscaled)
#   TAILSCALE       path to tailscale   (default: /opt/homebrew/bin/tailscale)
#   GOLDEN_OUT      where the corpus goes (default: rust/golden/corpus)
#   GOLDEN_KEEP_WORK=1  keep the work directory for debugging
#
# The script is re-runnable: it starts from an empty database, an empty
# policy and an empty dump directory every time, and it replaces the corpus
# it writes. It touches nothing outside this repository and /tmp.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=$(CDPATH= cd -- "${HERE}/../.." && pwd)

BIN="${HEADSCALE_BIN:-${REPO}/rust/harness/bin/headscale-original}"
TAILSCALED="${TAILSCALED:-/opt/homebrew/bin/tailscaled}"
TAILSCALE="${TAILSCALE:-/opt/homebrew/bin/tailscale}"
OUT="${GOLDEN_OUT:-${HERE}/corpus}"
DERP_MAP="${REPO}/rust/harness/derp-map.json"

if [ ! -x "$BIN" ]; then
	echo "the Go binary is missing: $BIN" >&2
	echo "build it with: rust/harness/build-original.sh" >&2
	exit 1
fi

if [ ! -x "$TAILSCALED" ] || [ ! -x "$TAILSCALE" ]; then
	echo "tailscaled/tailscale are missing: $TAILSCALED $TAILSCALE" >&2
	exit 1
fi

WORK_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/headscale-golden.XXXXXX")

SERVER_PID=""
CLIENT_PID=""

cleanup() {
	stop_client
	stop_server
	if [ "${GOLDEN_KEEP_WORK:-0}" = "1" ]; then
		echo "work directory kept: $WORK_ROOT" >&2
	else
		rm -rf "$WORK_ROOT"
	fi
}
trap cleanup EXIT INT TERM

say() {
	echo "==> $*"
}

die() {
	echo "make-corpus.sh: $*" >&2
	exit 1
}

# free_port prints a TCP port nothing listens on right now.
free_port() {
	if command -v python3 >/dev/null 2>&1; then
		python3 - <<-'PY'
			import socket
			s = socket.socket()
			s.bind(("127.0.0.1", 0))
			print(s.getsockname()[1])
			s.close()
		PY
	else
		echo $((20000 + $$ % 20000))
	fi
}

# ---------------------------------------------------------------- server ----

# start_server <workdir> starts the Go server on a free port, with the
# MapResponse dump hook on, and waits until it answers.
start_server() {
	srv_work=$1
	srv_port=$2
	mkdir -p "${srv_work}/dumps"

	# The server reads the configuration file of the directory it runs in,
	# when there is one. It runs in its own work directory, so a config.yaml
	# lying around in the repository cannot change what it serves.
	cd "$srv_work"

	HEADSCALE_SERVER_URL="http://127.0.0.1:${srv_port}"
	HEADSCALE_LISTEN_ADDR="127.0.0.1:${srv_port}"
	HEADSCALE_METRICS_LISTEN_ADDR=""
	HEADSCALE_UNIX_SOCKET="${srv_work}/headscale.sock"
	HEADSCALE_UNIX_SOCKET_PERMISSION="0770"
	HEADSCALE_NOISE_PRIVATE_KEY_PATH="${srv_work}/noise_private.key"
	HEADSCALE_PREFIXES_V4="100.64.0.0/10"
	HEADSCALE_PREFIXES_V6="fd7a:115c:a1e0::/48"
	HEADSCALE_DERP_URLS="[]"
	HEADSCALE_DERP_PATHS="${srv_work}/derp-map.json"
	HEADSCALE_DERP_AUTO_UPDATE_ENABLED="false"
	HEADSCALE_DERP_SERVER_ENABLED="false"
	HEADSCALE_POLICY_MODE="file"
	HEADSCALE_POLICY_PATH="${srv_work}/policy.hujson"
	HEADSCALE_DISABLE_CHECK_UPDATES="true"
	HEADSCALE_LOG_LEVEL="trace"
	HEADSCALE_LOG_FORMAT="json"
	HEADSCALE_DATABASE_TYPE="sqlite"
	HEADSCALE_DATABASE_SQLITE_PATH="${srv_work}/db.sqlite"
	HEADSCALE_DEBUG_DUMP_MAPRESPONSE_PATH="${srv_work}/dumps"
	export HEADSCALE_SERVER_URL HEADSCALE_LISTEN_ADDR HEADSCALE_METRICS_LISTEN_ADDR
	export HEADSCALE_UNIX_SOCKET HEADSCALE_UNIX_SOCKET_PERMISSION
	export HEADSCALE_NOISE_PRIVATE_KEY_PATH
	export HEADSCALE_PREFIXES_V4 HEADSCALE_PREFIXES_V6
	export HEADSCALE_DERP_URLS HEADSCALE_DERP_PATHS
	export HEADSCALE_DERP_AUTO_UPDATE_ENABLED HEADSCALE_DERP_SERVER_ENABLED
	export HEADSCALE_POLICY_MODE HEADSCALE_POLICY_PATH
	export HEADSCALE_DISABLE_CHECK_UPDATES
	export HEADSCALE_LOG_LEVEL HEADSCALE_LOG_FORMAT
	export HEADSCALE_DATABASE_TYPE HEADSCALE_DATABASE_SQLITE_PATH
	export HEADSCALE_DEBUG_DUMP_MAPRESPONSE_PATH

	"$BIN" serve >"${srv_work}/server.log" 2>&1 &
	SERVER_PID=$!

	i=0
	while [ "$i" -lt 120 ]; do
		if curl -sf -o /dev/null "http://127.0.0.1:${srv_port}/health"; then
			return 0
		fi
		if ! kill -0 "$SERVER_PID" 2>/dev/null; then
			cat "${srv_work}/server.log" >&2
			die "the server died before it was ready"
		fi
		i=$((i + 1))
		sleep 0.5
	done
	cat "${srv_work}/server.log" >&2
	die "the server did not become ready"
}

stop_server() {
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
		SERVER_PID=""
	fi
}

# cli runs the server's own command line over the unix socket.
cli() {
	"$BIN" "$@"
}

# ---------------------------------------------------------------- client ----

# start_client <workdir> <tag> starts tailscaled in userspace mode. The tag
# keeps the sockets, the states and the logs of several clients apart.
start_client() {
	cli_work=$1
	cli_tag=$2
	sock="${cli_work}/tailscaled-${cli_tag}.sock"
	rm -f "$sock"
	rm -rf "${cli_work}/tailscaled-${cli_tag}.state"

	"$TAILSCALED" --tun=userspace-networking --socket="$sock" \
		--state="${cli_work}/tailscaled-${cli_tag}.state" \
		>"${cli_work}/tailscaled-${cli_tag}.log" 2>&1 &
	case "$cli_tag" in
	1) CLIENT_PID=$! ;;
	*) CLIENT_PID2=$! ;;
	esac

	i=0
	while [ "$i" -lt 60 ]; do
		if "$TAILSCALE" --socket="$sock" status --json >/dev/null 2>&1; then
			return 0
		fi
		i=$((i + 1))
		sleep 0.5
	done
	cat "${cli_work}/tailscaled-${cli_tag}.log" >&2
	die "tailscaled did not come up"
}

stop_client() {
	if [ -n "$CLIENT_PID" ]; then
		kill "$CLIENT_PID" 2>/dev/null || true
		wait "$CLIENT_PID" 2>/dev/null || true
		CLIENT_PID=""
	fi
	if [ -n "${CLIENT_PID2:-}" ]; then
		kill "$CLIENT_PID2" 2>/dev/null || true
		wait "$CLIENT_PID2" 2>/dev/null || true
		CLIENT_PID2=""
	fi
}

# login <workdir> <tag> <key> <hostname> [extra tailscale up flags...]
login() {
	cli_work=$1
	cli_tag=$2
	key=$3
	hostname=$4
	shift 4
	"$TAILSCALE" --socket="${cli_work}/tailscaled-${cli_tag}.sock" up \
		--login-server "$HEADSCALE_SERVER_URL" \
		--authkey "$key" \
		--hostname "$hostname" \
		"$@" 2>&1 || true
}

# wait_node_up <workdir> <tag> waits until the client holds a node and its
# netmap.
wait_node_up() {
	cli_work=$1
	cli_tag=$2
	i=0
	while [ "$i" -lt 120 ]; do
		if "$TAILSCALE" --socket="${cli_work}/tailscaled-${cli_tag}.sock" status --json \
			>"${cli_work}/status-${cli_tag}.json" 2>/dev/null; then
			if grep -q '"BackendState": "Running"' "${cli_work}/status-${cli_tag}.json"; then
				return 0
			fi
		fi
		i=$((i + 1))
		sleep 0.5
	done
	cat "${cli_work}/tailscaled-${cli_tag}.log" >&2
	die "the node did not come up"
}

# netmap <workdir> <tag> writes the client's own view of the netmap.
netmap() {
	cli_work=$1
	cli_tag=$2
	"$TAILSCALE" --socket="${cli_work}/tailscaled-${cli_tag}.sock" debug netmap \
		>"${cli_work}/netmap-${cli_tag}.json" 2>/dev/null || true
}

# --------------------------------------------------------------- collect ----

# collect <workdir> <outdir> copies what the server and the clients wrote.
collect() {
	col_work=$1
	col_out=$2
	rm -rf "$col_out"
	mkdir -p "$col_out"

	# The MapResponses, exactly as the server wrote them.
	mkdir -p "${col_out}/mapresponses"
	if [ -d "${col_work}/dumps" ]; then
		cp -R "${col_work}/dumps/." "${col_out}/mapresponses/"
	fi

	# The first client's view and log.
	mkdir -p "${col_out}/client"
	cp "${col_work}/status-1.json" "${col_out}/client/tailscale-status.json"
	cp "${col_work}/tailscaled-1.log" "${col_out}/client/tailscaled.log"
	if [ -f "${col_work}/netmap-1.json" ]; then
		cp "${col_work}/netmap-1.json" "${col_out}/client/tailscale-debug-netmap.json"
	fi

	# The second client's view and log, when there is one.
	if [ -f "${col_work}/status-2.json" ]; then
		mkdir -p "${col_out}/client2"
		cp "${col_work}/status-2.json" "${col_out}/client2/tailscale-status.json"
		cp "${col_work}/tailscaled-2.log" "${col_out}/client2/tailscaled.log"
		if [ -f "${col_work}/netmap-2.json" ]; then
			cp "${col_work}/netmap-2.json" "${col_out}/client2/tailscale-debug-netmap.json"
		fi
	fi

	# The server's log, and the RegisterResponse it wrote in it.
	cp "${col_work}/server.log" "${col_out}/server.log"
	extract_register "${col_work}/server.log" "${col_out}/register-response.json" "reg.resp"
	extract_register "${col_work}/server.log" "${col_out}/register-request.json" "reg.req"
}

# extract_register <server log> <out file> <field> writes the raw JSON value
# the server logged under <field>, byte for byte as the server wrote it. The
# first value goes to <out file>, the next ones to <out file> with -2, -3 ...
# before the extension.
extract_register() {
	reg_log=$1
	reg_out=$2
	reg_field=$3

	if command -v python3 >/dev/null 2>&1; then
		python3 - "$reg_log" "$reg_out" "$reg_field" <<'PY'
import json
import os
import sys

log, out, field = sys.argv[1], sys.argv[2], sys.argv[3]
key = '"%s":' % field
dec = json.JSONDecoder()
base, ext = os.path.splitext(out)

with open(log, "r", encoding="utf-8", errors="replace") as fh:
    data = fh.read()

found = 0
for line in data.splitlines():
    i = line.find(key)
    if i < 0:
        continue
    text = line[i + len(key):].lstrip()
    # The raw bytes of the value, as the server wrote them.
    _, end = dec.raw_decode(text)
    found += 1
    path = out if found == 1 else "%s-%d%s" % (base, found, ext)
    with open(path, "wb") as out_fh:
        out_fh.write(text[:end].encode())
        out_fh.write(b"\n")
sys.exit(0 if found else 1)
PY
	else
		: >"$reg_out"
	fi
}

# ------------------------------------------------------------- scenarios ----

# simple: one user, one pre-auth key, one real node. The corpus of the
# smallest thing the server can be asked for.
scenario_simple() {
	work="${WORK_ROOT}/simple"
	out="${OUT}/simple"
	mkdir -p "$work"

	say "simple: server"
	port=$(free_port)
	cat >"${work}/policy.hujson" <<-'EOF'
		{
		  "acls": [
		    {
		      "action": "accept",
		      "src": ["*"],
		      "dst": ["*:*"]
		    }
		  ]
		}
	EOF
	cp "$DERP_MAP" "${work}/derp-map.json"
	start_server "$work" "$port"

	say "simple: user and pre-auth key"
	cli users create alice
	cli auth keys create alice --expiry 24h >"${work}/authkey.txt"
	key=$(grep -o 'hskey-auth-[a-z0-9-]*' "${work}/authkey.txt" | head -1)
	[ -n "$key" ] || die "no pre-auth key came back"

	say "simple: client"
	start_client "$work" 1
	login "$work" 1 "$key" golden-1
	wait_node_up "$work" 1
	sleep 3

	say "simple: the client's netmap"
	netmap "$work" 1

	stop_client
	stop_server
	collect "$work" "$out"
	say "simple: written to ${out}"
}

# rich: the same, plus a second node (a peer), a tagged node and a node with
# approved routes, all made with the server's own command line before the
# client connects. A policy reload at the end makes the server send a policy
# response too.
scenario_rich() {
	work="${WORK_ROOT}/rich"
	out="${OUT}/rich"
	mkdir -p "$work"

	say "rich: server"
	port=$(free_port)
	cat >"${work}/policy.hujson" <<-'EOF'
		{
		  "groups": {
		    "group:admins": ["alice@", "bob@"]
		  },
		  "tagOwners": {
		    "tag:server": ["group:admins"]
		  },
		  "acls": [
		    {
		      "action": "accept",
		      "src": ["*"],
		      "dst": ["*:*"]
		    }
		  ]
		}
	EOF
	cp "$DERP_MAP" "${work}/derp-map.json"
	start_server "$work" "$port"

	say "rich: users and pre-auth key"
	cli users create alice
	cli users create bob
	cli auth keys create alice --expiry 24h >"${work}/authkey.txt"
	key=$(grep -o 'hskey-auth-[a-z0-9-]*' "${work}/authkey.txt" | head -1)
	[ -n "$key" ] || die "no pre-auth key came back"

	say "rich: a second node with routes, and a tagged node"
	id2="hskey-authreq-$(openssl rand -hex 12)"
	id3="hskey-authreq-$(openssl rand -hex 12)"
	cli debug create-node --name golden-2 --key "$id2" --route 10.0.0.0/8,192.168.0.0/24
	cli auth register "$id2" alice
	cli debug create-node --name golden-3 --key "$id3"
	cli auth register "$id3" alice
	cli nodes tags set golden-3 tag:server --force
	cli nodes routes set golden-2 10.0.0.0/8,192.168.0.0/24
	cli nodes list

	say "rich: client"
	start_client "$work" 1
	login "$work" 1 "$key" golden-1 --accept-routes=true
	wait_node_up "$work" 1
	sleep 3

	say "rich: the client's netmap"
	netmap "$work" 1

	say "rich: a second client of another user, so the first sees a peer"
	cli auth keys create bob --expiry 24h >"${work}/authkey-bob.txt"
	key2=$(grep -o 'hskey-auth-[a-z0-9-]*' "${work}/authkey-bob.txt" | head -1)
	[ -n "$key2" ] || die "no pre-auth key came back"
	start_client "$work" 2
	login "$work" 2 "$key2" golden-4
	wait_node_up "$work" 2
	sleep 5
	netmap "$work" 2

	say "rich: a policy change, so the server sends a policy response"
	cat >"${work}/policy.hujson" <<-'EOF'
		{
		  "groups": {
		    "group:admins": ["alice@", "bob@"]
		  },
		  "tagOwners": {
		    "tag:server": ["group:admins"]
		  },
		  "acls": [
		    {
		      "action": "accept",
		      "src": ["group:admins"],
		      "dst": ["*:*"]
		    }
		  ],
		  "ssh": [
		    {
		      "action": "accept",
		      "src": ["autogroup:member"],
		      "dst": ["autogroup:self"],
		      "users": ["autogroup:nonroot", "root"]
		    }
		  ]
		}
	EOF
	cli policy reload
	sleep 5

	stop_client
	stop_server
	collect "$work" "$out"
	say "rich: written to ${out}"
}

# ------------------------------------------------------------------ main ----

scenarios="$*"
if [ -z "$scenarios" ]; then
	scenarios="simple rich"
fi

mkdir -p "$OUT"

for scenario in $scenarios; do
	case "$scenario" in
	simple) scenario_simple ;;
	rich) scenario_rich ;;
	*) die "unknown scenario: $scenario" ;;
	esac
done

say "the corpus is in ${OUT}"
find "$OUT" -type f | sort
