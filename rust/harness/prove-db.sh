#!/bin/sh
# The two-way proof of `rust/state-rs`: the database layer of the Rust port
# against the original.
#
#   1. read:  the seed database, which the original wrote, dumped by this
#             crate and by `goread` — the two dumps have to be identical;
#   2. write: a copy of the seed this crate writes rows into, dumped by both —
#             the original has to read back what the port wrote;
#   3. boot:  the original `headscale serve` starts on that database and
#             answers the CLI reads, so the rows are not only readable, they
#             are rows the server accepts.
#
# `prove-db-pg.sh` is the same proof on PostgreSQL.
#
# Usage: rust/harness/prove-db.sh
#
# Environment:
#   WORK        the directory to work in (default rust/harness/prove-db)
#   SKIP_BUILD  1 to use the binaries already built
#   DUMP        the `dump` example to run (default the crate's own build)
#   WRITE       the `write` example to run (default the crate's own build)
#   GOREAD      the Go reader to run (default a fresh build of rust/harness/goread)
#   PORT        the port the original serves on (default 18099)
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=$(CDPATH= cd -- "${HERE}/../.." && pwd)
WORK="${WORK:-${HERE}/prove-db}"
PORT="${PORT:-18099}"
STATE_RS="${REPO}/rust/state-rs"
ORIGINAL="${HERE}/bin/headscale-original"
DUMP="${DUMP:-${STATE_RS}/target/debug/examples/dump}"
WRITE="${WRITE:-${STATE_RS}/target/debug/examples/write}"

rm -rf "$WORK"
mkdir -p "$WORK"

say() { printf '\n== %s ==\n' "$1"; }

fail() {
	printf 'FAIL: %s\n' "$1" >&2
	exit 1
}

if [ "${SKIP_BUILD:-0}" != "1" ]; then
	say "building"

	(cd "$STATE_RS" && cargo build --examples)
	[ -x "$ORIGINAL" ] || sh "${HERE}/build-original.sh"
fi

# The Go side of the proof is built unless one is given: it does not depend on
# the crate, so `SKIP_BUILD=1` still gets a fresh reader.
if [ -n "${GOREAD:-}" ]; then
	:
else
	(cd "${HERE}/goread" && GOFLAGS=-mod=mod GOPROXY="${GOPROXY:-off}" \
		go build -o "${WORK}/goread" .)
	GOREAD="${WORK}/goread"
fi

[ -x "$GOREAD" ] || fail "goread was not built"

# --- 1. the original's database, read by both --------------------------------

say "1. the original's database, read by this crate and by the original"

cp "${HERE}/seed/db.sqlite" "${WORK}/seed.sqlite"
"$DUMP" "${WORK}/seed.sqlite" >"${WORK}/seed.rust"
"$GOREAD" -db "${WORK}/seed.sqlite" >"${WORK}/seed.go"

if diff "${WORK}/seed.go" "${WORK}/seed.rust" >"${WORK}/seed.diff"; then
	printf 'the two dumps of the seed are identical (%s lines)\n' \
		"$(wc -l <"${WORK}/seed.go" | tr -d ' ')"
else
	cat "${WORK}/seed.diff" >&2
	fail "this crate and the original read the seed differently"
fi

# --- 2. a database this crate wrote, read by both ----------------------------

say "2. a database this crate wrote, read by this crate and by the original"

cp "${HERE}/seed/db.sqlite" "${WORK}/written.sqlite"
"$WRITE" "${WORK}/written.sqlite" >"${WORK}/written.log"
cat "${WORK}/written.log"

"$DUMP" "${WORK}/written.sqlite" >"${WORK}/written.rust"
"$GOREAD" -db "${WORK}/written.sqlite" >"${WORK}/written.go"

if diff "${WORK}/written.go" "${WORK}/written.rust" >"${WORK}/written.diff"; then
	printf 'the two dumps of the written database are identical (%s lines)\n' \
		"$(wc -l <"${WORK}/written.go" | tr -d ' ')"
else
	cat "${WORK}/written.diff" >&2
	fail "the original does not read back what this crate wrote"
fi

# --- 3. the original serving what this crate wrote ----------------------------

say "3. the original serving the database this crate wrote"

SERVE="${WORK}/serve"
mkdir -p "$SERVE"
cp "${WORK}/written.sqlite" "${SERVE}/db.sqlite"
cp "${HERE}/seed/noise_private.key" "${SERVE}/noise_private.key"
cp "${HERE}/derp-map.json" "${SERVE}/derp-map.json"

cat >"${SERVE}/config.yaml" <<EOF
server_url: http://127.0.0.1:${PORT}
listen_addr: 127.0.0.1:${PORT}
metrics_listen_addr: ""
unix_socket: ${SERVE}/headscale.sock
unix_socket_permission: "0770"
disable_check_updates: true
noise:
  private_key_path: ${SERVE}/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
policy:
  mode: database
log:
  level: info
  format: text
database:
  type: sqlite
  sqlite:
    path: ${SERVE}/db.sqlite
    write_ahead_log: false
derp:
  server:
    enabled: false
  urls: []
  paths:
    - ${SERVE}/derp-map.json
  auto_update_enabled: false
dns:
  magic_dns: false
  base_domain: tailnet.internal
EOF

(cd "$SERVE" && exec "$ORIGINAL" serve -c config.yaml) >"${SERVE}/server.log" 2>&1 &
SERVER=$!
trap 'kill "$SERVER" 2>/dev/null || true' EXIT INT TERM

tries=0
until [ -S "${SERVE}/headscale.sock" ] || [ "$tries" -ge 150 ]; do
	tries=$((tries + 1))
	sleep 0.2
done

if [ ! -S "${SERVE}/headscale.sock" ]; then
	cat "${SERVE}/server.log" >&2
	fail "the original did not start on the database this crate wrote"
fi

cli() {
	(cd "$SERVE" && "$ORIGINAL" "$@")
}

for read in "nodes list" "users list" "auth keys list" "api keys list" \
	"api oauth-clients list" "policy get"; do
	# shellcheck disable=SC2086 # the reads are two words on purpose
	if ! cli $read >"${WORK}/cli-$(echo "$read" | tr ' ' '-').txt" 2>&1; then
		cat "${SERVE}/server.log" >&2
		fail "the original refused: ${read}"
	fi
	printf '%s: ok\n' "$read"
done

for expected in "cli-nodes-list.txt:carol-laptop" "cli-nodes-list.txt:tagged-node" \
	"cli-users-list.txt:carol" "cli-policy-get.txt:written by state-rs"; do
	file="${expected%%:*}"
	text="${expected#*:}"
	grep -q "$text" "${WORK}/${file}" ||
		fail "${file} does not hold ${text}"
done

say "PASS"
printf 'read, write and boot all hold; the work directory is %s\n' "$WORK"
