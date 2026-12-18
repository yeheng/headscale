#!/bin/sh
# The PostgreSQL half of the two-way proof of `rust/state-rs`: the database
# layer of the port against the original, on a real server.
#
#   1. read:  a database the original created and seeded, dumped by this crate
#             and by `goread` — the two dumps have to be identical;
#   2. write: a copy this crate writes rows into, dumped by both — the original
#             has to read back what the port wrote;
#   3. boot:  the original `headscale serve` starts on that database and answers
#             the CLI reads, so the rows are rows the server accepts.
#
# `prove-db.sh` is the SQLite half; this script is the same steps with the schema
# made by the original on PostgreSQL (this crate applies no migration, ADR-014),
# every statement its PostgreSQL branch renders, and one more: the allocator
# reading the addresses already in use.
#
# Usage: rust/harness/prove-db-pg.sh
#
# Environment:
#   WORK        the directory to work in (default rust/harness/prove-db-pg)
#   PORT        the port the original serves on (default 18100; the SQLite
#               proof uses 18099, so both can run side by side)
#   PGHOST      the server's host name or IP (default 127.0.0.1)
#   PGPORT      the server's port (default 5432)
#   PGUSER      the user to connect as (default the OS user)
#   PGPASSWORD  its password (default empty)
#   KEEP_DB     1 to keep the two databases for inspection; they are dropped
#               on success otherwise
#   SKIP_BUILD  1 to use the binaries already built
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=$(CDPATH= cd -- "${HERE}/../.." && pwd)
WORK="${WORK:-${HERE}/prove-db-pg}"
PORT="${PORT:-18100}"

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-$(id -un)}"
PGPASSWORD="${PGPASSWORD:-}"

# The fixed credential the recorded cases authenticate with, as make-seed.sh
# inserts it on SQLite: the seed has to carry the same API key on both engines.
IDENTIFIER=0123456789ab
SECRET=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff

SUFFIX=$$
SEED_DB="headscale_prove_seed_${SUFFIX}"
WRITTEN_DB="headscale_prove_written_${SUFFIX}"

STATE_RS="${REPO}/rust/state-rs"
ORIGINAL="${HERE}/bin/headscale-original"
DUMP="${STATE_RS}/target/debug/examples/dump"
WRITE="${STATE_RS}/target/debug/examples/write"
ALLOCATOR="${STATE_RS}/target/debug/examples/allocator"

SERVER_PID=""
CREATED=""

say() { printf '\n== %s ==\n' "$1"; }

fail() {
	printf 'FAIL: %s\n' "$1" >&2
	exit 1
}

psql_db() {
	PGPASSWORD="$PGPASSWORD" psql -X -q -v ON_ERROR_STOP=1 \
		-h "$PGHOST" -p "$PGPORT" -U "$PGUSER" "$@"
}

pg_dump_db() {
	PGPASSWORD="$PGPASSWORD" pg_dump --no-owner --no-privileges \
		-h "$PGHOST" -p "$PGPORT" -U "$PGUSER" "$1"
}

# The DSN both tools take; the password, when set, travels in the userinfo.
dsn() {
	if [ -n "$PGPASSWORD" ]; then
		printf 'postgres://%s:%s@%s:%s/%s?sslmode=disable' \
			"$PGUSER" "$PGPASSWORD" "$PGHOST" "$PGPORT" "$1"
	else
		printf 'postgres://%s@%s:%s/%s?sslmode=disable' \
			"$PGUSER" "$PGHOST" "$PGPORT" "$1"
	fi
}

stop_server() {
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
		SERVER_PID=""
	fi
}

cleanup() {
	status=$?
	stop_server

	[ -n "$CREATED" ] || return 0

	if [ "$status" -eq 0 ] && [ "${KEEP_DB:-0}" != "1" ]; then
		for database in $CREATED; do
			psql_db -d postgres -c "DROP DATABASE IF EXISTS ${database}" >/dev/null 2>&1 || true
		done

		return 0
	fi

	printf 'kept the databases %s for inspection\n' "$CREATED" >&2
}

trap cleanup EXIT
trap 'exit 130' INT TERM

# The config both the seeding run and the final boot use. `policy file` while
# the seed is made (the policy the CLI checks tags against), `policy database`
# once the port has written a policy row.
write_config() {
	dir="$1"
	mode="$2"
	database="$3"

	cat >"${dir}/config.yaml" <<EOF
server_url: http://127.0.0.1:${PORT}
listen_addr: 127.0.0.1:${PORT}
metrics_listen_addr: ""
unix_socket: ${dir}/headscale.sock
unix_socket_permission: "0770"
disable_check_updates: true
noise:
  private_key_path: ${dir}/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
policy:
  mode: ${mode}
EOF

	if [ "$mode" = "file" ]; then
		printf '  path: %s\n' "${dir}/policy.hujson" >>"${dir}/config.yaml"
	fi

	if [ -n "$PGPASSWORD" ]; then
		printf '%s' "$PGPASSWORD" >"${dir}/pg-password"
		chmod 600 "${dir}/pg-password"
		pass_line="    pass: file:${dir}/pg-password"
	else
		pass_line='    pass: ""'
	fi

	cat >>"${dir}/config.yaml" <<EOF
log:
  level: info
  format: text
database:
  type: postgres
  postgres:
    host: ${PGHOST}
    port: ${PGPORT}
    name: ${database}
    user: ${PGUSER}
${pass_line}
    ssl: "false"
derp:
  server:
    enabled: false
  urls: []
  paths:
    - ${dir}/derp-map.json
  auto_update_enabled: false
dns:
  magic_dns: false
  base_domain: tailnet.internal
EOF
}

start_server() {
	dir="$1"

	(cd "$dir" && exec "$ORIGINAL" serve -c config.yaml) >"${dir}/server.log" 2>&1 &
	SERVER_PID=$!

	tries=0
	until [ -S "${dir}/headscale.sock" ] || [ "$tries" -ge 150 ]; do
		tries=$((tries + 1))
		sleep 0.2
	done

	if [ ! -S "${dir}/headscale.sock" ]; then
		cat "${dir}/server.log" >&2
		fail "the original did not start on PostgreSQL"
	fi
}

cli() {
	dir="$1"
	shift
	(cd "$dir" && "$ORIGINAL" "$@" -c config.yaml)
}

# --- build --------------------------------------------------------------------

rm -rf "$WORK"
mkdir -p "${WORK}/usage" "${WORK}/serve"

say "building"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
	(cd "$STATE_RS" && cargo build --offline --examples)
	[ -x "$ORIGINAL" ] || sh "${HERE}/build-original.sh"
fi

if [ -n "${GOREAD:-}" ]; then
	:
else
	(cd "${HERE}/goread" && GOFLAGS=-mod=mod GOPROXY="${GOPROXY:-off}" \
		go build -o "${WORK}/goread" .)
	GOREAD="${WORK}/goread"
fi

[ -x "$GOREAD" ] || fail "goread was not built"
[ -x "$DUMP" ] || fail "the dump example was not built"
[ -x "$WRITE" ] || fail "the write example was not built"
[ -x "$ALLOCATOR" ] || fail "the allocator example was not built"
[ -x "$ORIGINAL" ] || fail "the original was not built"

# --- 0. the original's schema and seed, on PostgreSQL -------------------------

say "0. the original creates and seeds the schema on PostgreSQL"

psql_db -d postgres -c "DROP DATABASE IF EXISTS ${SEED_DB}" >/dev/null
psql_db -d postgres -c "CREATE DATABASE ${SEED_DB}"
CREATED="${SEED_DB}"

cp "${HERE}/seed/noise_private.key" "${WORK}/usage/noise_private.key"
cp "${HERE}/derp-map.json" "${WORK}/usage/derp-map.json"
cp "${HERE}/seed/policy.hujson" "${WORK}/usage/policy.hujson"

write_config "${WORK}/usage" file "$SEED_DB"

start_server "${WORK}/usage"

BIN="$ORIGINAL"
(cd "${WORK}/usage" && . "${HERE}/seed-cli.sh")

if command -v shasum >/dev/null 2>&1; then
	HASH=$(printf '%s' "$SECRET" | shasum -a 256 | cut -d' ' -f1)
else
	HASH=$(printf '%s' "$SECRET" | sha256sum | cut -d' ' -f1)
fi

psql_db -d "$SEED_DB" -c "INSERT INTO credentials (kind, identifier, hash, created_at) \
VALUES ('api', '${IDENTIFIER}', convert_to('\$sha256\$' || '${HASH}', 'UTF8'), NOW());"

stop_server

# --- 1. the original's database, read by both --------------------------------

say "1. the original's database, read by this crate and by the original"

"$DUMP" "$(dsn "$SEED_DB")" >"${WORK}/seed.rust"
"$GOREAD" -postgres "$(dsn "$SEED_DB")" >"${WORK}/seed.go"

if diff "${WORK}/seed.go" "${WORK}/seed.rust" >"${WORK}/seed.diff"; then
	printf 'the two dumps of the seed are identical (%s lines)\n' \
		"$(wc -l <"${WORK}/seed.go" | tr -d ' ')"
else
	cat "${WORK}/seed.diff" >&2
	fail "this crate and the original read the PostgreSQL seed differently"
fi

# --- 2. a database this crate wrote, read by both ----------------------------

say "2. a database this crate wrote, read by this crate and by the original"

psql_db -d postgres -c "CREATE DATABASE ${WRITTEN_DB}"
CREATED="${SEED_DB} ${WRITTEN_DB}"
pg_dump_db "$SEED_DB" >"${WORK}/seed.sql"
PGPASSWORD="$PGPASSWORD" psql -X -q -v ON_ERROR_STOP=1 \
	-h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$WRITTEN_DB" \
	-f "${WORK}/seed.sql" >"${WORK}/copy.log" 2>&1

"$WRITE" "$(dsn "$WRITTEN_DB")" >"${WORK}/written.log"
cat "${WORK}/written.log"

"$DUMP" "$(dsn "$WRITTEN_DB")" >"${WORK}/written.rust"
"$GOREAD" -postgres "$(dsn "$WRITTEN_DB")" >"${WORK}/written.go"

if diff "${WORK}/written.go" "${WORK}/written.rust" >"${WORK}/written.diff"; then
	printf 'the two dumps of the written database are identical (%s lines)\n' \
		"$(wc -l <"${WORK}/written.go" | tr -d ' ')"
else
	cat "${WORK}/written.diff" >&2
	fail "the original does not read back what this crate wrote on PostgreSQL"
fi

# --- 3. the original serving what this crate wrote ----------------------------

say "3. the original serving the database this crate wrote"

cp "${HERE}/seed/noise_private.key" "${WORK}/serve/noise_private.key"
cp "${HERE}/derp-map.json" "${WORK}/serve/derp-map.json"

write_config "${WORK}/serve" database "$WRITTEN_DB"

start_server "${WORK}/serve"

for read in "nodes list" "users list" "auth keys list" "api keys list" \
	"api oauth-clients list" "policy get"; do
	# shellcheck disable=SC2086 # the reads are two words on purpose
	if ! cli "${WORK}/serve" $read >"${WORK}/cli-$(echo "$read" | tr ' ' '-').txt" 2>&1; then
		cat "${WORK}/serve/server.log" >&2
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

stop_server

# --- 4. the allocator's read of the addresses in use ---------------------------

say "4. the port's IP allocator reads the addresses in use"

ALLOCATED=$("$ALLOCATOR" "$(dsn "$WRITTEN_DB")" 100.64.0.0/10 fd7a:115c:a1e0::/48 2)
printf '%s\n' "$ALLOCATED"

printf '%s\n' "$ALLOCATED" | grep -qx 'ipv4=100.64.0.4 ipv6=fd7a:115c:a1e0::4' ||
	fail "the allocator did not continue after the addresses the database holds"
printf '%s\n' "$ALLOCATED" | grep -qx 'ipv4=100.64.0.5 ipv6=fd7a:115c:a1e0::5' ||
	fail "the allocator did not hand out the next pair of addresses"

say "PASS"
printf 'read, write and boot all hold on PostgreSQL; the work directory is %s\n' "$WORK"
