#!/bin/sh
# Build rust/harness/seed: a database that already carries the schema, one fixed
# API key, two users, one registered node with routes, one registration still
# waiting, one pre-auth key — plus a fixed Noise private key so /key answers the
# same thing on every run.
#
# Everything is created by booting the original and driving its own CLI over the
# unix socket, except the API key, which is inserted directly so that the
# recorded cases can authenticate with a value that never changes.
#
# Re-run this whenever the original's schema or CLI changes, then re-record.
#
# Usage: rust/harness/make-seed.sh [path to the original headscale binary]
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="${1:-/tmp/headscale-orig}"
PORT="${SEED_PORT:-18099}"

# The fixed credential the recorded cases authenticate with.
IDENTIFIER=0123456789ab
SECRET=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff

TMP=$(mktemp -d)
SERVER_PID=""
trap 'if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; fi; rm -rf "$TMP"' EXIT
cd "$TMP"

# Start from nothing, so a re-run never inherits the previous seed.
rm -f "${HERE}/seed/db.sqlite" "${HERE}/seed/noise_private.key"

PORT="$PORT" "${HERE}/serve.sh" "$BIN" > serve.log 2>&1 &
SERVER_PID=$!

i=0
until curl -sf -o /dev/null "http://127.0.0.1:${PORT}/health"; do
	i=$((i + 1))
	if [ "$i" -gt 240 ]; then
		echo "the original did not become ready" >&2
		cat serve.log >&2
		exit 1
	fi
	sleep 0.5
done

# Users, the registered node, the waiting registration and the pre-auth keys.
. "${HERE}/seed-cli.sh"

# The fixed API key, in the exact shape generateSecret produces.
if command -v shasum >/dev/null 2>&1; then
	HASH=$(printf '%s' "$SECRET" | shasum -a 256 | cut -d' ' -f1)
else
	HASH=$(printf '%s' "$SECRET" | sha256sum | cut -d' ' -f1)
fi
sqlite3 db.sqlite "INSERT INTO credentials (kind, identifier, hash, created_at) VALUES ('api', '${IDENTIFIER}', '\$sha256\$${HASH}', datetime('now'));"

kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true

mkdir -p "${HERE}/seed"
cp db.sqlite "${HERE}/seed/db.sqlite"
cp noise_private.key "${HERE}/seed/noise_private.key"

echo "seed written to ${HERE}/seed"
echo "API key: hskey-api-${IDENTIFIER}-${SECRET}"
