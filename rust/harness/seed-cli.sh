#!/bin/sh
# The rows of the seed, created by driving the original's own CLI over its unix
# socket: two users, one registered node with two routes, one registration that
# keeps waiting and two pre-auth keys.
#
# Sourced by `make-seed.sh` (SQLite) and `prove-db-pg.sh` (PostgreSQL), so the
# two seeds carry the same rows. Requires `BIN` (the original's binary) and a
# `config.yaml` in the current directory that points at the database and the
# server the CLI talks to; the caller owns the server and its lifetime.
#
# The fixed auth IDs are what `debug create-node` waits under. The keys' expiry
# is far in the future so a seeded row never ages out.
set -eu

: "${BIN:?seed-cli.sh needs BIN, the binary of the original}"

REGISTERED_ID=hskey-authreq-000000000000000000000001
PENDING_ID=hskey-authreq-000000000000000000000002

cli() {
	"$BIN" "$@" -c config.yaml
}

cli users create alice
cli users create bob

cli debug create-node --name fake-1 --key "$REGISTERED_ID" --route 10.0.0.0/8,192.168.0.0/24
cli auth register "$REGISTERED_ID" alice

cli debug create-node --name fake-2 --key "$PENDING_ID"

cli auth keys create alice --expiry 2999-08-27 -d "alice key" > /dev/null
cli auth keys create tag:server --expiry 2999-08-27 -d "CI runners" --reusable > /dev/null
