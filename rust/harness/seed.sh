#!/bin/sh
# `app record --db-reset`: put the working directory back to the known state
# before every server start. The seeded database already carries the schema, one
# fixed API key, two users, a registered node and a waiting registration; the
# seeded Noise key keeps /key stable across runs.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

rm -f db.sqlite db.sqlite-wal db.sqlite-shm headscale.sock
cp "${HERE}/seed/db.sqlite" db.sqlite
cp "${HERE}/seed/noise_private.key" noise_private.key
cp "${HERE}/seed/policy.hujson" policy.hujson
