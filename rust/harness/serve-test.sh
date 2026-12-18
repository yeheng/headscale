#!/bin/sh
# Start a headscale build for the CLI cases: the seeded state first, then the
# server. Used by `rust/app/tests/cli_cases.rs` through HEADSCALE_TEST_SERVER.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="${1:?usage: serve-test.sh <headscale binary>}"

sh "${HERE}/seed.sh"
exec sh "${HERE}/serve.sh" "$BIN"
