#!/bin/sh
# Build the original Go binary the recording harness starts.
# `proxy.golang.org` is unreachable on some machines; the module cache is warm
# after the first download, so GOPROXY defaults to off.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=$(CDPATH= cd -- "${HERE}/../.." && pwd)

cd "$REPO"
GOPROXY="${GOPROXY:-off}" go build -o "${HERE}/bin/headscale-original" ./cmd/headscale
echo "built ${HERE}/bin/headscale-original"
