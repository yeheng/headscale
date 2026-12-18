#!/bin/sh
# Start a headscale build (the original or a Rust build) the way the recorded
# cases expect: on $PORT, with a generated config.yaml in the current directory,
# a seeded SQLite database and a seeded Noise private key.
#
# Usage: rust/harness/serve.sh <path to headscale binary>
#
# rust-anything starts this with PORT set; `app record` uses it for the
# original, `app replay --build` for the front door and for the lifted binary.
set -eu

BIN="${1:?usage: serve.sh <headscale binary>}"
PORT="${PORT:-18080}"
WORK=$(pwd)
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

cat > config.yaml <<EOF
server_url: http://127.0.0.1:${PORT}
listen_addr: 127.0.0.1:${PORT}
metrics_listen_addr: ""
unix_socket: ${WORK}/headscale.sock
unix_socket_permission: "0770"
disable_check_updates: true
noise:
  private_key_path: ${WORK}/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
policy:
  mode: file
  path: ${WORK}/policy.hujson
log:
  level: info
  format: text
database:
  type: sqlite
  sqlite:
    path: ${WORK}/db.sqlite
    write_ahead_log: false
derp:
  server:
    enabled: false
  urls: []
  paths:
    - ${WORK}/derp-map.json
  auto_update_enabled: false
dns:
  magic_dns: false
  base_domain: tailnet.internal
EOF

# The seed directory is absent while `make-seed.sh` builds it: the server then
# creates the key and the database itself.
[ -f noise_private.key ] || [ ! -f "${HERE}/seed/noise_private.key" ] || cp "${HERE}/seed/noise_private.key" noise_private.key
[ -f db.sqlite ] || [ ! -f "${HERE}/seed/db.sqlite" ] || cp "${HERE}/seed/db.sqlite" db.sqlite
cp "${HERE}/derp-map.json" derp-map.json
[ -f policy.hujson ] || [ ! -f "${HERE}/seed/policy.hujson" ] || cp "${HERE}/seed/policy.hujson" policy.hujson

exec "$BIN" serve -c config.yaml
