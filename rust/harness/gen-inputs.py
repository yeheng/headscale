#!/usr/bin/env python3
"""Write rust/harness/inputs-http.jsonl: the HTTP cases `app record` runs against
the original (and later against the front door and the lifted binary).

Every route of the three APIs is exercised at least once, reads before writes so
that a shared server instance cannot let a destructive case change what a later
case reads, plus the unauthenticated surfaces and the error paths.
"""

import json
import pathlib

KEY = "hskey-api-0123456789ab-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
AUTH = {"Authorization": f"Bearer {KEY}"}
JSON_HEADERS = {**AUTH, "Content-Type": "application/json"}
PENDING = "hskey-authreq-000000000000000000000002"
FUTURE = "2999-01-01T00:00:00Z"
PAST = "2000-01-01T00:00:00Z"

cases = []


def case(name, method, path, headers=None, body=None):
    entry = {"name": name, "method": method, "path": path}
    if headers:
        entry["headers"] = headers
    if body is not None:
        entry["body"] = body if isinstance(body, str) else json.dumps(body)
    cases.append(entry)


def get(name, path, headers=AUTH):
    case(name, "GET", path, headers)


def post(name, path, body=None, headers=JSON_HEADERS):
    case(name, "POST", path, headers, body)


def put(name, path, body=None, headers=JSON_HEADERS):
    case(name, "PUT", path, headers, body)


def patch(name, path, body=None, headers=JSON_HEADERS):
    case(name, "PATCH", path, headers, body)


def delete(name, path, headers=AUTH):
    case(name, "DELETE", path, headers)


# --- the server's own surfaces -------------------------------------------------
get("health", "/health", None)
case("health-post", "POST", "/health")
get("key-current", "/key?v=150", None)
get("key-floor", "/key?v=123", None)
get("key-below-floor", "/key?v=122", None)
get("key-old", "/key?v=100", None)
get("key-missing", "/key", None)
get("key-not-a-number", "/key?v=abc", None)
get("key-negative", "/key?v=-1", None)
get("key-empty", "/key?v=", None)
get("key-huge", "/key?v=99999999999999999999", None)
case("key-post", "POST", "/key?v=150")
get("derp-probe", "/derp/probe", None)
case("derp-probe-head", "HEAD", "/derp/probe")
get("bootstrap-dns", "/bootstrap-dns", None)
get("derp-without-upgrade", "/derp", None)
get("ts2021-get", "/ts2021", None)
case("ts2021-post", "POST", "/ts2021")
get("root", "/", None)
get("unknown-route", "/nope", None)
get("metrics-on-main-listener", "/metrics", None)
get("debug-on-main-listener", "/debug/pprof/", None)
get("favicon", "/favicon.ico", None)
case(
    "v0-cors-preflight",
    "OPTIONS",
    "/api/headscale/v0/nodes",
    {
        "Origin": "https://example.com",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "authorization",
    },
)

# --- v0 reads ------------------------------------------------------------------
get("v0-nodes", "/api/headscale/v0/nodes")
get("v0-nodes-user-1", "/api/headscale/v0/nodes?user=1")
get("v0-nodes-user-999", "/api/headscale/v0/nodes?user=999")
get("v0-nodes-tag", "/api/headscale/v0/nodes?tag=tag:server")
get("v0-nodes-page-size", "/api/headscale/v0/nodes?pageSize=1")
get("v0-nodes-page-size-zero", "/api/headscale/v0/nodes?pageSize=0")
get("v0-nodes-page-size-huge", "/api/headscale/v0/nodes?pageSize=100000")
get("v0-nodes-page-token-bad", "/api/headscale/v0/nodes?pageToken=zzz")
get("v0-node-1", "/api/headscale/v0/nodes/1")
get("v0-node-999", "/api/headscale/v0/nodes/999")
get("v0-node-not-an-id", "/api/headscale/v0/nodes/abc")
get("v0-node-1-routes", "/api/headscale/v0/nodes/1/routes")
get("v0-users", "/api/headscale/v0/users")
get("v0-users-by-name", "/api/headscale/v0/users?name=alice")
get("v0-users-by-unknown-name", "/api/headscale/v0/users?name=nobody")
get("v0-users-by-email", "/api/headscale/v0/users?email=alice@example.com")
get("v0-user-1", "/api/headscale/v0/users/1")
get("v0-user-999", "/api/headscale/v0/users/999")
get("v0-user-not-an-id", "/api/headscale/v0/users/abc")
get("v0-auth-keys", "/api/headscale/v0/auth-keys")
get("v0-auth-keys-user-1", "/api/headscale/v0/auth-keys?user=1")
get("v0-auth-keys-tag", "/api/headscale/v0/auth-keys?tag=tag:server")
get("v0-auth-key-1", "/api/headscale/v0/auth-keys/1")
get("v0-auth-key-999", "/api/headscale/v0/auth-keys/999")
get("v0-api-keys", "/api/headscale/v0/api-keys")
get("v0-api-keys-user-1", "/api/headscale/v0/api-keys?user=1")
get("v0-api-key-1", "/api/headscale/v0/api-keys/1")
get("v0-api-key-999", "/api/headscale/v0/api-keys/999")
get("v0-oauth-clients", "/api/headscale/v0/oauth-clients")
get("v0-oauth-client-999", "/api/headscale/v0/oauth-clients/999")
get("v0-policy", "/api/headscale/v0/policy")
get("v0-policy-reload-get", "/api/headscale/v0/policy/reload")
get("v0-version", "/api/headscale/v0/version")
get("v0-me", "/api/headscale/v0/me")
get("v0-health", "/api/headscale/v0/health")
get("v0-config", "/api/headscale/v0/config")
get("v0-config-without-docs", "/api/headscale/v0/config?docs=false")
get("v0-tags", "/api/headscale/v0/tags")
get("v0-tags-node-1", "/api/headscale/v0/tags?node=1")
get("v0-debug-nodes-get", "/api/headscale/v0/debug/nodes")
get("v0-auth-request-pending", f"/api/headscale/v0/auth-requests/{PENDING}")
get("v0-auth-request-unknown", "/api/headscale/v0/auth-requests/hskey-authreq-ffffffffffffffffffffffff")
get("v0-auth-request-not-an-id", "/api/headscale/v0/auth-requests/nope")
get("v0-unknown-route", "/api/headscale/v0/nope")

# --- authentication ------------------------------------------------------------
get("v0-nodes-unauthorized", "/api/headscale/v0/nodes", None)
get(
    "v0-nodes-wrong-secret",
    "/api/headscale/v0/nodes",
    {"Authorization": "Bearer hskey-api-0123456789ab-" + "f" * 64},
)
get("v0-nodes-unknown-identifier", "/api/headscale/v0/nodes", {"Authorization": "Bearer hskey-api-" + "0" * 12 + "-" + "a" * 64})
get("v0-nodes-empty-bearer", "/api/headscale/v0/nodes", {"Authorization": "Bearer "})
get("v0-nodes-bearer-without-space", "/api/headscale/v0/nodes", {"Authorization": f"Bearer{KEY}"})
get("v0-nodes-wrong-scheme", "/api/headscale/v0/nodes", {"Authorization": f"Token {KEY}"})
get("v0-nodes-basic", "/api/headscale/v0/nodes", {"Authorization": "Basic aGVhZHNjYWxlOmhlYWRzY2FsZQ=="})
get("v0-nodes-malformed-key", "/api/headscale/v0/nodes", {"Authorization": "Bearer not-a-key"})
get("v0-nodes-auth-key-as-api-key", "/api/headscale/v0/nodes", {"Authorization": "Bearer hskey-auth-0123456789ab-" + "a" * 64})

# --- v0 writes -----------------------------------------------------------------
post("v0-create-user", "/api/headscale/v0/users", {"name": "carol"})
post("v0-create-user-duplicate", "/api/headscale/v0/users", {"name": "alice"})
post("v0-create-user-duplicate-case", "/api/headscale/v0/users", {"name": "ALICE"})
post("v0-create-user-empty-body", "/api/headscale/v0/users", {})
post("v0-create-user-bad-json", "/api/headscale/v0/users", "{oops")
post("v0-create-user-long-name", "/api/headscale/v0/users", {"name": "x" * 300})
post("v0-create-user-with-fields", "/api/headscale/v0/users", {"name": "dave", "email": "dave@example.com", "displayName": "Dave"})
post("v0-create-user-bad-email", "/api/headscale/v0/users", {"name": "erin", "email": "not-an-email"})
post("v0-create-user-unknown-field", "/api/headscale/v0/users", {"name": "frank", "nope": 1})
post("v0-create-user-no-content-type", "/api/headscale/v0/users", {"name": "grace"}, AUTH)
post("v0-create-user-unauthorized", "/api/headscale/v0/users", {"name": "heidi"}, {"Content-Type": "application/json"})
get("v0-users-after-create", "/api/headscale/v0/users")

patch("v0-patch-user-2", "/api/headscale/v0/users/2", {"displayName": "Bob"})
patch("v0-patch-user-999", "/api/headscale/v0/users/999", {"displayName": "Nobody"})
patch("v0-patch-user-empty", "/api/headscale/v0/users/2", {})
patch("v0-patch-user-name-conflict", "/api/headscale/v0/users/2", {"name": "alice"})
patch("v0-patch-user-clear-display-name", "/api/headscale/v0/users/2", {"displayName": ""})
patch("v0-patch-user-not-an-id", "/api/headscale/v0/users/abc", {"displayName": "x"})
delete("v0-delete-user-2-dry-run", "/api/headscale/v0/users/2?dryRun=true")
delete("v0-delete-user-1-dry-run", "/api/headscale/v0/users/1?dryRun=true")
delete("v0-delete-user-999", "/api/headscale/v0/users/999")
delete("v0-delete-user-2", "/api/headscale/v0/users/2")

post("v0-create-auth-key", "/api/headscale/v0/auth-keys", {"userId": "1", "expiry": FUTURE})
post("v0-create-auth-key-tags", "/api/headscale/v0/auth-keys", {"tags": ["tag:server"], "expiry": FUTURE})
post("v0-create-auth-key-both-owners", "/api/headscale/v0/auth-keys", {"userId": "1", "tags": ["tag:server"], "expiry": FUTURE})
post("v0-create-auth-key-no-owner", "/api/headscale/v0/auth-keys", {"expiry": FUTURE})
post("v0-create-auth-key-no-expiry", "/api/headscale/v0/auth-keys", {"userId": "1"})
post("v0-create-auth-key-past-expiry", "/api/headscale/v0/auth-keys", {"userId": "1", "expiry": PAST})
post("v0-create-auth-key-unknown-tag", "/api/headscale/v0/auth-keys", {"tags": ["tag:nope"], "expiry": FUTURE})
post("v0-create-auth-key-unknown-user", "/api/headscale/v0/auth-keys", {"userId": "999", "expiry": FUTURE})
post("v0-create-auth-key-options", "/api/headscale/v0/auth-keys", {"userId": "1", "expiry": FUTURE, "reusable": True, "ephemeral": True, "description": "recorded"})
delete("v0-delete-auth-key-1", "/api/headscale/v0/auth-keys/1")
delete("v0-delete-auth-key-999", "/api/headscale/v0/auth-keys/999")

post("v0-create-api-key", "/api/headscale/v0/api-keys", {"expiry": FUTURE})
post("v0-create-api-key-no-expiry", "/api/headscale/v0/api-keys", {})
post("v0-create-api-key-past-expiry", "/api/headscale/v0/api-keys", {"expiry": PAST})
post("v0-create-api-key-with-user", "/api/headscale/v0/api-keys", {"userId": "1", "expiry": FUTURE})
post("v0-create-api-key-unknown-user", "/api/headscale/v0/api-keys", {"userId": "999", "expiry": FUTURE})
delete("v0-delete-api-key-999", "/api/headscale/v0/api-keys/999")

post("v0-create-oauth-client", "/api/headscale/v0/oauth-clients", {"scopes": ["devices:core"], "tags": ["tag:server"], "description": "recorded"})
post("v0-create-oauth-client-unknown-scope", "/api/headscale/v0/oauth-clients", {"scopes": ["nope"], "tags": ["tag:server"]})
post("v0-create-oauth-client-no-scopes", "/api/headscale/v0/oauth-clients", {"scopes": [], "tags": ["tag:server"]})
post("v0-create-oauth-client-devices-without-tags", "/api/headscale/v0/oauth-clients", {"scopes": ["devices:core"]})
post("v0-create-oauth-client-unknown-tag", "/api/headscale/v0/oauth-clients", {"scopes": ["devices:core"], "tags": ["tag:nope"]})
delete("v0-delete-oauth-client-999", "/api/headscale/v0/oauth-clients/999")

put("v0-set-policy", "/api/headscale/v0/policy", {"policy": '{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}'})
put(
    "v0-set-policy-hujson",
    "/api/headscale/v0/policy",
    '{\n  // a comment\n  "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],\n}\n',
    {**AUTH, "Content-Type": "application/hujson"},
)
put("v0-set-policy-invalid", "/api/headscale/v0/policy", {"policy": "{"})
put("v0-set-policy-unknown-group", "/api/headscale/v0/policy", {"policy": '{"acls":[{"action":"accept","src":["group:nope"],"dst":["*:*"]}]}'})
put("v0-set-policy-empty", "/api/headscale/v0/policy", {"policy": ""})
put("v0-set-policy-dry-run", "/api/headscale/v0/policy?dryRun=true", {"policy": '{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}'})
post("v0-reload-policy", "/api/headscale/v0/policy/reload", None, AUTH)
get("v0-policy-after-writes", "/api/headscale/v0/policy")

patch("v0-patch-node-1", "/api/headscale/v0/nodes/1", {"name": "renamed"})
patch("v0-patch-node-1-expiry-now", "/api/headscale/v0/nodes/1", {"expiry": "now"})
patch("v0-patch-node-1-expiry-null", "/api/headscale/v0/nodes/1", {"expiry": None})
patch("v0-patch-node-1-expiry-past", "/api/headscale/v0/nodes/1", {"expiry": PAST})
patch("v0-patch-node-999", "/api/headscale/v0/nodes/999", {"name": "nobody"})
put("v0-set-node-tags", "/api/headscale/v0/nodes/1/tags", {"tags": ["tag:server"]})
put("v0-set-node-tags-empty", "/api/headscale/v0/nodes/1/tags", {"tags": []})
put("v0-set-node-tags-unknown", "/api/headscale/v0/nodes/1/tags", {"tags": ["tag:nope"]})
put("v0-set-node-routes", "/api/headscale/v0/nodes/1/routes", {"routes": ["10.0.0.0/8"]})
put("v0-set-node-routes-empty", "/api/headscale/v0/nodes/1/routes", {"routes": []})
put("v0-set-node-routes-invalid", "/api/headscale/v0/nodes/1/routes", {"routes": ["nope"]})
put("v0-set-node-routes-exit", "/api/headscale/v0/nodes/1/routes", {"routes": ["0.0.0.0/0", "::/0"]})
post("v0-expire-node-1", "/api/headscale/v0/nodes/1/expire", None, AUTH)
post("v0-expire-node-999", "/api/headscale/v0/nodes/999/expire", None, AUTH)
post("v0-update-client-node-1", "/api/headscale/v0/nodes/1/update-client", None, AUTH)
post("v0-update-client-node-999", "/api/headscale/v0/nodes/999/update-client", None, AUTH)

post("v0-approve-auth-request", f"/api/headscale/v0/auth-requests/{PENDING}/approve", None, AUTH)
post("v0-reject-auth-request", f"/api/headscale/v0/auth-requests/{PENDING}/reject", None, AUTH)
post("v0-register-auth-request", f"/api/headscale/v0/auth-requests/{PENDING}/register", {"userId": "1"})
post("v0-register-auth-request-again", f"/api/headscale/v0/auth-requests/{PENDING}/register", {"userId": "1"})
post("v0-register-auth-request-unknown", "/api/headscale/v0/auth-requests/hskey-authreq-ffffffffffffffffffffffff/register", {"userId": "1"})
post("v0-register-auth-request-unknown-user", f"/api/headscale/v0/auth-requests/{PENDING}/register", {"userId": "999"})
post("v0-register-auth-request-no-body", f"/api/headscale/v0/auth-requests/{PENDING}/register", None, AUTH)
post("v0-debug-create-node", "/api/headscale/v0/debug/nodes", {"authId": "hskey-authreq-000000000000000000000003", "hostname": "fake-3", "routes": []})
post("v0-debug-create-node-with-routes", "/api/headscale/v0/debug/nodes", {"authId": "hskey-authreq-000000000000000000000004", "hostname": "fake-4", "routes": ["10.1.0.0/16"]})
post("v0-debug-create-node-bad-auth-id", "/api/headscale/v0/debug/nodes", {"authId": "nope", "hostname": "fake-5", "routes": []})
post("v0-debug-create-node-no-hostname", "/api/headscale/v0/debug/nodes", {"authId": "hskey-authreq-000000000000000000000005", "routes": []})
post("v0-debug-create-node-duplicate", "/api/headscale/v0/debug/nodes", {"authId": PENDING, "hostname": "fake-6", "routes": []})

# --- v1, deprecated but still a public contract --------------------------------
get("v1-health", "/api/v1/health")
get("v1-health-unauthorized", "/api/v1/health", None)
get("v1-nodes", "/api/v1/node")
get("v1-node-1", "/api/v1/node/1")
get("v1-node-999", "/api/v1/node/999")
get("v1-users", "/api/v1/user")
get("v1-api-keys", "/api/v1/apikey")
get("v1-preauth-keys", "/api/v1/preauthkey")
get("v1-policy", "/api/v1/policy")
get("v1-nodes-unauthorized", "/api/v1/node", None)
get("v1-unknown-route", "/api/v1/nope")
post("v1-create-user", "/api/v1/user", {"name": "carol"})
post("v1-create-user-empty", "/api/v1/user", {})
post("v1-create-user-duplicate", "/api/v1/user", {"name": "alice"})
post("v1-rename-user", "/api/v1/user/2/rename/bobby")
post("v1-rename-user-unknown", "/api/v1/user/999/rename/nobody")
delete("v1-delete-user-999", "/api/v1/user/999")
post("v1-expire-node", "/api/v1/node/1/expire", None, AUTH)
post("v1-expire-node-999", "/api/v1/node/999/expire", None, AUTH)
post("v1-rename-node", "/api/v1/node/1/rename/renamed")
post("v1-rename-node-999", "/api/v1/node/999/rename/nobody")
post("v1-set-node-tags", "/api/v1/node/1/tags", {"tags": ["tag:server"]})
post("v1-set-node-tags-unknown", "/api/v1/node/1/tags", {"tags": ["tag:nope"]})
post("v1-approve-routes", "/api/v1/node/1/approve_routes", {"routes": ["10.0.0.0/8"]})
post("v1-approve-routes-empty", "/api/v1/node/1/approve_routes", {"routes": []})
post("v1-create-api-key", "/api/v1/apikey", {"expiration": FUTURE})
post("v1-create-api-key-no-expiry", "/api/v1/apikey", {})
post("v1-expire-api-key", "/api/v1/apikey/expire", {"prefix": "0123456789ab"})
post("v1-expire-api-key-unknown", "/api/v1/apikey/expire", {"prefix": "ffffffffffff"})
delete("v1-delete-api-key-unknown", "/api/v1/apikey/ffffffffffff")
post("v1-create-preauth-key", "/api/v1/preauthkey", {"user": "1", "reusable": True, "expiration": FUTURE})
post("v1-create-preauth-key-no-user", "/api/v1/preauthkey", {"expiration": FUTURE})
post("v1-expire-preauth-key", "/api/v1/preauthkey/expire", {"id": "1"})
post("v1-expire-preauth-key-unknown", "/api/v1/preauthkey/expire", {"id": "999"})
delete("v1-delete-preauth-key", "/api/v1/preauthkey?id=1")
post("v1-policy-check", "/api/v1/policy/check", {"policy": "{}"})
post("v1-policy-check-invalid", "/api/v1/policy/check", {"policy": "{"})
put("v1-set-policy", "/api/v1/policy", {"policy": '{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}'})
put("v1-set-policy-invalid", "/api/v1/policy", {"policy": "{"})
post("v1-auth-register", "/api/v1/auth/register", {"user": "1", "authId": PENDING})
post("v1-auth-approve", "/api/v1/auth/approve", {"authId": PENDING})
post("v1-auth-reject", "/api/v1/auth/reject", {"authId": PENDING})
post("v1-auth-reject-unknown", "/api/v1/auth/reject", {"authId": "hskey-authreq-ffffffffffffffffffffffff"})
post("v1-debug-node", "/api/v1/debug/node", {"hostname": "fake-7", "authId": "hskey-authreq-000000000000000000000007"})
post("v1-node-register", "/api/v1/node/register", {"user": "1", "key": "mkey:" + "0" * 64})
post("v1-node-register-bad-key", "/api/v1/node/register", {"user": "1", "key": "nope"})
post("v1-backfill-ips", "/api/v1/node/backfillips", None, AUTH)

# --- v2, the Tailscale-shaped API ----------------------------------------------
get("v2-devices", "/api/v2/tailnet/-/devices")
get("v2-devices-other-tailnet", "/api/v2/tailnet/example.com/devices")
get("v2-device-1", "/api/v2/device/1")
get("v2-device-999", "/api/v2/device/999")
get("v2-device-1-attributes", "/api/v2/device/1/attributes")
get("v2-device-1-routes", "/api/v2/device/1/routes")
get("v2-device-1-update-status", "/api/v2/device/1/update-status")
get("v2-users", "/api/v2/tailnet/-/users")
get("v2-user-1", "/api/v2/users/1")
get("v2-user-999", "/api/v2/users/999")
get("v2-keys", "/api/v2/tailnet/-/keys")
get("v2-key-1", "/api/v2/tailnet/-/keys/1")
get("v2-key-999", "/api/v2/tailnet/-/keys/999")
get("v2-acl", "/api/v2/tailnet/-/acl")
get("v2-settings", "/api/v2/tailnet/-/settings")
get("v2-devices-unauthorized", "/api/v2/tailnet/-/devices", None)
get("v2-unknown-route", "/api/v2/nope")
post(
    "v2-create-key",
    "/api/v2/tailnet/-/keys",
    {
        "capabilities": {"devices": {"create": {"reusable": False, "ephemeral": False, "preauthorized": True, "tags": []}}},
        "expirySeconds": 86400,
        "description": "recorded",
    },
)
post("v2-create-key-empty", "/api/v2/tailnet/-/keys", {})
delete("v2-delete-key-999", "/api/v2/tailnet/-/keys/999")
post("v2-set-acl", "/api/v2/tailnet/-/acl", {"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]})
post("v2-set-acl-invalid", "/api/v2/tailnet/-/acl", {"acls": "nope"})
post("v2-validate-acl", "/api/v2/tailnet/-/acl/validate", {"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]})
post("v2-validate-acl-invalid", "/api/v2/tailnet/-/acl/validate", {"acls": [{"action": "nope", "src": ["*"], "dst": ["*:*"]}]})
patch("v2-patch-settings", "/api/v2/tailnet/-/settings", {"devicesApproval": True})
patch("v2-patch-settings-unknown-field", "/api/v2/tailnet/-/settings", {"nope": True})
post("v2-authorize-device", "/api/v2/device/1/authorized", None, AUTH)
post("v2-authorize-device-999", "/api/v2/device/999/authorized", None, AUTH)
post("v2-set-device-name", "/api/v2/device/1/name", {"name": "renamed"})
post("v2-set-device-name-invalid", "/api/v2/device/1/name", {"name": "not a dns label"})
post("v2-set-device-tags", "/api/v2/device/1/tags", {"tags": ["tag:server"]})
post("v2-set-device-tags-unknown", "/api/v2/device/1/tags", {"tags": ["tag:nope"]})
post("v2-expire-device", "/api/v2/device/1/expire", None, AUTH)
post("v2-set-device-key", "/api/v2/device/1/key", {"key": "nodekey:" + "0" * 64})
post("v2-set-device-key-invalid", "/api/v2/device/1/key", {"key": "nope"})
post("v2-set-device-routes", "/api/v2/device/1/routes", {"routes": ["10.0.0.0/8"]})
post("v2-set-device-routes-invalid", "/api/v2/device/1/routes", {"routes": ["nope"]})
post("v2-update-device-client", "/api/v2/device/1/update-client", None, AUTH)
delete("v2-delete-device-999", "/api/v2/device/999")

# --- the destructive ones, last ------------------------------------------------
delete("v0-delete-node-1", "/api/headscale/v0/nodes/1")
get("v0-nodes-at-the-end", "/api/headscale/v0/nodes")

out = pathlib.Path(__file__).with_name("inputs-http.jsonl")
with out.open("w") as fh:
    for entry in cases:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
print(f"{len(cases)} cases written to {out}")
