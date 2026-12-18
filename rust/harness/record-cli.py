#!/usr/bin/env python3
"""Record the CLI cases of `headscale` as trycmd files.

`rust-anything app record` keeps one start command for the whole app, so a CLI
recording would replace the server's (`rust/harness/serve.sh`) and the HTTP
recording would stop replaying. This script writes the CLI cases by hand, in
trycmd's layout, from the original's own output:

    rust/app-cases/cli/<case>.toml     the arguments and the exit code
    rust/app-cases/cli/<case>.stdout   what the original printed on stdout
    rust/app-cases/cli/<case>.stderr   what it printed on stderr

`rust/app/tests/app_cases.rs` (written by `app lift`) runs them with trycmd.

The commands that talk to a server run against a seeded one; the commands that
do not (version, generate, check, completion) run on their own.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
OUT = REPO / "rust" / "app-cases" / "cli"
ORIGINAL = REPO / "rust" / "harness" / "bin" / "headscale-original"

# The commands that need a server: they talk to it over the unix socket.
SERVER_CASES = [
    ["nodes", "list"],
    ["nodes", "list", "-o", "json"],
    ["nodes", "list", "--columns", "+os,+hostname"],
    ["nodes", "list", "--filter", "owner=alice"],
    ["nodes", "get", "1"],
    ["nodes", "get", "1", "-o", "json"],
    ["nodes", "get", "999"],
    ["nodes", "list", "--list-columns"],
    ["nodes", "routes", "list"],
    ["nodes", "routes", "list", "1"],
    ["nodes", "tags", "list"],
    ["users", "list"],
    ["users", "list", "-o", "json"],
    ["users", "get", "1"],
    ["users", "get", "1", "-o", "json"],
    ["users", "get", "999"],
    ["auth", "keys", "list"],
    ["auth", "keys", "list", "-o", "json"],
    ["auth", "keys", "get", "1"],
    ["api", "keys", "list"],
    ["api", "keys", "list", "-o", "json"],
    ["api", "oauth-clients", "list"],
    ["policy", "get"],
    ["policy", "get", "-o", "json"],
    ["debug", "health"],
    ["api", "whoami"],
]

# The commands that run on their own.
LOCAL_CASES = [
    ["version"],
    ["--version"],
    ["generate", "private-key"],
    ["generate", "config"],
    ["check", "policy", "ok.hujson"],
    ["check", "policy", "tests.hujson"],
    ["check", "policy", "bad.hujson"],
    ["check", "policy", "missing.hujson"],
    ["completion", "bash"],
    ["completion", "zsh"],
    ["completion", "fish"],
    ["help"],
    [],
    ["nope"],
]

# Policy files the `check policy` cases read. They are written beside the
# cases, and the binary runs with the cases directory as its working
# directory, so the cases name them by their bare file name.
CHECK_POLICY_FIXTURES = {
    "ok.hujson": """// A policy with no tests.
{
  "acls": [
    { "action": "accept", "src": ["*"], "dst": ["*:*"] },
  ],
}
""",
    "tests.hujson": """// A policy whose two tests pass against its stand-ins.
{
  "acls": [
    { "action": "accept", "src": ["alice@"], "dst": ["tag:web:22"] },
  ],
  "tagOwners": { "tag:web": ["alice@"] },
  "tests": [
    { "src": "alice@", "accept": ["tag:web:22"] },
    { "src": "alice@", "deny": ["tag:web:80"] },
  ],
}
""",
    "bad.hujson": """{"acls":[{
""",
}


def run_case(args, cwd, env=None):
    proc = subprocess.run(
        [str(ORIGINAL), *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout, proc.stderr


def write_case(name, args, code, stdout, stderr):
    OUT.mkdir(parents=True, exist_ok=True)
    toml = ["[args]"]
    toml += [json.dumps(a) for a in args]
    toml += ["", "[exit]", f"code = {code}", ""]
    (OUT / f"{name}.toml").write_text("\n".join(toml))
    (OUT / f"{name}.stdout").write_text(normalize(stdout))
    (OUT / f"{name}.stderr").write_text(normalize(stderr))


def name_of(args):
    if not args:
        return "no-args"
    return "-".join(a.strip("/") or "slash" for a in args).replace(":", "")


# The CLI renders times relative to now ("3h ago", "in 355282d") and prints
# secrets it has just made. Both change on every run, so the recorded
# expectation and the output of the port are put through the same rules before
# they are compared. `rust/app/tests/cli_cases.rs` applies these rules too.
NORMALIZERS = [
    # "3h ago", "12d ago", "now"
    (re.compile(r"\b\d+(?:\.\d+)?(?:ns|µs|us|ms|s|m|h|d|w|y) ago\b"), "[..] ago"),
    # "in 89d", "in 355282d"
    (re.compile(r"\bin \d+(?:\.\d+)?(?:ns|µs|us|ms|s|m|h|d|w|y)\b"), "in [..]"),
    # "2026-12-04 03:49 UTC"
    (re.compile(r"\b\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})? UTC\b"), "[..]"),
    # "2026-12-04T03:49:03.370705Z"
    (
        re.compile(
            r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b"
        ),
        "[..]",
    ),
    # a key the server just made
    (re.compile(r"\bprivkey:[0-9a-f]{64}\b"), "privkey:[..]"),
    (re.compile(r"\bhskey-[a-z]+-[0-9a-f]{12}-[0-9a-f]{64}\b"), "[..]"),
    (re.compile(r"\bnodekey:[0-9a-f]{64}\b"), "nodekey:[..]"),
    # a path in a temporary directory: it differs on every run
    (re.compile(r"(?:/private)?/var/folders/[^\s\"]*"), "[..]"),
    (re.compile(r"/tmp/[^\s\"]*"), "[..]"),
]


def normalize(text):
    for pattern, replacement in NORMALIZERS:
        text = pattern.sub(replacement, text)
    return text


def main():
    if not ORIGINAL.exists():
        sys.exit(f"the original is not built: {ORIGINAL} (run rust/harness/build-original.sh)")

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    # The local commands, in the cases directory itself, so the policy
    # fixtures are found under the same relative names the cases pass.
    for name, text in CHECK_POLICY_FIXTURES.items():
        (OUT / name).write_text(text)
    for args in LOCAL_CASES:
        code, stdout, stderr = run_case(args, OUT)
        write_case(name_of(args), args, code, stdout, stderr)
        print(f"local   {name_of(args):30} exit={code}")

    # The server commands, against a seeded server.
    work = tempfile.mkdtemp()
    server = None
    try:
        subprocess.run(["sh", str(HERE / "seed.sh")], cwd=work, check=True)
        env = dict(os.environ, PORT="18111")
        server = subprocess.Popen(
            ["sh", str(HERE / "serve.sh"), str(ORIGINAL)],
            cwd=work,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        import time

        for _ in range(120):
            if (pathlib.Path(work) / "headscale.sock").exists():
                break
            time.sleep(0.5)
        else:
            sys.exit("the server did not come up")

        for args in SERVER_CASES:
            code, stdout, stderr = run_case(args, work)
            write_case(name_of(args), args, code, stdout, stderr)
            print(f"server  {name_of(args):30} exit={code}")
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
        shutil.rmtree(work, ignore_errors=True)

    print(f"\n{len(LOCAL_CASES) + len(SERVER_CASES)} CLI cases written to {OUT}")


if __name__ == "__main__":
    main()
