#!/usr/bin/env python3
"""Compare what the Rust control server put on the wire with what the Go
server did, by shape: the keys of every object, where the values are volatile.

    compare-netmap.py <evidence dir> <golden corpus dir>

Prints one PASS/FAIL line per check and exits non-zero on a difference. The
volatile values (keys, addresses, names, times) are not compared; the keys
and the fixed values are.
"""

import glob
import json
import sys


def keys(value):
    return sorted(value.keys())


def report(name, ours, go):
    if isinstance(go, (list, dict)) or isinstance(ours, (list, dict)):
        same = ours == go
    else:
        same = ours == go
    if same:
        print(f"PASS {name}: identical")
    else:
        print(f"FAIL {name}: ours={ours!r} go={go!r}")
    return same


def main(evidence, corpus):
    ours = json.load(open(f"{evidence}/tailscale-debug-netmap.json"))
    go = json.load(open(f"{corpus}/rich/client/tailscale-debug-netmap.json"))

    # What the Go server put on the wire for its own client, node 3 — the
    # keys of its own entry over every response the corpus dumped for it — and
    # what the client adds to its own entry (ComputedName), as the corpus's
    # client netmap shows. The entry grows Endpoints and HomeDERP once the
    # client reports them, as ours did before the capture.
    go_self_keys = set(go["SelfNode"].keys())
    for path in glob.glob(f"{corpus}/rich/mapresponses/3/*.json"):
        node = json.load(open(path)).get("Node")
        if node:
            go_self_keys |= set(node.keys())

    # Our first map against the Go server's first map for a tailnet with one
    # node, the simple scenario: the same DERP map, DNS, filter and policy.
    go_full = json.load(
        open(f"{corpus}/simple/mapresponses/1/2026-12-04T15-09-41.903858-change.json")
    )
    our_full = json.load(open(sorted(glob.glob(f"{evidence}/mapresponses/1/*-full.json"))[0]))

    ok = True
    ok &= report("netmap keys", keys(ours), keys(go))
    ok &= report(
        "SelfNode keys (vs the Go client's, plus the server's dumped entries)",
        keys(ours["SelfNode"]),
        sorted(go_self_keys),
    )
    ok &= report("DNS keys", keys(ours["DNS"]), keys(go["DNS"]))
    ok &= report("DERPMap regions", keys(ours["DERPMap"]["Regions"]), keys(go["DERPMap"]["Regions"]))
    ok &= report(
        "PacketFilterRules[0] keys",
        keys(ours["PacketFilterRules"][0]),
        keys(go["PacketFilterRules"][0]),
    )
    ok &= report("SelfNode.CapMap keys", keys(ours["SelfNode"]["CapMap"]), keys(go["SelfNode"]["CapMap"]))
    ok &= report(
        "SelfNode.Hostinfo keys",
        keys(ours["SelfNode"]["Hostinfo"]),
        keys(go["SelfNode"]["Hostinfo"]),
    )
    ok &= report("first map keys (vs the Go simple scenario's first map)", keys(our_full), keys(go_full))
    ok &= report("first map: SSHPolicy", our_full.get("SSHPolicy"), go_full.get("SSHPolicy"))
    ok &= report("first map: Debug", our_full.get("Debug"), go_full.get("Debug"))
    ok &= report("first map: DNSConfig", our_full.get("DNSConfig"), go_full.get("DNSConfig"))
    ok &= report("first map: DERPMap", our_full.get("DERPMap"), go_full.get("DERPMap"))
    ok &= report("first map: Domain", our_full.get("Domain"), go_full.get("Domain"))
    ok &= report(
        "first map: PacketFilters keys",
        keys(our_full.get("PacketFilters", {})),
        keys(go_full.get("PacketFilters", {})),
    )
    ok &= report(
        "first map: UserProfiles[0] keys",
        keys(our_full["UserProfiles"][0]),
        keys(go_full["UserProfiles"][0]),
    )
    ok &= report("first map: no Peers with one node", "Peers" in our_full, "Peers" in go_full)

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
