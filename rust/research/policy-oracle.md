# The policy engine's oracle: 402 MB of Tailscale SaaS captures

`hscontrol/policy/v2/testdata/` holds 1,116 HuJSON files (402 MB) captured from a **Tailscale
hosted control plane** by an external capture tool. They are the specification for the policy
engine and the mapper, and they are the strongest oracle this port has.

## What is in there

| Family | Files | What it captures |
| --- | ---: | --- |
| `acl_results/` | 231 | ACL rules: per node, `packet_filter_rules` and `packet_filter_matches` |
| `grant_results/` | 339 | the same, for grant-based policies |
| `routes_results/` | 152 | route visibility and approval per node |
| `ssh_results/` | 148 | the SSH policy per node |
| `nodeattrs_results/` | 98 | node attributes (posture) and the peer capabilities they produce |
| `policytest_results/` | 72 | the outcome of a policy's own `tests` and `sshTests` |
| `sshtest_results/` | 53 | the SSH test outcomes |
| `dns_results/` | 12 | the DNS configuration per node |
| `users_results/` | 10 | the user resolution (groups, tags, auto-approvers) |
| `capver_results/` | 1 | the capability-version gating |

Each file is a `testcapture.Capture`
(`hscontrol/types/testcapture/`): a header comment (the test id, the description, how many nodes
have filter rules, when it was captured, the tool and schema versions) and a JSON body with:

- `schema_version`, `test_id`, `description`, `category`, `captured_at`, `tool_version`
- `input`: the **full policy** that was POSTed to the SaaS API, the API's response code, the
  tailnet's DNS and settings, and the scenario it was run from
- `topology`: the users and the nodes (hostname, tags, addresses, routable and approved routes)
- `captures`: per node, the `packet_filter_rules`, the `packet_filter_matches` and the whole
  `netmap` (self node, peers, DNS, SSH policy, capabilities)

## How to use it

The Go tests already do the right thing with it, and the Rust port should do the same:

- `hscontrol/policy/v2/tailscale_acl_data_compat_test.go` — the ACL runner: loads
  `testdata/acl_results/acl-*.hujson`, builds the topology, compiles the policy and compares the
  per-node filter rules with what SaaS answered.
- `tailscale_grants_compat_test.go`, `tailscale_routes_data_compat_test.go`,
  `tailscale_ssh_data_compat_test.go`, `tailscale_nodeattrs_compat_test.go`,
  `tailscale_users_compat_test.go`, `tailscale_sequence_compat_test.go`,
  `tailscale_dns_*` — the same for the other families.

The Rust port reads the same files and runs the same comparisons. The Go tests are the
specification of what each comparison must be; the capture files are the expected values.

## What this changes

- The policy engine (`hscontrol/policy/v2`, 7,594 lines) is not "port and hope": every family
  above is a table of cases with a known answer.
- The mapper's output is checked the same way, because the captures hold the whole netmap.
- A policy that compiles but differs from SaaS in a field order, a cap, a route visibility or an
  SSH rule fails loudly instead of silently.

## The traps the captures already pin down

- A node's `packet_filter_rules` are the **reduced** rules for that node, not the global policy:
  the reduction is part of the contract.
- `packet_filter_matches` carry `SrcCaps` and `Caps` as `null` when there are none: `null` and
  `[]` are different answers.
- The topology is anonymised but consistent: the users are `odin`, `thor` and `freya`, with
  `@example.com` and `@example.org` addresses; the nodes are Pokémon names. A port must use the
  same identities, or the captures do not apply.
- The `api_response_code` in `input` says whether SaaS accepted the policy at all; a scenario
  SaaS rejected must be rejected the same way.
