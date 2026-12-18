// Command huscan is the oracle of the port's policy reader: it answers, for a
// list of files, what the original's own library makes of each one.
//
// Five questions, one per flag:
//
//   - by default, `hujson.Standardize`: `ok <sha256>` or `err <error>`. The
//     port's reader is `state_rs::policy::hujson`, and
//     `rust/state-rs/tests/policy_hujson.rs` compares the two.
//   - `-check`, `v2.CheckPolicyText`: `ok` or `err <error>`, for the same test.
//   - `-policy`, the decode: for a captured policy, the five sections of the ACL
//     family decoded with the original's own types (`hscontrol/policy/v2`) and
//     printed as the canonical dump below. The port's decode is
//     `state_rs::policy::types`, and `rust/state-rs/tests/policy_types.rs`
//     compares the two dumps byte for byte.
//   - `-filter`, the compile: for a captured policy, the packet filter the
//     original gives each node of the capture's topology, through
//     `NewPolicyManager` and `FilterForNode` — the same call the original's ACL
//     test compares against the hosted control plane's own answers. The port's
//     compile is `state_rs::policy::compile`, and
//     `rust/state-rs/tests/policy_filter.rs` compares the two dumps byte for
//     byte.
//   - `-validate`, decode and validate together: `v2.ParsePolicy`, the call the
//     server makes when it reads a policy, giving `ok` or `err <error>` per
//     capture. The port is `state_rs::policy::{types,validate}` (decode then
//     validate), and `rust/state-rs/tests/policy_validate.rs` compares the
//     accept/refuse decisions.
//   - `-checkpolicy`, `v2.CheckPolicy`: the check `headscale check policy` runs,
//     against the stand-in users and nodes built from the policy, giving `ok`
//     or `err <error>` per capture. The port is
//     `state_rs::policy::test::{check_policy,validate_policy,stand_ins}`, and
//     `rust/state-rs/tests/policy_check.rs` compares the accept/refuse decision
//     and the exact `test(s) failed` text.
//   - `-nodeattrs`, node attributes: `NewPolicyManager` then `NodeCapMap` for
//     every node of the topology, printed as the canonical dump below. The
//     port is `state_rs::policy::node_attrs`, and
//     `rust/state-rs/tests/policy_nodeattrs.rs` compares the two dumps byte for
//     byte.
//   - `-ssh`, the SSH policy: `NewPolicyManager` then
//     `SSHPolicy("https://unused", node.View())` for every node of the topology,
//     printed as the canonical dump below. The port is `state_rs::policy::ssh`,
//     and `rust/state-rs/tests/policy_ssh.rs` compares the two dumps byte for
//     byte.
//   - `-matchers`, the matcher layer and the grant-derived bookkeeping:
//     `NewPolicyManager`, then for every node of the topology its
//     `MatchersForNode` (flags, `DebugString` and membership/overlap queries),
//     `NodeNeedsPeerRecompute`, `NodeIsViaTarget` and its peers from
//     `BuildPeerMap`. The port is `state_rs::policy::{matcher,compile}`, and
//     `rust/state-rs/tests/policy_matcher.rs` compares the two dumps byte for
//     byte.
//   - `-owners`, tag owners and auto-approvers: the two maps read out of
//     `PolicyManager.DebugString()`, and the decisions the manager answers from
//     them (`NodeCanHaveTag`, `UserCanHaveTag`, `NodeCanApproveRoute`,
//     `PolicyTags`, `TagExists`, `UndefinedTag`, `TagsOwnedByTags`,
//     `TagOwnedByTags`) over a truth table derived from the policy and the
//     topology. The port is `state_rs::policy::owners`, and
//     `rust/state-rs/tests/policy_owners.rs` compares the two dumps byte for
//     byte.
//   - `-manager`, the `PolicyManager` itself: runs the original's manager
//     through the step script of each fixture in
//     `rust/state-rs/tests/fixtures/policy-manager/` (policy writes, user and
//     node updates, SSH checks, via routes, caps, filters, matchers, peer maps
//     and the synchronisation decisions) and dumps every step's answer. The
//     port is `state_rs::policy::manager`, and
//     `rust/state-rs/tests/policy_manager.rs` compares the two dumps byte for
//     byte.
//   - `-tests`, the `tests` and `sshTests` blocks: builds the original's
//     `PolicyManager` from each capture's `input.full_policy` and topology,
//     then asks `RunTests`, `RunSSHTests` and `SetPolicy`, printing each
//     answer with its error text. The port is `state_rs::policy::test` and
//     `state_rs::policy::sshtest` through `state_rs::policy::manager`, and
//     `rust/state-rs/tests/policy_tests.rs` compares the two dumps byte for
//     byte over `policytest_results/` and `sshtest_results/`.
//
// The sections are decoded one by one rather than through `ParsePolicy`, because
// `ParsePolicy` also runs the original's cross-field validation (undefined tags
// and groups, autogroup rules), which is a later step than the decode and
// refuses policies the capture's own control plane accepted.
//
// # The dump
//
// One section per pair of lines: a header `name count`, then one line per entry,
// `|`-separated fields. Sections in a fixed order, map entries sorted by their
// key's text, list entries in the order the policy wrote them. An alias is
// rendered by its own `String`, a destination as `alias:ports` with `*` for the
// whole range.
//
//	groups 1
//	group:admins|odin@example.com,thor@example.org
//	hosts 1
//	internal|10.0.0.0/8
//	tagOwners 1
//	tag:exit|odin@example.com
//	acls 1
//	accept|tcp|*|*:*
//	autoApprovers.routes 1
//	0.0.0.0/0|tag:exit
//	autoApprovers.exitNode 0
package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	json "encoding/json/v2"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/config"
	v2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/tailscale/hujson"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
)

func main() {
	text := flag.String("text", "", "answer for this text instead of for a file")
	print := flag.Bool("print", false, "print the standard document instead of its hash")
	check := flag.Bool("check", false, "answer v2.CheckPolicyText for each file instead")
	decode := flag.Bool("policy", false, "decode the captured policy of each file and dump it")
	filters := flag.Bool("filter", false, "compile the captured policy for each node and dump its packet filter")
	matchers := flag.Bool("matchers", false, "dump matchers, recompute classification and peers for each node")
	owners := flag.Bool("owners", false, "dump tag owners, auto-approvers and the decisions they answer")
	manager := flag.Bool("manager", false, "run a policy-manager fixture script and dump each step's answer")
	testsMode := flag.Bool("tests", false, "run the capture's policy tests and dump the manager's answers")
	validates := flag.Bool("validate", false, "answer v2.ParsePolicy (decode and validate) for each capture")
	checkPolicy := flag.Bool("checkpolicy", false, "answer v2.CheckPolicy (tests against stand-ins) for each capture")
	explain := flag.Bool("explain", false, "answer config.PolicyRefusal for each policy text (raw file, not a capture)")
	nodeAttrs := flag.Bool("nodeattrs", false, "dump the compiled node capability map of every node")
	sshPolicy := flag.Bool("ssh", false, "dump the compiled SSH policy of every node")
	nodeStore := flag.Bool("nodestore", false, "run a NodeStore fixture script and dump each step's answer")
	flag.Parse()

	if *text != "" {
		if *explain {
			fmt.Println(explainPolicy([]byte(*text)))

			return
		}

		if *print {
			standard, err := hujson.Standardize([]byte(*text))
			if err != nil {
				fmt.Println("err", err)

				return
			}

			fmt.Printf("%q\n", standard)

			return
		}

		fmt.Println(answer([]byte(*text)))

		return
	}

	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "huscan: name a file, or a text with -text")
		os.Exit(2)
	}

	for _, path := range flag.Args() {
		b, err := os.ReadFile(path)
		if err != nil {
			fmt.Printf("err reading %s: %v\n", path, err)

			continue
		}

		switch {
		case *check:
			fmt.Println(checkPolicyText(b))
		case *decode:
			// A marker per file: a dump is several lines, and the caller reads
			// them back one file at a time.
			fmt.Println("--- " + path)
			// The dump ends with a newline of its own; an error line gets one
			// here so that every block is a header and whole lines.
			fmt.Print(decodeCapture(b))
		case *filters:
			fmt.Println("--- " + path)
			fmt.Print(filterCapture(b))
		case *matchers:
			fmt.Println("--- " + path)
			fmt.Print(matchersCapture(b))
		case *owners:
			fmt.Println("--- " + path)
			fmt.Print(ownersCapture(b))
		case *manager:
			fmt.Println("--- " + path)
			fmt.Print(managerCapture(b))
		case *testsMode:
			fmt.Println("--- " + path)
			fmt.Print(testsCapture(b))
		case *nodeAttrs:
			fmt.Println("--- " + path)
			fmt.Print(nodeAttrsCapture(b))
		case *sshPolicy:
			fmt.Println("--- " + path)
			fmt.Print(sshCapture(b))
		case *validates:
			fmt.Println("--- " + path)
			fmt.Print(validateCapture(b))
		case *checkPolicy:
			fmt.Println("--- " + path)
			fmt.Print(checkPolicyCapture(b))
		case *nodeStore:
			fmt.Println("--- " + path)
			fmt.Print(nodeStoreCapture(b))
		case *explain:
			fmt.Println(explainPolicy(b))
		default:
			fmt.Println(answer(b))
		}
	}
}

// explainPolicy is config.CheckPolicyText and config.PolicyRefusal: the
// structured refusal `headscale check policy` prints, as JSON, or `ok <count>`.
func explainPolicy(b []byte) string {
	n, err := config.CheckPolicyText(b)
	if err != nil {
		out, merr := json.Marshal(config.PolicyRefusal(b, err))
		if merr != nil {
			return fmt.Sprintf("err marshal: %v", merr)
		}

		return string(out)
	}

	return fmt.Sprintf("ok %d", n)
}

// checkPolicyText is `v2.CheckPolicyText`, which is the answer start-up, a
// reload, the file watch and API v0 give for the same bytes.
func checkPolicyText(b []byte) string {
	if err := v2.CheckPolicyText(b); err != nil {
		return fmt.Sprintf("err %v", err)
	}

	return "ok"
}

// answer is one line: what hujson makes of b, and the hash of the standard
// document it standardizes to.
func answer(b []byte) string {
	standard, err := hujson.Standardize(b)
	if err != nil {
		return fmt.Sprintf("err %v", err)
	}

	return fmt.Sprintf("ok %x", sha256.Sum256(standard))
}

// decodeCapture reads the policy of a capture and dumps what it decodes to, or
// `err <error>`.
func decodeCapture(capture []byte) string {
	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	dump, err := dumpPolicy(text)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	return dump
}

// policyText is the policy a capture holds: `input.full_policy`, which is a
// string in some captures and a JSON value in others.
func policyText(capture []byte) ([]byte, error) {
	standard, err := hujson.Standardize(bytes.Clone(capture))
	if err != nil {
		return nil, fmt.Errorf("capture: %w", err)
	}

	var envelope struct {
		Input struct {
			FullPolicy any `json:"full_policy"`
		} `json:"input"`
	}

	if err := json.Unmarshal(standard, &envelope); err != nil {
		return nil, fmt.Errorf("capture: %w", err)
	}

	switch policyText := envelope.Input.FullPolicy.(type) {
	case string:
		return []byte(policyText), nil
	case nil:
		return nil, fmt.Errorf("capture holds no input.full_policy")
	default:
		// A capability value is a `tailcfg.RawMessage`: it keeps the bytes of
		// the policy text, key order included. json/v2 leaves map order to Go's
		// map iteration unless asked, which would make that order change from
		// run to run, so marshal the captured policy deterministically.
		return json.Marshal(policyText, json.Deterministic(true))
	}
}

// dumpPolicy decodes the five sections of the ACL family and renders them.
func dumpPolicy(text []byte) (string, error) {
	standard, err := hujson.Standardize(bytes.Clone(text))
	if err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}

	var sections struct {
		Groups        v2.Groups             `json:"groups"`
		Hosts         v2.Hosts              `json:"hosts"`
		TagOwners     v2.TagOwners          `json:"tagOwners"`
		ACLs          []v2.ACL              `json:"acls"`
		AutoApprovers v2.AutoApproverPolicy `json:"autoApprovers"`
	}

	// The policy's own names are exactly these, so a name the original would
	// refuse is refused here too.
	if err := json.Unmarshal(
		standard,
		&sections,
		json.DefaultOptionsV2(),
		json.MatchCaseInsensitiveNames(true),
		json.RejectUnknownMembers(true),
	); err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}

	var out strings.Builder

	groups := make([]string, 0, len(sections.Groups))
	for group, members := range sections.Groups {
		text := make([]string, len(members))
		for i, member := range members {
			text[i] = string(member)
		}

		groups = append(groups, string(group)+"|"+strings.Join(text, ","))
	}

	writeSection(&out, "groups", groups)

	hosts := make([]string, 0, len(sections.Hosts))
	for host, prefix := range sections.Hosts {
		hosts = append(hosts, string(host)+"|"+prefix.String())
	}

	writeSection(&out, "hosts", hosts)

	owners := make([]string, 0, len(sections.TagOwners))
	for tag, tagOwners := range sections.TagOwners {
		owners = append(owners, string(tag)+"|"+ownerText(tagOwners))
	}

	writeSection(&out, "tagOwners", owners)

	acls := make([]string, 0, len(sections.ACLs))
	for _, acl := range sections.ACLs {
		sources := make([]string, len(acl.Sources))
		for i, source := range acl.Sources {
			sources[i] = source.String()
		}

		destinations := make([]string, len(acl.Destinations))
		for i, destination := range acl.Destinations {
			destinations[i] = destinationText(destination)
		}

		acls = append(acls,
			string(acl.Action)+"|"+string(acl.Protocol)+"|"+
				strings.Join(sources, ",")+"|"+strings.Join(destinations, ","))
	}

	writeSection(&out, "acls", acls)

	routes := make([]string, 0, len(sections.AutoApprovers.Routes))
	for route, approvers := range sections.AutoApprovers.Routes {
		routes = append(routes, route.String()+"|"+autoApproverText(approvers))
	}

	writeSection(&out, "autoApprovers.routes", routes)
	writeSection(&out, "autoApprovers.exitNode", []string{autoApproverText(sections.AutoApprovers.ExitNode)})

	return out.String(), nil
}

// writeSection prints a header with the count, then the entries sorted by text.
// An empty section still prints its header, so a decode that lost a section
// cannot look like one the policy never had.
func writeSection(out *strings.Builder, name string, entries []string) {
	sort.Strings(entries)

	fmt.Fprintf(out, "%s %d\n", name, len(entries))

	for _, entry := range entries {
		out.WriteString(entry)
		out.WriteString("\n")
	}
}

// destinationText renders a destination the way the port does: the alias, then
// the ports, `*` for the whole range.
func destinationText(destination v2.AliasWithPorts) string {
	var out strings.Builder

	out.WriteString(destination.Alias.String())
	out.WriteString(":")

	if len(destination.Ports) == 1 &&
		destination.Ports[0].First == 0 && destination.Ports[0].Last == 65535 {
		out.WriteString("*")

		return out.String()
	}

	for i, portRange := range destination.Ports {
		if i > 0 {
			out.WriteString(",")
		}

		out.WriteString(strconv.FormatUint(uint64(portRange.First), 10))

		if portRange.First != portRange.Last {
			out.WriteString("-")
			out.WriteString(strconv.FormatUint(uint64(portRange.Last), 10))
		}
	}

	return out.String()
}

// ownerText and autoApproverText are the same list rendered through the
// interfaces the two fields share.
func ownerText(owners v2.Owners) string {
	text := make([]string, len(owners))
	for i, owner := range owners {
		text[i] = owner.String()
	}

	return strings.Join(text, ",")
}

func autoApproverText(approvers v2.AutoApprovers) string {
	text := make([]string, len(approvers))
	for i, approver := range approvers {
		text[i] = approver.String()
	}

	return strings.Join(text, ",")
}

// filterCapture compiles the policy of a capture for every node the capture has
// answers for, and dumps the packet filter each node is given.
//
// The path is the original's own: `NewPolicyManager` parses and compiles, and
// `FilterForNode` answers per node exactly as `MapResponse.PacketFilter` gets
// it. A capture the hosted control plane refused is `skip`, because what it
// tests is the original's `validate()`, which is a later step than the compile.
func filterCapture(capture []byte) string {
	var envelope struct {
		TestID   string `json:"test_id"`
		Error    bool   `json:"error"`
		Topology struct {
			Nodes map[string]topologyNode `json:"nodes"`
		} `json:"topology"`
		Captures map[string]any `json:"captures"`
	}

	standard, err := hujson.Standardize(bytes.Clone(capture))
	if err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	if err := json.Unmarshal(standard, &envelope); err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	if envelope.Error {
		return "skip\n"
	}

	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	users, nodes, err := buildUsersAndNodes(envelope.Topology.Nodes)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	pm, err := v2.NewPolicyManager(text, users, nodes.ViewSlice())
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	var out strings.Builder

	fmt.Fprintf(&out, "test %s\n", envelope.TestID)
	fmt.Fprintf(&out, "acls %s\n", aclsPresence(text))

	for _, name := range sortedKeys(envelope.Captures) {
		node := findNode(nodes, name)
		if node == nil {
			return fmt.Sprintf("err %s: node %q is not in the topology\n", envelope.TestID, name)
		}

		rules, err := pm.FilterForNode(node.View())
		if err != nil {
			return fmt.Sprintf("err %s/%s: %v\n", envelope.TestID, name, err)
		}

		fmt.Fprintf(&out, "node %s %d\n", name, len(rules))

		for _, rule := range rules {
			out.WriteString(ruleText(rule))
			out.WriteString("\n")
		}
	}

	return out.String()
}

// matchersCapture dumps the matcher layer of the capture's policy for every
// node of its topology: the node's recompute classification and via-target
// flag, its sorted peers from BuildPeerMap, and every Match that
// MatchersForNode returns (its two internet flags, DebugString, and the
// membership/overlap queries applied to the node's own addresses and routes).
func matchersCapture(capture []byte) string {
	var envelope struct {
		TestID   string `json:"test_id"`
		Error    bool   `json:"error"`
		Topology struct {
			Nodes map[string]topologyNode `json:"nodes"`
		} `json:"topology"`
	}

	standard, err := hujson.Standardize(bytes.Clone(capture))
	if err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	if err := json.Unmarshal(standard, &envelope); err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	if envelope.Error {
		return "skip\n"
	}

	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	users, nodes, err := buildUsersAndNodes(envelope.Topology.Nodes)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	pm, err := v2.NewPolicyManager(text, users, nodes.ViewSlice())
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	names := make(map[types.NodeID]string, len(nodes))
	for _, node := range nodes {
		names[node.ID] = node.GivenName
	}

	peerMap := pm.BuildPeerMap(nodes.ViewSlice())

	var out strings.Builder

	fmt.Fprintf(&out, "test %s\n", envelope.TestID)

	for _, node := range nodes {
		view := node.View()

		matches, err := pm.MatchersForNode(view)
		if err != nil {
			return fmt.Sprintf("err %s/%s: %v\n", envelope.TestID, node.GivenName, err)
		}

		peerIDs := append([]types.NodeID(nil), peerMap[node.ID]...)
		peerNames := make([]string, 0, len(peerIDs))
		for _, id := range peerIDs {
			if name, ok := names[id]; ok {
				peerNames = append(peerNames, name)
			}
		}
		sort.Strings(peerNames)

		fmt.Fprintf(
			&out,
			"node %s recompute=%t viatarget=%t peers=%d matchers=%d\n",
			node.GivenName,
			pm.NodeNeedsPeerRecompute(view),
			pm.NodeIsViaTarget(view),
			len(peerNames),
			len(matches),
		)

		for _, peer := range peerNames {
			fmt.Fprintf(&out, "peer %s\n", peer)
		}

		ips := node.IPs()
		subnetRoutes := node.SubnetRoutes()
		allRanges := types.RouteRanges(node.AllApprovedRoutes())

		for i, m := range matches {
			fmt.Fprintf(
				&out,
				"match %d internet=%t capinternet=%t\n",
				i,
				m.DestsIsTheInternet(),
				m.CapDestsIsTheInternet(),
			)
			out.WriteString(m.DebugString())
			fmt.Fprintf(
				&out,
				"query %d src_ip=%t dst_ip=%t src_pfx=%t dst_pfx=%t src_rng=%t dst_rng=%t\n",
				i,
				m.SrcsContainsIPs(ips...),
				m.DestsContainsIP(ips...),
				m.SrcsOverlapsPrefixes(subnetRoutes...),
				m.DestsOverlapsPrefixes(subnetRoutes...),
				m.SrcsOverlapsRanges(allRanges),
				m.DestsOverlapsRanges(allRanges),
			)
		}
	}

	return out.String()
}

// topologyNode is what a capture records of a node, the fields the compile
// reads.
type topologyNode struct {
	Hostname       string   `json:"hostname"`
	IPv4           string   `json:"ipv4"`
	IPv6           string   `json:"ipv6"`
	Tags           []string `json:"tags"`
	User           string   `json:"user"`
	RoutableIPs    []string `json:"routable_ips"`
	ApprovedRoutes []string `json:"approved_routes"`
}

// buildUsersAndNodes builds the capture's topology as the original's ACL test
// does (`buildACLUsersAndNodes`), apart from the order: that test walks a Go map,
// and this dump walks the names sorted, so that two runs of the same policy
// produce the same bytes.
func buildUsersAndNodes(topology map[string]topologyNode) (types.Users, types.Nodes, error) {
	users := types.Users{
		{ID: 1, Name: "odin", Email: "odin@example.com"},
		{ID: 2, Name: "thor", Email: "thor@example.org"},
		{ID: 3, Name: "freya", Email: "freya@example.com"},
	}

	names := make([]string, 0, len(topology))
	for name := range topology {
		names = append(names, name)
	}

	sort.Strings(names)

	nodes := make(types.Nodes, 0, len(names))

	for i, name := range names {
		def := topology[name]

		ipv4, err := netip.ParseAddr(def.IPv4)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: ipv4 %q: %w", name, def.IPv4, err)
		}

		ipv6, err := netip.ParseAddr(def.IPv6)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: ipv6 %q: %w", name, def.IPv6, err)
		}

		node := &types.Node{
			ID:             types.NodeID(i + 1), //nolint:gosec // a capture has a handful of nodes
			GivenName:      name,
			IPv4:           &ipv4,
			IPv6:           &ipv6,
			Tags:           def.Tags,
			ApprovedRoutes: []netip.Prefix{},
		}

		hostinfo := &tailcfg.Hostinfo{}
		for _, route := range def.RoutableIPs {
			prefix, err := netip.ParsePrefix(route)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: routable route %q: %w", name, route, err)
			}

			hostinfo.RoutableIPs = append(hostinfo.RoutableIPs, prefix)
		}

		node.Hostinfo = hostinfo

		for _, route := range def.ApprovedRoutes {
			prefix, err := netip.ParsePrefix(route)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: approved route %q: %w", name, route, err)
			}

			node.ApprovedRoutes = append(node.ApprovedRoutes, prefix)
		}

		// A tagged node is owned by its tags and has no user; an untagged one is
		// its user's, the first user unless the capture names another.
		if len(def.Tags) == 0 {
			user := &users[0]

			for i := range users {
				if users[i].Name == def.User {
					user = &users[i]

					break
				}
			}

			node.User = user
			node.UserID = &user.ID
		}

		nodes = append(nodes, node)
	}

	return users, nodes, nil
}

func findNode(nodes types.Nodes, name string) *types.Node {
	for _, node := range nodes {
		if node.GivenName == name {
			return node
		}
	}

	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	return keys
}

// aclsPresence reports whether the policy held an `acls` member at all: an
// absent one compiles to the allow-all default, an empty one to no rules.
func aclsPresence(text []byte) string {
	standard, err := hujson.Standardize(bytes.Clone(text))
	if err != nil {
		return "unknown"
	}

	var sections struct {
		ACLs *[]v2.ACL `json:"acls"`
	}

	err = json.Unmarshal(standard, &sections, json.MatchCaseInsensitiveNames(true))
	if err != nil {
		return "unknown"
	}

	if sections.ACLs == nil {
		return "absent"
	}

	return "present"
}

// ruleText renders one rule: the sources, the protocols as the original prints
// them in a merge key, then the destinations. Each destination is
// `address:first-last`, or `address/bits` for a capability rule, which no ACL
// compiles to.
func ruleText(rule tailcfg.FilterRule) string {
	var out strings.Builder

	if len(rule.CapGrant) > 0 {
		out.WriteString("cap|")
	}

	out.WriteString(strings.Join(rule.SrcIPs, ","))
	out.WriteString("|")
	out.WriteString(fmt.Sprint(rule.IPProto))
	out.WriteString("|")

	if len(rule.CapGrant) > 0 {
		var dsts, caps []string

		for _, grant := range rule.CapGrant {
			for _, dst := range grant.Dsts {
				dsts = append(dsts, dst.String())
			}

			keys := make([]string, 0, len(grant.CapMap))
			for capName := range grant.CapMap {
				keys = append(keys, string(capName))
			}

			sort.Strings(keys)

			for _, capName := range keys {
				values := grant.CapMap[peercap.Cap(capName)]
				text := make([]string, len(values))

				for i, value := range values {
					text[i] = string(value)
				}

				caps = append(caps, capName+"="+strings.Join(text, ";"))
			}
		}

		out.WriteString(strings.Join(dsts, ","))
		out.WriteString("|")
		out.WriteString(strings.Join(caps, ","))

		return out.String()
	}

	dsts := make([]string, len(rule.DstPorts))
	for i, dst := range rule.DstPorts {
		dsts[i] = fmt.Sprintf("%s:%d-%d", dst.IP, dst.Ports.First, dst.Ports.Last)
	}

	out.WriteString(strings.Join(dsts, ","))

	return out.String()
}

// ownersCapture dumps the tag owners, the auto-approvers and the exit-node set
// the original's PolicyManager compiled, then its answers to the authorization
// questions that read them.
//
// The two maps are read out of DebugString(), which prints them under
// "AutoApprover (N):" and "TagOwner (N):" (no accessor exposes them). DebugString
// does not print the exit set; the approve rows for 0.0.0.0/0 and ::/0 observe
// it per node, which is complete because it only ever holds node addresses.
//
// Every candidate the rows are built from is derived from the decoded policy
// and the topology the same way the port's test derives it: declared tags, node
// tags and two fixed tag strings; route prefixes from the policy's routes plus
// derived supernets, subnets, unmasked spellings, fixed prefixes and node
// addresses; owner-tag lists from the tag candidates.
func ownersCapture(capture []byte) string {
	var envelope struct {
		TestID   string `json:"test_id"`
		Error    bool   `json:"error"`
		Topology struct {
			Nodes map[string]topologyNode `json:"nodes"`
		} `json:"topology"`
	}

	standard, err := hujson.Standardize(bytes.Clone(capture))
	if err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	if err := json.Unmarshal(standard, &envelope); err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	if envelope.Error {
		return "skip\n"
	}

	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	users, nodes, err := buildUsersAndNodes(envelope.Topology.Nodes)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	pm, err := v2.NewPolicyManager(text, users, nodes.ViewSlice())
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	tagOwners, autoApprovers, err := managerOwnerMaps(pm.DebugString())
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	var out strings.Builder

	fmt.Fprintf(&out, "test %s\n", envelope.TestID)
	writeSection(&out, "tagowner", rangeRows(tagOwners))
	writeSection(&out, "autoapprover", rangeRows(autoApprovers))

	policyTags := pm.PolicyTags()
	writeSection(&out, "policytags", policyTags)

	tags := tagCandidates(nodes, policyTags)

	tagExists := make([]string, 0, len(tags))
	for _, tag := range tags {
		tagExists = append(tagExists, fmt.Sprintf("%s|%t", tag, pm.TagExists(tag)))
	}
	writeSection(&out, "tagexists", tagExists)

	ownerSets := ownerTagSets(tags, policyTags)

	undefined := make([]string, 0, len(ownerSets))
	tagsOwned := make([]string, 0, len(ownerSets))
	for _, set := range ownerSets {
		joined := strings.Join(set, ",")

		tag, ok := pm.UndefinedTag(set)
		undefined = append(undefined, fmt.Sprintf("%s|%t|%s", joined, ok, tag))
		tagsOwned = append(tagsOwned, joined+"|"+strings.Join(pm.TagsOwnedByTags(set), ","))
	}
	writeSection(&out, "undefinedtag", undefined)
	writeSection(&out, "tagsowned", tagsOwned)

	tagOwned := make([]string, 0, len(tags)*len(ownerSets))
	for _, tag := range tags {
		for _, set := range ownerSets {
			tagOwned = append(tagOwned, fmt.Sprintf(
				"%s|%s|%t", tag, strings.Join(set, ","), pm.TagOwnedByTags(tag, set)))
		}
	}
	writeSection(&out, "tagowned", tagOwned)

	query := queryNodes(nodes, users)

	canHave := make([]string, 0, len(query)*len(tags))
	for _, node := range query {
		for _, tag := range tags {
			canHave = append(canHave, fmt.Sprintf(
				"%s|%s|%t", node.GivenName, tag, pm.NodeCanHaveTag(node.View(), tag)))
		}
	}
	writeSection(&out, "canhavetag", canHave)

	userCanHave := make([]string, 0, len(users)*len(tags))
	for i := range users {
		for _, tag := range tags {
			userCanHave = append(userCanHave, fmt.Sprintf(
				"%s|%s|%t", users[i].Name, tag, pm.UserCanHaveTag(users[i].View(), tag)))
		}
	}
	writeSection(&out, "usercanhave", userCanHave)

	routes := routeCandidates(autoApprovers, nodes)

	approve := make([]string, 0, len(query)*len(routes))
	for _, node := range query {
		for _, route := range routes {
			approve = append(approve, fmt.Sprintf(
				"%s|%s|%t", node.GivenName, route.String(), pm.NodeCanApproveRoute(node.View(), route)))
		}
	}
	writeSection(&out, "approve", approve)

	return out.String()
}

// rangeRows renders each map entry as `key|r1,r2`, the ranges in the order
// DebugString printed them (already sorted by the set).
func rangeRows(m map[string][]string) []string {
	rows := make([]string, 0, len(m))
	for key, ranges := range m {
		rows = append(rows, key+"|"+strings.Join(ranges, ","))
	}

	return rows
}

// managerOwnerMaps parses the AutoApprover and TagOwner sections of
// PolicyManager.DebugString.
func managerOwnerMaps(debug string) (map[string][]string, map[string][]string, error) {
	lines := strings.Split(debug, "\n")

	tagOwners, err := parseOwnerSection(lines, "TagOwner (")
	if err != nil {
		return nil, nil, err
	}

	autoApprovers, err := parseOwnerSection(lines, "AutoApprover (")
	if err != nil {
		return nil, nil, err
	}

	return tagOwners, autoApprovers, nil
}

// parseOwnerSection reads the lines after a `Name (N):` header: `\tkey:`, then
// zero or more `\t\trange` lines, until the first line that is not indented.
func parseOwnerSection(lines []string, header string) (map[string][]string, error) {
	start := -1

	for i, line := range lines {
		if strings.HasPrefix(line, header) && strings.HasSuffix(line, "):") {
			start = i + 1

			break
		}
	}

	if start < 0 {
		return nil, fmt.Errorf("no %s section in the manager dump", header)
	}

	result := map[string][]string{}
	current := ""

	for _, line := range lines[start:] {
		if strings.HasPrefix(line, "\t\t") {
			if current == "" {
				return nil, fmt.Errorf("range line before key in the %s section", header)
			}

			result[current] = append(result[current], strings.TrimPrefix(line, "\t\t"))

			continue
		}

		if strings.HasPrefix(line, "\t") {
			key := strings.TrimSuffix(strings.TrimPrefix(line, "\t"), ":")
			current = key
			result[key] = []string{}

			continue
		}

		break
	}

	return result, nil
}

// tagCandidates is the set of tag strings the rows ask about: the declared
// tags, the tags the nodes carry, one tag no policy declares and one string
// that is not a tag at all.
func tagCandidates(nodes types.Nodes, policyTags []string) []string {
	set := map[string]bool{
		"tag:absent-from-policy": true,
		"router":                 true,
	}

	for _, tag := range policyTags {
		set[tag] = true
	}

	for _, node := range nodes {
		for _, tag := range node.Tags {
			set[tag] = true
		}
	}

	out := make([]string, 0, len(set))
	for tag := range set {
		out = append(out, tag)
	}

	sort.Strings(out)

	return out
}

// ownerTagSets is the set of owner-tag lists the TagsOwnedByTags / TagOwnedByTags
// / UndefinedTag rows are asked about: the empty list, every single candidate,
// every declared tag plus the absent one in both orders, and one duplicated
// entry.
func ownerTagSets(tags, policyTags []string) [][]string {
	sets := make([][]string, 0, len(tags)+5)
	sets = append(sets, []string{})

	for _, tag := range tags {
		sets = append(sets, []string{tag})
	}

	all := append([]string{}, policyTags...)
	all = append(all, "tag:absent-from-policy")
	sort.Strings(all)
	sets = append(sets, append([]string{}, all...))

	reversed := append([]string{}, all...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}

	sets = append(sets, reversed)

	if len(policyTags) > 0 {
		sets = append(sets, []string{policyTags[0], policyTags[0]})
	}

	seen := map[string]bool{}
	out := make([][]string, 0, len(sets))

	for _, set := range sets {
		key := strings.Join(set, ",")
		if seen[key] {
			continue
		}

		seen[key] = true
		out = append(out, set)
	}

	sort.Slice(out, func(i, j int) bool {
		return strings.Join(out[i], ",") < strings.Join(out[j], ",")
	})

	return out
}

// routeCandidates is the set of routes the NodeCanApproveRoute rows ask about.
// It is derived only from the policy's route prefixes and the topology, and
// mirrors the port's derivation exactly.
func routeCandidates(autoApprovers map[string][]string, nodes types.Nodes) []netip.Prefix {
	set := map[string]netip.Prefix{}
	add := func(prefix netip.Prefix) {
		set[prefix.String()] = prefix
	}

	for _, text := range []string{
		"0.0.0.0/0", "::/0",
		"10.0.0.0/8", "10.0.0.0/24", "10.0.0.1/8", "10.1.0.0/16",
		"192.168.0.0/16", "192.168.1.0/24", "192.168.1.128/25",
		"172.16.0.0/12", "203.0.113.0/24",
		"2001:db8::/32", "2001:db8::/48", "2001:db8:1::/48",
	} {
		prefix, err := netip.ParsePrefix(text)
		if err == nil {
			add(prefix)
		}
	}

	for _, text := range sortedKeys(autoApprovers) {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			continue
		}

		add(prefix)

		masked := prefix.Masked()
		width := masked.Addr().BitLen()
		bits := prefix.Bits()

		if bits > 0 {
			add(netip.PrefixFrom(masked.Addr(), bits-1))
		}

		if bits < width {
			add(netip.PrefixFrom(masked.Addr(), bits+1))
			add(netip.PrefixFrom(masked.Addr().Next(), bits))
		}
	}

	for _, node := range nodes {
		if node.IPv4 != nil {
			add(netip.PrefixFrom(*node.IPv4, 32))
		}

		if node.IPv6 != nil {
			add(netip.PrefixFrom(*node.IPv6, 128))
		}
	}

	out := make([]netip.Prefix, 0, len(set))
	for _, prefix := range set {
		out = append(out, prefix)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].String() < out[j].String()
	})

	return out
}

// queryNodes adds two nodes the manager was not compiled with, to exercise
// NodeCanHaveTag's fallback for a node being registered: its address is not in
// tagOwnerMap yet, so ownership falls back to its user (a tagged node has none).
func queryNodes(nodes types.Nodes, users types.Users) types.Nodes {
	out := append(types.Nodes{}, nodes...)

	ipv4 := netip.MustParseAddr("100.64.0.99")
	ipv6 := netip.MustParseAddr("fd7a:115c:a1e0::63")
	user := &users[0]

	out = append(out, &types.Node{
		GivenName: "new-untagged",
		IPv4:      &ipv4,
		IPv6:      &ipv6,
		User:      user,
		UserID:    &user.ID,
	})

	ipv4 = netip.MustParseAddr("100.64.0.100")
	ipv6 = netip.MustParseAddr("fd7a:115c:a1e0::64")

	out = append(out, &types.Node{
		GivenName: "new-tagged",
		IPv4:      &ipv4,
		IPv6:      &ipv6,
		Tags:      []string{"tag:router"},
	})

	return out
}

// validateCapture answers v2.ParsePolicy for the capture's policy: the
// original's decode and validate together, the way a server reads a policy.
// Unlike -filter and -owners it ignores the capture's own `error` flag: the
// hosted control plane refused two policies headscale itself accepts, and the
// oracle here is the original's decision.
func validateCapture(capture []byte) string {
	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	if len(text) == 0 {
		return "ok\n"
	}

	if _, err := v2.ParsePolicy(text); err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	return "ok\n"
}

// checkPolicyCapture answers v2.CheckPolicy for the capture's policy: the
// write boundary, tests included, against the stand-in users and nodes built
// from the policy instead of a tailnet.
func checkPolicyCapture(capture []byte) string {
	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("capture err %v\n", err)
	}

	if err := v2.CheckPolicy(text); err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	return "ok\n"
}

// nodeAttrsCapture dumps the capability map `PolicyManager.NodeCapMap` answers
// for every node of the capture's topology. It ignores the capture's own
// `error` flag: the oracle is the original's decision, and a policy the
// original refuses is `err <error>` here and on the port's side.
func nodeAttrsCapture(capture []byte) string {
	var envelope struct {
		TestID   string `json:"test_id"`
		Topology struct {
			Nodes map[string]topologyNode `json:"nodes"`
		} `json:"topology"`
	}

	standard, err := hujson.Standardize(bytes.Clone(capture))
	if err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	if err := json.Unmarshal(standard, &envelope); err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	users, nodes, err := buildUsersAndNodes(envelope.Topology.Nodes)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	pm, err := v2.NewPolicyManager(text, users, nodes.ViewSlice())
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	var out strings.Builder

	fmt.Fprintf(&out, "test %s\n", envelope.TestID)

	for _, node := range nodes {
		caps := pm.NodeCapMap(node.ID)

		byName := make(map[string][]tailcfg.RawMessage, len(caps))
		for name, values := range caps {
			byName[string(name)] = values
		}

		fmt.Fprintf(&out, "node %s %d\n", node.GivenName, len(byName))

		for _, name := range sortedKeys(byName) {
			fmt.Fprintf(&out, "cap %s %s\n", name, rawMessageListText(byName[name]))
		}
	}

	return out.String()
}

// rawMessageListText renders Go's []tailcfg.RawMessage as JSON: a nil slice is
// `null`, a non-nil one an array of its raw elements.
func rawMessageListText(values []tailcfg.RawMessage) string {
	if values == nil {
		return "null"
	}

	parts := make([]string, len(values))
	for i, raw := range values {
		if len(raw) == 0 {
			parts[i] = "null"
		} else {
			parts[i] = string(raw)
		}
	}

	return "[" + strings.Join(parts, ",") + "]"
}

// sshCapture dumps the SSH policy `PolicyManager.SSHPolicy` answers for every
// node of the capture's topology. Like -nodeattrs it ignores the capture's own
// `error` flag and reports the original's own error as `err <error>`.
func sshCapture(capture []byte) string {
	var envelope struct {
		TestID   string `json:"test_id"`
		Topology struct {
			Nodes map[string]topologyNode `json:"nodes"`
		} `json:"topology"`
	}

	standard, err := hujson.Standardize(bytes.Clone(capture))
	if err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	if err := json.Unmarshal(standard, &envelope); err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	users, nodes, err := buildUsersAndNodes(envelope.Topology.Nodes)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	pm, err := v2.NewPolicyManager(text, users, nodes.ViewSlice())
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	var out strings.Builder

	fmt.Fprintf(&out, "test %s\n", envelope.TestID)

	for _, node := range nodes {
		policy, err := pm.SSHPolicy("https://unused", node.View())
		if err != nil {
			return fmt.Sprintf("err %v\n", err)
		}

		fmt.Fprintf(&out, "node %s %d\n", node.GivenName, len(policy.Rules))
		writeSSHPolicyRules(&out, policy.Rules)
	}

	return out.String()
}

// writeSSHPolicyRules renders the rules of one SSH policy in the canonical
// text both the capture and the manager fixture dumps use.
func writeSSHPolicyRules(out *strings.Builder, rules []*tailcfg.SSHRule) {
	for i, rule := range rules {
		fmt.Fprintf(out, "rule %d\n", i)

		fmt.Fprintf(out, "principals %d\n", len(rule.Principals))
		for _, principal := range rule.Principals {
			fmt.Fprintf(out, "principal %s\n", principal.NodeIP)
		}

		fmt.Fprintf(out, "sshUsers %d\n", len(rule.SSHUsers))
		for _, key := range sortedKeys(rule.SSHUsers) {
			fmt.Fprintf(out, "sshUser %s|%s\n", key, rule.SSHUsers[key])
		}

		var (
			action      tailcfg.SSHAction
			session     int64
			recorders   int
			onRecording bool
		)
		if rule.Action != nil {
			action = *rule.Action
			session = int64(action.SessionDuration)
			recorders = len(action.Recorders)
			onRecording = action.OnRecordingFailure != nil
		}

		fmt.Fprintf(out,
			"action reject=%t accept=%t sessionDuration=%d allowAgentForwarding=%t holdAndDelegate=%s allowLocalPortForwarding=%t allowRemotePortForwarding=%t message=%s recorders=%d onRecordingFailure=%t\n",
			action.Reject, action.Accept, session, action.AllowAgentForwarding,
			action.HoldAndDelegate, action.AllowLocalPortForwarding,
			action.AllowRemotePortForwarding, action.Message, recorders, onRecording)

		fmt.Fprintf(out, "acceptEnv %d\n", len(rule.AcceptEnv))
		for _, env := range rule.AcceptEnv {
			fmt.Fprintf(out, "env %s\n", env)
		}
	}
}

// managerFixture is the schema of a `policy-manager` fixture: one policy,
// users and nodes, then a list of steps. A `policy` value is a HuJSON string,
// null/absent for no policy bytes, or any other JSON value marshalled
// deterministically (the port's JSON encoder agrees on the fixture shapes).
type managerFixture struct {
	TestID string        `json:"test_id"`
	Policy any           `json:"policy"`
	Users  []managerUser `json:"users"`
	Nodes  []managerNode `json:"nodes"`
	Steps  []managerStep `json:"steps"`
}

type managerUser struct {
	ID                 int64   `json:"id"`
	Name               string  `json:"name"`
	Email              string  `json:"email"`
	ProviderIdentifier *string `json:"provider_identifier"`
}

type managerNode struct {
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	IPv4            string   `json:"ipv4"`
	IPv6            string   `json:"ipv6"`
	Tags            []string `json:"tags"`
	UserID          *int64   `json:"user_id"`
	ApprovedRoutes  []string `json:"approved_routes"`
	AnnouncedRoutes []string `json:"announced_routes"`
}

type managerSession struct {
	NodeID int64  `json:"node_id"`
	Since  string `json:"since"`
}

type managerStep struct {
	Op        string           `json:"op"`
	Policy    any              `json:"policy"`
	Users     []managerUser    `json:"users"`
	Nodes     []managerNode    `json:"nodes"`
	NodeID    int64            `json:"node_id"`
	SrcID     int64            `json:"src_id"`
	DstID     int64            `json:"dst_id"`
	LocalUser string           `json:"local_user"`
	BaseURL   string           `json:"base_url"`
	ViewerID  int64            `json:"viewer_id"`
	PeerID    int64            `json:"peer_id"`
	Sessions  []managerSession `json:"sessions"`
	Tag       string           `json:"tag"`
	UserID    int64            `json:"user_id"`
	Route     string           `json:"route"`
	Tags      []string         `json:"tags"`
	OwnerTags []string         `json:"owner_tags"`
	NodeIDs   *[]int64         `json:"node_ids"`
	Node      *managerNode     `json:"node"`
}

// testsCapture builds the original's PolicyManager from one tests or sshTests
// capture and dumps what NewPolicyManager, RunTests, RunSSHTests and SetPolicy
// answer. The capture's own `error` flag is ignored: the oracle is the
// original's answer, not what the hosted control plane did.
func testsCapture(capture []byte) string {
	standard, err := hujson.Standardize(bytes.Clone(capture))
	if err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	var envelope struct {
		TestID   string `json:"test_id"`
		Topology struct {
			Nodes map[string]topologyNode `json:"nodes"`
		} `json:"topology"`
	}

	if err := json.Unmarshal(standard, &envelope); err != nil {
		return fmt.Sprintf("err capture: %v\n", err)
	}

	text, err := policyText(capture)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	users, nodes, err := buildTestUsersAndNodes(envelope.Topology.Nodes)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	pm, err := v2.NewPolicyManager(text, users, nodes.ViewSlice())
	if err != nil {
		return "init err\n"
	}

	var out strings.Builder
	out.WriteString("init ok\n")

	if err := pm.RunTests(); err != nil {
		fmt.Fprintf(&out, "run_tests err\n%s\n", err.Error())
	} else {
		out.WriteString("run_tests ok\n")
	}

	if err := pm.RunSSHTests(); err != nil {
		fmt.Fprintf(&out, "run_ssh_tests err\n%s\n", err.Error())
	} else {
		out.WriteString("run_ssh_tests ok\n")
	}

	changed, err := pm.SetPolicy(text)
	if err != nil {
		fmt.Fprintf(&out, "set_policy err\n%s\n", err.Error())
	} else {
		fmt.Fprintf(&out, "set_policy ok %s\n", boolBit(changed))
	}

	return out.String()
}

// buildTestUsersAndNodes builds the capture's topology the way
// buildGrantsNodesFromCapture does: the same fixed users, node IDs in sorted
// map-key order so two runs agree, Hostname as GivenName, and a user only on an
// untagged node whose named user exists.
func buildTestUsersAndNodes(topology map[string]topologyNode) (types.Users, types.Nodes, error) {
	users := types.Users{
		{ID: 1, Name: "odin", Email: "odin@example.com"},
		{ID: 2, Name: "thor", Email: "thor@example.org"},
		{ID: 3, Name: "freya", Email: "freya@example.com"},
	}

	names := make([]string, 0, len(topology))
	for name := range topology {
		names = append(names, name)
	}

	sort.Strings(names)

	nodes := make(types.Nodes, 0, len(names))

	for i, name := range names {
		def := topology[name]

		ipv4, err := netip.ParseAddr(def.IPv4)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: ipv4 %q: %w", name, def.IPv4, err)
		}

		ipv6, err := netip.ParseAddr(def.IPv6)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: ipv6 %q: %w", name, def.IPv6, err)
		}

		node := &types.Node{
			ID:             types.NodeID(i + 1), //nolint:gosec // a capture has a handful of nodes
			Hostname:       def.Hostname,
			GivenName:      def.Hostname,
			IPv4:           &ipv4,
			IPv6:           &ipv6,
			Tags:           def.Tags,
			ApprovedRoutes: []netip.Prefix{},
		}

		hostinfo := &tailcfg.Hostinfo{}

		for _, route := range def.RoutableIPs {
			prefix, err := netip.ParsePrefix(route)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: routable route %q: %w", name, route, err)
			}

			hostinfo.RoutableIPs = append(hostinfo.RoutableIPs, prefix)
		}

		node.Hostinfo = hostinfo

		for _, route := range def.ApprovedRoutes {
			prefix, err := netip.ParsePrefix(route)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: approved route %q: %w", name, route, err)
			}

			node.ApprovedRoutes = append(node.ApprovedRoutes, prefix)
		}

		if len(def.Tags) == 0 && def.User != "" {
			for j := range users {
				if users[j].Name == def.User {
					node.User = &users[j]
					node.UserID = &users[j].ID

					break
				}
			}
		}

		nodes = append(nodes, node)
	}

	return users, nodes, nil
}

// managerCapture runs one fixture through the original's PolicyManager.
func managerCapture(file []byte) string {
	standard, err := hujson.Standardize(bytes.Clone(file))
	if err != nil {
		return fmt.Sprintf("err fixture: %v\n", err)
	}

	var fixture managerFixture
	if err := json.Unmarshal(standard, &fixture); err != nil {
		return fmt.Sprintf("err fixture: %v\n", err)
	}

	policyBytes, err := fixturePolicyBytes(fixture.Policy)
	if err != nil {
		return fmt.Sprintf("err fixture: %v\n", err)
	}

	users := fixtureUsers(fixture.Users)

	nodes, err := fixtureNodes(fixture.Nodes, users)
	if err != nil {
		return fmt.Sprintf("err fixture: %v\n", err)
	}

	pm, err := v2.NewPolicyManager(policyBytes, users, nodes.ViewSlice())
	if err != nil {
		return "init err\n"
	}

	var out strings.Builder
	out.WriteString("init ok\n")

	for _, step := range fixture.Steps {
		switch step.Op {
		case "dump":
			fmt.Fprintf(&out, "version %d\n", pm.Version())
			writeCountJoin(&out, "ambiguous", pm.AmbiguousUsers())
			writeCountJoin(&out, "policy_tags", pm.PolicyTags())

			dm := pm.DERPMap()
			derpPresent, regions := 0, 0
			if dm != nil {
				derpPresent = 1
				regions = len(dm.Regions)
			}
			fmt.Fprintf(&out, "derp %d %d\n", derpPresent, regions)
			fmt.Fprintf(&out, "generation %d\n", pm.NodesGeneration())
			fmt.Fprintf(&out, "nodes %d\n", len(nodes))

			for _, node := range nodes {
				view := node.View()
				fmt.Fprintf(&out, "node %d %s recompute=%s via=%s\n",
					node.ID, node.GivenName,
					boolBit(pm.NodeNeedsPeerRecompute(view)),
					boolBit(pm.NodeIsViaTarget(view)))

				byName := nodeCapsByName(pm.NodeCapMap(node.ID))
				names := make([]string, 0, len(byName))
				for name := range byName {
					names = append(names, name)
				}
				sort.Strings(names)

				fmt.Fprintf(&out, "node_caps %d %d\n", node.ID, len(names))
				for _, name := range names {
					fmt.Fprintf(&out, "cap %d %s %s\n", node.ID, name, rawMessageListText(byName[name]))
				}
			}

		case "set_policy":
			policyBytes, err := fixturePolicyBytes(step.Policy)
			if err != nil {
				out.WriteString("set_policy err\n")

				continue
			}

			changed, err := pm.SetPolicy(policyBytes)
			if err != nil {
				out.WriteString("set_policy err\n")

				continue
			}

			fmt.Fprintf(&out, "set_policy ok %s\n", boolBit(changed))

		case "set_users":
			newUsers := fixtureUsers(step.Users)
			policyChanged, peersChanged, err := pm.SetUsers(newUsers)
			if err != nil {
				out.WriteString("set_users err\n")

				continue
			}

			users = newUsers
			fmt.Fprintf(&out, "set_users ok policy=%s peers=%s\n",
				boolBit(policyChanged), boolBit(peersChanged))

		case "set_nodes":
			newNodes, err := fixtureNodes(step.Nodes, users)
			if err != nil {
				out.WriteString("set_nodes err\n")

				continue
			}

			changed, err := pm.SetNodes(newNodes.ViewSlice())
			if err != nil {
				out.WriteString("set_nodes err\n")

				continue
			}

			nodes = newNodes
			fmt.Fprintf(&out, "set_nodes ok %s\n", boolBit(changed))

		case "ssh_policy":
			node := fixtureNodeByID(nodes, step.NodeID)
			if node == nil {
				out.WriteString("ssh_policy err\n")

				continue
			}

			sshPol, err := pm.SSHPolicy(step.BaseURL, node.View())
			if err != nil {
				out.WriteString("ssh_policy err\n")

				continue
			}

			fmt.Fprintf(&out, "ssh_policy ok %d\n", len(sshPol.Rules))
			writeSSHPolicyRules(&out, sshPol.Rules)

		case "ssh_check":
			period, ok := pm.SSHCheckParams(
				types.NodeID(step.SrcID), types.NodeID(step.DstID), step.LocalUser,
			)
			fmt.Fprintf(&out, "ssh_check %d %s\n", int64(period), boolBit(ok))

		case "via_routes":
			viewer := fixtureNodeByID(nodes, step.ViewerID)
			peer := fixtureNodeByID(nodes, step.PeerID)
			if viewer == nil || peer == nil {
				out.WriteString("via_routes err\n")

				continue
			}

			result := pm.ViaRoutesForPeer(viewer.View(), peer.View())
			writePrefixLine(&out, "via include", result.Include)
			writePrefixLine(&out, "via exclude", result.Exclude)
			writePrefixLine(&out, "via use_primary", result.UsePrimary)

		case "clear_router_session":
			pm.SetRouterSession(nil)
			out.WriteString("router_session ok\n")

		case "set_router_session":
			parsed := make(map[types.NodeID]time.Time, len(step.Sessions))
			bad := false
			for _, session := range step.Sessions {
				since, err := time.Parse(time.RFC3339, session.Since)
				if err != nil {
					bad = true

					break
				}

				parsed[types.NodeID(session.NodeID)] = since
			}

			if bad {
				out.WriteString("router_session err\n")

				continue
			}

			pm.SetRouterSession(func(id types.NodeID) (time.Time, bool) {
				since, ok := parsed[id]

				return since, ok
			})
			out.WriteString("router_session ok\n")

		case "drain_caps":
			ids := pm.NodesWithChangedCapMap()
			nums := make([]int64, len(ids))
			for i, id := range ids {
				nums[i] = int64(id)
			}
			sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
			writeCountJoinInt(&out, "drain_caps", nums)

		case "filter_for_node":
			node := fixtureNodeByID(nodes, step.NodeID)
			if node == nil {
				out.WriteString("filter_for_node err\n")

				continue
			}

			rules, err := pm.FilterForNode(node.View())
			if err != nil {
				out.WriteString("filter_for_node err\n")

				continue
			}

			fmt.Fprintf(&out, "filter_for_node %d\n", len(rules))
			for _, rule := range rules {
				out.WriteString(ruleText(rule))
				out.WriteString("\n")
			}

		case "matchers_for_node":
			node := fixtureNodeByID(nodes, step.NodeID)
			if node == nil {
				out.WriteString("matchers_for_node err\n")

				continue
			}

			matchers, err := pm.MatchersForNode(node.View())
			if err != nil {
				out.WriteString("matchers_for_node err\n")

				continue
			}

			fmt.Fprintf(&out, "matchers_for_node %d\n", len(matchers))
			for i, matcher := range matchers {
				fmt.Fprintf(&out, "match %d internet=%s capinternet=%s\n",
					i, boolBit(matcher.DestsIsTheInternet()),
					boolBit(matcher.CapDestsIsTheInternet()))
				out.WriteString(matcher.DebugString())
			}

		case "build_peer_map":
			selected, err := selectFixtureNodes(nodes, step.NodeIDs)
			if err != nil {
				out.WriteString("build_peer_map err\n")

				continue
			}

			peerMap := pm.BuildPeerMap(selected.ViewSlice())
			keys := make([]types.NodeID, 0, len(peerMap))
			for id := range peerMap {
				keys = append(keys, id)
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

			for _, id := range keys {
				peers := peerMap[id]
				parts := make([]string, len(peers))
				for i, peerID := range peers {
					parts[i] = strconv.FormatUint(uint64(peerID), 10)
				}
				writeCountJoin(&out,
					"build_peer_map "+strconv.FormatUint(uint64(id), 10), parts)
			}

		case "node_can_have_tag":
			node, ok := fixtureStepNode(step, nodes, users)
			if !ok {
				out.WriteString("node_can_have_tag err\n")

				continue
			}

			fmt.Fprintf(&out, "node_can_have_tag %s\n",
				boolBit(pm.NodeCanHaveTag(node.View(), step.Tag)))

		case "user_can_have_tag":
			user := fixtureUserByID(users, step.UserID)
			if user == nil {
				out.WriteString("user_can_have_tag err\n")

				continue
			}

			fmt.Fprintf(&out, "user_can_have_tag %s\n",
				boolBit(pm.UserCanHaveTag(user.View(), step.Tag)))

		case "node_can_approve_route":
			node := fixtureNodeByID(nodes, step.NodeID)
			if node == nil {
				out.WriteString("node_can_approve_route err\n")

				continue
			}

			prefix, err := netip.ParsePrefix(step.Route)
			if err != nil {
				out.WriteString("node_can_approve_route err\n")

				continue
			}

			fmt.Fprintf(&out, "node_can_approve_route %s\n",
				boolBit(pm.NodeCanApproveRoute(node.View(), prefix)))

		case "tag_exists":
			fmt.Fprintf(&out, "tag_exists %s\n", boolBit(pm.TagExists(step.Tag)))

		case "undefined_tag":
			tag, ok := pm.UndefinedTag(step.Tags)
			if ok {
				fmt.Fprintf(&out, "undefined_tag 1 %s\n", tag)
			} else {
				out.WriteString("undefined_tag 0\n")
			}

		case "tags_owned_by_tags":
			writeCountJoin(&out, "tags_owned_by_tags", pm.TagsOwnedByTags(step.OwnerTags))

		case "node_cap_maps_for_peers":
			selected, err := selectFixtureNodes(nodes, step.NodeIDs)
			if err != nil {
				out.WriteString("node_cap_maps_for_peers err\n")

				continue
			}

			caps := pm.NodeCapMapsForPeers(selected.ViewSlice())
			if caps == nil {
				out.WriteString("node_cap_maps_for_peers nil\n")

				continue
			}

			fmt.Fprintf(&out, "node_cap_maps_for_peers %d\n", len(caps))
			ids := make([]types.NodeID, 0, len(caps))
			for id := range caps {
				ids = append(ids, id)
			}
			sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

			for _, id := range ids {
				byName := nodeCapsByName(caps[id])
				names := make([]string, 0, len(byName))
				for name := range byName {
					names = append(names, name)
				}
				sort.Strings(names)

				fmt.Fprintf(&out, "peer_caps %d %d\n", id, len(names))
				for _, name := range names {
					fmt.Fprintf(&out, "cap %s %s\n", name, rawMessageListText(byName[name]))
				}
			}

		default:
			fmt.Fprintf(&out, "unknown op %s\n", step.Op)
		}
	}

	return out.String()
}

func boolBit(value bool) string {
	if value {
		return "1"
	}

	return "0"
}

func writeCountJoin(out *strings.Builder, label string, values []string) {
	if len(values) == 0 {
		fmt.Fprintf(out, "%s 0\n", label)

		return
	}

	fmt.Fprintf(out, "%s %d %s\n", label, len(values), strings.Join(values, " "))
}

func writeCountJoinInt(out *strings.Builder, label string, values []int64) {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = strconv.FormatInt(value, 10)
	}

	writeCountJoin(out, label, parts)
}

func writePrefixLine(out *strings.Builder, label string, prefixes []netip.Prefix) {
	parts := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		parts[i] = prefix.String()
	}

	writeCountJoin(out, label, parts)
}

func nodeCapsByName(caps tailcfg.NodeCapMap) map[string][]tailcfg.RawMessage {
	byName := make(map[string][]tailcfg.RawMessage, len(caps))
	for name, values := range caps {
		byName[string(name)] = values
	}

	return byName
}

func fixturePolicyBytes(value any) ([]byte, error) {
	switch v := value.(type) {
	case nil:
		return nil, nil
	case string:
		return []byte(v), nil
	default:
		return json.Marshal(v, json.Deterministic(true))
	}
}

func fixtureUsers(specs []managerUser) types.Users {
	out := make(types.Users, 0, len(specs))

	for _, spec := range specs {
		user := types.User{
			Name:  spec.Name,
			Email: spec.Email,
		}
		user.ID = uint(spec.ID)

		if spec.ProviderIdentifier != nil {
			user.ProviderIdentifier = sql.NullString{
				String: *spec.ProviderIdentifier,
				Valid:  true,
			}
		}

		out = append(out, user)
	}

	return out
}

func fixtureNodes(specs []managerNode, users types.Users) (types.Nodes, error) {
	out := make(types.Nodes, 0, len(specs))

	for _, spec := range specs {
		node := &types.Node{
			ID:             types.NodeID(spec.ID),
			GivenName:      spec.Name,
			Tags:           spec.Tags,
			ApprovedRoutes: []netip.Prefix{},
		}

		if spec.IPv4 != "" {
			addr, err := netip.ParseAddr(spec.IPv4)
			if err != nil {
				return nil, fmt.Errorf("node %s ipv4 %q: %w", spec.Name, spec.IPv4, err)
			}
			node.IPv4 = &addr
		}

		if spec.IPv6 != "" {
			addr, err := netip.ParseAddr(spec.IPv6)
			if err != nil {
				return nil, fmt.Errorf("node %s ipv6 %q: %w", spec.Name, spec.IPv6, err)
			}
			node.IPv6 = &addr
		}

		hostinfo := &tailcfg.Hostinfo{}
		for _, route := range spec.AnnouncedRoutes {
			prefix, err := netip.ParsePrefix(route)
			if err != nil {
				return nil, fmt.Errorf("node %s announced route %q: %w", spec.Name, route, err)
			}
			hostinfo.RoutableIPs = append(hostinfo.RoutableIPs, prefix)
		}
		node.Hostinfo = hostinfo

		for _, route := range spec.ApprovedRoutes {
			prefix, err := netip.ParsePrefix(route)
			if err != nil {
				return nil, fmt.Errorf("node %s approved route %q: %w", spec.Name, route, err)
			}
			node.ApprovedRoutes = append(node.ApprovedRoutes, prefix)
		}

		// A tagged node is owned by its tags and has no user. An untagged node
		// with a user_id finds that user in the current list and carries both
		// the foreign key and the hydrated association, as the original's
		// NodeStore does for every fixture node.
		if len(spec.Tags) == 0 && spec.UserID != nil {
			uid := uint(*spec.UserID)
			node.UserID = &uid

			if user := fixtureUserByID(users, *spec.UserID); user != nil {
				node.User = user
			}
		}

		out = append(out, node)
	}

	return out, nil
}

func fixtureUserByID(users types.Users, id int64) *types.User {
	for i := range users {
		if users[i].ID == uint(id) {
			return &users[i]
		}
	}

	return nil
}

func fixtureNodeByID(nodes types.Nodes, id int64) *types.Node {
	for _, node := range nodes {
		if node.ID == types.NodeID(id) {
			return node
		}
	}

	return nil
}

func fixtureStepNode(step managerStep, nodes types.Nodes, users types.Users) (*types.Node, bool) {
	if step.Node != nil {
		built, err := fixtureNodes([]managerNode{*step.Node}, users)
		if err != nil || len(built) == 0 {
			return nil, false
		}

		return built[0], true
	}

	node := fixtureNodeByID(nodes, step.NodeID)

	return node, node != nil
}

func selectFixtureNodes(nodes types.Nodes, nodeIDs *[]int64) (types.Nodes, error) {
	if nodeIDs == nil {
		return nodes, nil
	}

	selected := make(types.Nodes, 0, len(*nodeIDs))

	for _, id := range *nodeIDs {
		node := fixtureNodeByID(nodes, id)
		if node == nil {
			return nil, fmt.Errorf("node %d is not in the fixture", id)
		}

		selected = append(selected, node)
	}

	return selected, nil
}
