package main

// The NodeStore oracle: a fixture script runs the original's
// state.NewNodeStore step by step and each step's answer is printed in a
// form both sides can render the same way. rust/state-rs/tests/node_store.rs
// replays the scripts against this port's NodeStore and compares the dumps
// byte for byte.
//
// The NodeStore keeps no database: persistence is its caller's, so a script
// needs none. Its DebugString walks Go maps and is not compared.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type nsNode struct {
	ID                int64    `json:"id"`
	Name              string   `json:"name"`
	Hostname          string   `json:"hostname"`
	IPv4              string   `json:"ipv4"`
	IPv6              string   `json:"ipv6"`
	Tags              []string `json:"tags"`
	UserID            *int64   `json:"user_id"`
	ApprovedRoutes    []string `json:"approved_routes"`
	AnnouncedRoutes   []string `json:"announced_routes"` // nil: the approved routes
	Approved          bool     `json:"approved"`
	Online            *bool    `json:"online"`
	Unhealthy         bool     `json:"unhealthy"`
	SessionStart      string   `json:"session_start"`
	Expiry            *string  `json:"expiry"`
	KeyExpiryDisabled bool     `json:"key_expiry_disabled"`
	MachineKey        string   `json:"machine_key"`
	NodeKey           string   `json:"node_key"`
}

// nsSet patches a node inside an update closure. A pointer field, when
// given, replaces its target; a clear flag empties one.
type nsSet struct {
	Name              *string   `json:"name"`
	Hostname          *string   `json:"hostname"`
	IPv4              *string   `json:"ipv4"`
	IPv6              *string   `json:"ipv6"`
	Tags              *[]string `json:"tags"`
	UserID            *int64    `json:"user_id"`
	ClearUser         bool      `json:"clear_user"`
	ApprovedRoutes    *[]string `json:"approved_routes"`
	AnnouncedRoutes   *[]string `json:"announced_routes"`
	Approved          *bool     `json:"approved"`
	Online            *bool     `json:"online"`
	ClearOnline       bool      `json:"clear_online"`
	Unhealthy         *bool     `json:"unhealthy"`
	SessionStart      *string   `json:"session_start"`
	Expiry            *string   `json:"expiry"`
	ClearExpiry       bool      `json:"clear_expiry"`
	KeyExpiryDisabled *bool     `json:"key_expiry_disabled"`
	MachineKey        *string   `json:"machine_key"`
	NodeKey           *string   `json:"node_key"`
}

type nsUpdate struct {
	NodeID int64  `json:"node_id"`
	Set    nsSet  `json:"set"`
}

type nsWhen struct {
	Field  string `json:"field"`
	Equals bool   `json:"equals"`
}

type nsStep struct {
	Op          string      `json:"op"`
	Node        *nsNode     `json:"node"`
	NodeID      int64       `json:"node_id"`
	NodeIDs     []int64     `json:"node_ids"`
	Set         *nsSet      `json:"set"`
	Updates     []nsUpdate  `json:"updates"`
	Name        string      `json:"name"`
	Revision    string      `json:"revision"`
	BumpName    bool        `json:"bump_name"`
	When        *nsWhen     `json:"when"`
	NodeKey     string      `json:"node_key"`
	MachineKey  string      `json:"machine_key"`
	UserID      *int64      `json:"user_id"`
	UserIDs     []int64     `json:"user_ids"`
	Route       string      `json:"route"`
	Tag         string      `json:"tag"`
	After       int64       `json:"after"`
}

type nsFixture struct {
	Peers json.RawMessage `json:"peers"`
	Nodes []nsNode        `json:"nodes"`
	Steps []nsStep        `json:"steps"`
}

func nsPrefixes(texts []string, what string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(texts))

	for _, text := range texts {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, fmt.Errorf("%s %q: %w", what, text, err)
		}

		out = append(out, prefix)
	}

	return out, nil
}

func nsTime(text string, what string) (time.Time, error) {
	if text == "" {
		return time.Time{}, nil
	}

	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s %q: %w", what, text, err)
	}

	return parsed, nil
}

// nsMachineKey is the machine key of a fixture node: the given hex, or one
// derived from the ID.
func nsMachineKey(hexText string, id int64) (key.MachinePublic, error) {
	var parsed key.MachinePublic

	if hexText == "" {
		hexText = fmt.Sprintf("%064x", id)
	}

	if err := parsed.UnmarshalText([]byte("mkey:" + hexText)); err != nil {
		return parsed, err
	}

	return parsed, nil
}

// nsNodeKey is the node key of a fixture node, as nsMachineKey.
func nsNodeKey(hexText string, id int64) (key.NodePublic, error) {
	var parsed key.NodePublic

	if hexText == "" {
		hexText = fmt.Sprintf("%064x", id)
	}

	if err := parsed.UnmarshalText([]byte("nodekey:" + hexText)); err != nil {
		return parsed, err
	}

	return parsed, nil
}

// nsUID is a fixture user ID as the original's *uint; nil stays nil.
func nsUID(id *int64) *uint {
	if id == nil {
		return nil
	}

	uid := uint(*id)

	return &uid
}

func nsBuildNode(spec nsNode) (*types.Node, error) {
	hostname := spec.Hostname
	if hostname == "" {
		hostname = spec.Name
	}

	node := &types.Node{
		ID:                types.NodeID(spec.ID),
		GivenName:         spec.Name,
		Hostname:          hostname,
		Tags:              spec.Tags,
		UserID:            nsUID(spec.UserID),
		Approved:          spec.Approved,
		IsOnline:          spec.Online,
		Unhealthy:         spec.Unhealthy,
		KeyExpiryDisabled: spec.KeyExpiryDisabled,
		ApprovedRoutes:    []netip.Prefix{},
	}

	var err error

	if node.MachineKey, err = nsMachineKey(spec.MachineKey, spec.ID); err != nil {
		return nil, fmt.Errorf("node %d machine key: %w", spec.ID, err)
	}

	if node.NodeKey, err = nsNodeKey(spec.NodeKey, spec.ID); err != nil {
		return nil, fmt.Errorf("node %d node key: %w", spec.ID, err)
	}

	if spec.IPv4 != "" {
		addr, err := netip.ParseAddr(spec.IPv4)
		if err != nil {
			return nil, fmt.Errorf("node %d ipv4: %w", spec.ID, err)
		}

		node.IPv4 = &addr
	}

	if spec.IPv6 != "" {
		addr, err := netip.ParseAddr(spec.IPv6)
		if err != nil {
			return nil, fmt.Errorf("node %d ipv6: %w", spec.ID, err)
		}

		node.IPv6 = &addr
	}

	if node.ApprovedRoutes, err = nsPrefixes(spec.ApprovedRoutes, "approved route"); err != nil {
		return nil, fmt.Errorf("node %d %w", spec.ID, err)
	}

	// A route is served once approved and announced; a fixture that names
	// only its approved routes announces them.
	announcedSpec := spec.AnnouncedRoutes
	if announcedSpec == nil {
		announcedSpec = spec.ApprovedRoutes
	}

	announced, err := nsPrefixes(announcedSpec, "announced route")
	if err != nil {
		return nil, fmt.Errorf("node %d %w", spec.ID, err)
	}

	if len(announced) > 0 {
		node.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: announced}
	}

	if node.SessionStart, err = nsTime(spec.SessionStart, "session start"); err != nil {
		return nil, fmt.Errorf("node %d %w", spec.ID, err)
	}

	if spec.Expiry != nil {
		expiry, err := nsTime(*spec.Expiry, "expiry")
		if err != nil {
			return nil, fmt.Errorf("node %d %w", spec.ID, err)
		}

		node.Expiry = &expiry
	}

	return node, nil
}

// nsApplySet patches n inside an update closure, as a caller of the
// NodeStore would.
func nsApplySet(n *types.Node, set nsSet) error {
	var err error

	if set.Name != nil {
		n.GivenName = *set.Name
	}

	if set.Hostname != nil {
		n.Hostname = *set.Hostname
	}

	if set.IPv4 != nil {
		addr, err := netip.ParseAddr(*set.IPv4)
		if err != nil {
			return err
		}

		n.IPv4 = &addr
	}

	if set.IPv6 != nil {
		addr, err := netip.ParseAddr(*set.IPv6)
		if err != nil {
			return err
		}

		n.IPv6 = &addr
	}

	if set.Tags != nil {
		n.Tags = *set.Tags
	}

	if set.UserID != nil {
		n.UserID = nsUID(set.UserID)
	}

	if set.ClearUser {
		n.UserID = nil
	}

	if set.ApprovedRoutes != nil {
		if n.ApprovedRoutes, err = nsPrefixes(*set.ApprovedRoutes, "approved route"); err != nil {
			return err
		}
	}

	if set.AnnouncedRoutes != nil {
		announced, err := nsPrefixes(*set.AnnouncedRoutes, "announced route")
		if err != nil {
			return err
		}

		if n.Hostinfo == nil {
			n.Hostinfo = &tailcfg.Hostinfo{}
		}

		n.Hostinfo.RoutableIPs = announced
	}

	if set.Approved != nil {
		n.Approved = *set.Approved
	}

	if set.Online != nil {
		n.IsOnline = set.Online
	}

	if set.ClearOnline {
		n.IsOnline = nil
	}

	if set.Unhealthy != nil {
		n.Unhealthy = *set.Unhealthy
	}

	if set.SessionStart != nil {
		started, err := nsTime(*set.SessionStart, "session start")
		if err != nil {
			return err
		}

		n.SessionStart = started
	}

	if set.Expiry != nil {
		expiry, err := nsTime(*set.Expiry, "expiry")
		if err != nil {
			return err
		}

		n.Expiry = &expiry
	}

	if set.ClearExpiry {
		n.Expiry = nil
	}

	if set.KeyExpiryDisabled != nil {
		n.KeyExpiryDisabled = *set.KeyExpiryDisabled
	}

	if set.MachineKey != nil {
		machine, err := nsMachineKey(*set.MachineKey, int64(n.ID))
		if err != nil {
			return err
		}

		n.MachineKey = machine
	}

	if set.NodeKey != nil {
		nodeKey, err := nsNodeKey(*set.NodeKey, int64(n.ID))
		if err != nil {
			return err
		}

		n.NodeKey = nodeKey
	}

	return nil
}

// nsPeersFunc is the fixture's adjacency rule: every other node, the nodes
// of one user, none, or an explicit table. IDs ascend.
func nsPeersFunc(raw json.RawMessage) (state.PeersFunc, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	var rule string
	if err := json.Unmarshal(raw, &rule); err == nil {
		switch rule {
		case "none":
			return func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
				return map[types.NodeID][]types.NodeID{}
			}, nil
		case "all":
			return func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
				out := make(map[types.NodeID][]types.NodeID, len(nodes))
				for _, nv := range nodes {
					peers := make([]types.NodeID, 0, len(nodes)-1)
					for _, other := range nodes {
						if other.ID() != nv.ID() {
							peers = append(peers, other.ID())
						}
					}
					slices.Sort(peers)
					out[nv.ID()] = peers
				}
				return out
			}, nil
		case "same-user":
			return func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
				out := make(map[types.NodeID][]types.NodeID, len(nodes))
				for _, nv := range nodes {
					peers := make([]types.NodeID, 0)
					for _, other := range nodes {
						if other.ID() != nv.ID() && other.TypedUserID() == nv.TypedUserID() {
							peers = append(peers, other.ID())
						}
					}
					slices.Sort(peers)
					out[nv.ID()] = peers
				}
				return out
			}, nil
		default:
			return nil, fmt.Errorf("unknown peers rule %q", rule)
		}
	}

	var table struct {
		Explicit map[string][]int64 `json:"explicit"`
	}

	if err := json.Unmarshal(raw, &table); err != nil {
		return nil, err
	}

	return func(nodes []types.NodeView) map[types.NodeID][]types.NodeID {
		out := make(map[types.NodeID][]types.NodeID, len(nodes))

		for _, nv := range nodes {
			ids := table.Explicit[strconv.FormatInt(int64(nv.ID()), 10)]
			peers := make([]types.NodeID, 0, len(ids))
			for _, id := range ids {
				peers = append(peers, types.NodeID(id))
			}
			out[nv.ID()] = peers
		}

		return out
	}, nil
}

// nsNodeLine is a node as one line, every field in a fixed place.
func nsNodeLine(nv types.NodeView) string {
	tags := nv.Tags().AsSlice()

	routes := nv.ApprovedRoutes().AsSlice()
	slices.SortFunc(routes, netip.Prefix.Compare)

	texts := make([]string, 0, len(routes))
	for _, route := range routes {
		texts = append(texts, route.String())
	}

	expiry := "-"
	if at, ok := nv.Expiry().GetOk(); ok {
		expiry = strconv.FormatInt(at.Unix(), 10)
	}

	return fmt.Sprintf(
		"node %d name=%s host=%s user=%d tags=[%s] approved=%t online=%t unhealthy=%t session=%s expiry=%s routes=[%s] rev=%s",
		nv.ID(),
		nv.GivenName(),
		nv.Hostname(),
		nv.TypedUserID(),
		strings.Join(tags, ","),
		nv.Approved(),
		nv.Online(),
		nv.Unhealthy(),
		nv.SessionStart().UTC().Format(time.RFC3339),
		expiry,
		strings.Join(texts, ","),
		nv.Revision(),
	)
}

func nsNodeLines(out *strings.Builder, nodes []types.NodeView) {
	sorted := slices.Clone(nodes)
	slices.SortFunc(sorted, func(a, b types.NodeView) int { return cmp.Compare(a.ID(), b.ID()) })

	for _, nv := range sorted {
		if nv.Valid() {
			fmt.Fprintln(out, nsNodeLine(nv))
		} else {
			fmt.Fprintln(out, "none")
		}
	}
}

func nsErr(out *strings.Builder, err error) {
	if err != nil {
		fmt.Fprintln(out, "err "+err.Error())
	} else {
		fmt.Fprintln(out, "ok")
	}
}

// stopped reports whether the writer was stopped; the original keeps the
// flag to itself, so the harness asks it through a guarded write's answer.
func stopped(store *state.NodeStore) bool {
	_, err := store.UpdateNodeIf(0, "", false, func(*types.Node) error { return nil })

	return err == state.ErrNodeStoreStopped
}

// nodeStoreCapture runs the fixture and prints each step's answer.
func nodeStoreCapture(b []byte) string {
	var fixture nsFixture
	if err := json.Unmarshal(b, &fixture); err != nil {
		return fmt.Sprintf("err fixture: %v\n", err)
	}

	nodes := make(types.Nodes, 0, len(fixture.Nodes))
	for _, spec := range fixture.Nodes {
		node, err := nsBuildNode(spec)
		if err != nil {
			return fmt.Sprintf("err %v\n", err)
		}

		nodes = append(nodes, node)
	}

	peersFunc, err := nsPeersFunc(fixture.Peers)
	if err != nil {
		return fmt.Sprintf("err %v\n", err)
	}

	if peersFunc == nil {
		return "err fixture: peers rule missing\n"
	}

	store := state.NewNodeStore(nodes, peersFunc, 1, time.Millisecond)
	store.Start()
	defer store.Stop()

	var out strings.Builder

	for i, step := range fixture.Steps {
		fmt.Fprintf(&out, "step %d %s\n", i, step.Op)

		switch step.Op {
		case "put":
			node, err := nsBuildNode(*step.Node)
			if err != nil {
				fmt.Fprintln(&out, "err "+err.Error())

				continue
			}

			if put := store.PutNode(*node); put.Valid() {
				fmt.Fprintln(&out, nsNodeLine(put))
			} else {
				fmt.Fprintln(&out, "none")
			}
		case "update":
			pre, after, _ := store.UpdateNodeDiff(types.NodeID(step.NodeID), func(n *types.Node) {
				_ = nsApplySet(n, *step.Set)
			})

			if pre.Valid() {
				fmt.Fprintln(&out, "pre "+nsNodeLine(pre))
			} else {
				fmt.Fprintln(&out, "pre none")
			}

			if after.Valid() {
				fmt.Fprintln(&out, "post "+nsNodeLine(after))
			} else {
				fmt.Fprintln(&out, "post none")
			}
		case "update_multi":
			updates := make(map[types.NodeID]state.UpdateNodeFunc, len(step.Updates))
			for _, update := range step.Updates {
				updates[types.NodeID(update.NodeID)] = func(n *types.Node) {
					_ = nsApplySet(n, update.Set)
				}
			}

			store.UpdateNodes(updates)
			nsNodeLines(&out, store.ListNodes().AsSlice())
		case "delete":
			peers := store.DeleteNode(types.NodeID(step.NodeID))
			fmt.Fprintf(&out, "peers [%s]\n", nsJoinIDs(peers))
		case "delete_multi":
			ids := make([]types.NodeID, 0, len(step.NodeIDs))
			for _, id := range step.NodeIDs {
				ids = append(ids, types.NodeID(id))
			}

			updates := make(map[types.NodeID]state.UpdateNodeFunc)
			for _, update := range step.Updates {
				updates[types.NodeID(update.NodeID)] = func(n *types.Node) {
					_ = nsApplySet(n, update.Set)
				}
			}

			peers := store.DeleteNodes(ids, updates)

			sorted := slices.Sorted(maps.Keys(peers))
			for _, id := range sorted {
				fmt.Fprintf(&out, "peers %d [%s]\n", id, nsJoinIDs(peers[id]))
			}
		case "set_name":
			nv, err := store.SetGivenName(types.NodeID(step.NodeID), step.Name)
			if err != nil || !nv.Valid() {
				nsErr(&out, err)

				continue
			}

			fmt.Fprintln(&out, nsNodeLine(nv))
		case "update_if":
			nv, err := store.UpdateNodeIf(types.NodeID(step.NodeID), step.Revision, step.BumpName, func(n *types.Node) error {
				return nsApplySet(n, *step.Set)
			})
			if err != nil || !nv.Valid() {
				nsErr(&out, err)

				continue
			}

			fmt.Fprintln(&out, nsNodeLine(nv))
		case "begin_delete_if":
			nv, err := store.BeginDeleteIf(types.NodeID(step.NodeID), step.Revision)
			if err != nil || !nv.Valid() {
				nsErr(&out, err)

				continue
			}

			fmt.Fprintln(&out, nsNodeLine(nv))
		case "begin_delete_when":
			when := *step.When
			nv, err := store.BeginDeleteWhen(types.NodeID(step.NodeID), func(n *types.Node) error {
				var holds bool

				switch when.Field {
				case "unhealthy":
					holds = n.Unhealthy == when.Equals
				case "approved":
					holds = n.Approved == when.Equals
				default:
					return fmt.Errorf("unknown when field %q", when.Field)
				}

				if !holds {
					return errors.New("check refused")
				}

				return nil
			})
			if err != nil || !nv.Valid() {
				nsErr(&out, err)

				continue
			}

			fmt.Fprintln(&out, nsNodeLine(nv))
		case "cancel_delete":
			store.CancelDelete(types.NodeID(step.NodeID))
			fmt.Fprintln(&out, "ok")
		case "rebuild_peers":
			store.RebuildPeerMaps()
			fmt.Fprintln(&out, "ok")
		case "stop":
			store.Stop()
			fmt.Fprintln(&out, "ok")
		case "is_stopped":
			fmt.Fprintf(&out, "stopped %t\n", stopped(store))
		case "get":
			nv, ok := store.GetNode(types.NodeID(step.NodeID))
			if !ok {
				fmt.Fprintln(&out, "none")

				continue
			}

			fmt.Fprintln(&out, nsNodeLine(nv))
		case "get_by_key":
			nodeKey, err := nsNodeKey(step.NodeKey, 0)
			if err != nil {
				fmt.Fprintln(&out, "err "+err.Error())

				continue
			}

			nv, ok := store.GetNodeByNodeKey(nodeKey)
			if !ok {
				fmt.Fprintln(&out, "none")

				continue
			}

			fmt.Fprintln(&out, nsNodeLine(nv))
		case "tagged_by_machine_key":
			machine, err := nsMachineKey(step.MachineKey, 0)
			if err != nil {
				fmt.Fprintln(&out, "err "+err.Error())

				continue
			}

			nsNodeLines(&out, store.GetTaggedNodesByMachineKey(machine))
		case "machine_key_all_users":
			machine, err := nsMachineKey(step.MachineKey, 0)
			if err != nil {
				fmt.Fprintln(&out, "err "+err.Error())

				continue
			}

			users := store.GetNodesByMachineKeyAllUsers(machine)
			uids := make([]int, 0, len(users))
			for uid := range users {
				uids = append(uids, int(uid))
			}
			slices.Sort(uids)
			for _, uid := range uids {
				fmt.Fprintf(&out, "user %d node %d\n", uid, users[types.UserID(uid)].ID())
			}
		case "list":
			nsNodeLines(&out, store.ListNodes().AsSlice())
		case "list_peers":
			fmt.Fprintf(&out, "peers [%s]\n", nsJoinViews(store.ListPeers(types.NodeID(step.NodeID)).AsSlice()))
		case "list_peer_ids":
			fmt.Fprintf(&out, "peers [%s]\n", nsJoinIDs(store.ListPeerIDs(types.NodeID(step.NodeID))))
		case "list_by_user":
			nsNodeLines(&out, store.ListNodesByUser(types.UserID(*step.UserID)).AsSlice())
		case "list_by_users":
			uids := make([]types.UserID, 0, len(step.UserIDs))
			for _, uid := range step.UserIDs {
				uids = append(uids, types.UserID(uid))
			}

			byUser := store.ListNodesByUsers(uids)
			for _, uid := range uids {
				fmt.Fprintf(&out, "user %d\n", uid)
				nsNodeLines(&out, byUser[uid].AsSlice())
			}
		case "primary_routes_string":
			out.WriteString(store.PrimaryRoutesString())
		case "primary_route_for":
			route, err := netip.ParsePrefix(step.Route)
			if err != nil {
				fmt.Fprintln(&out, "err "+err.Error())

				continue
			}

			if id, ok := store.PrimaryRouteFor(route); ok {
				fmt.Fprintf(&out, "primary %d\n", id)
			} else {
				fmt.Fprintln(&out, "primary none")
			}
		case "primary_routes_for_node":
			routes := store.PrimaryRoutesForNode(types.NodeID(step.NodeID))
			texts := make([]string, 0, len(routes))
			for _, route := range routes {
				texts = append(texts, route.String())
			}

			fmt.Fprintf(&out, "routes [%s]\n", strings.Join(texts, ","))
		case "ha_nodes":
			ha := store.HANodes()
			prefixes := slices.SortedFunc(maps.Keys(ha), netip.Prefix.Compare)
			for _, prefix := range prefixes {
				fmt.Fprintf(&out, "ha %s [%s]\n", prefix, nsJoinIDs(ha[prefix]))
			}
		case "is_node_healthy":
			fmt.Fprintf(&out, "healthy %t\n", store.IsNodeHealthy(types.NodeID(step.NodeID)))
		case "router_session":
			since, eligible := store.RouterSession(types.NodeID(step.NodeID))
			fmt.Fprintf(&out, "session %s eligible %t\n", since.UTC().Format(time.RFC3339), eligible)
		case "nodes_after":
			nsNodeLines(&out, store.Index().NodesAfter(types.NodeID(step.After)))
		case "nodes_with_tag":
			nsNodeLines(&out, store.Index().NodesWithTag(step.Tag))
		case "tags":
			fmt.Fprintf(&out, "tags [%s]\n", strings.Join(store.Index().Tags(), ","))
		default:
			fmt.Fprintf(&out, "err unknown op %q\n", step.Op)
		}
	}

	return out.String()
}

func nsJoinIDs(ids []types.NodeID) string {
	texts := make([]string, 0, len(ids))
	for _, id := range ids {
		texts = append(texts, strconv.FormatInt(int64(id), 10))
	}

	return strings.Join(texts, ",")
}

func nsJoinViews(nodes []types.NodeView) string {
	ids := make([]types.NodeID, 0, len(nodes))
	for _, nv := range nodes {
		ids = append(ids, nv.ID())
	}

	return nsJoinIDs(ids)
}
