//! Node attributes: `Policy.compileNodeAttrs` (`compiled.go:246`).
//!
//! `nodeAttrs` grants a capability (`attr`) to the nodes its `target` aliases
//! name, and `randomizeClientPort` stamps every node with
//! `randomize-client-port`. The original compiles both into one
//! `map[types.NodeID]tailcfg.NodeCapMap`, which the `PolicyManager` serves as
//! each node's capability map.
//!
//! # What is compiled
//!
//! - `randomizeClientPort` first stamps every node.
//! - A `nodeAttrs` entry with no `attr` is skipped before its targets are
//!   resolved.
//! - Otherwise every `target` alias resolves through the original's
//!   `Alias.Resolve`; a failing alias fails the whole compile, so a corrupt
//!   policy cannot grant a partial set of attributes.
//! - A node in the resolved address set is stamped with each attribute. A
//!   repeated stamp is ignored: the entry keeps its first value.
//!
//! Every stamped value is Go's nil `[]tailcfg.RawMessage`, which marshals as
//! JSON `null` rather than `[]`. [`NodeCapMap`] models that as `None`; a
//! `Some` value is kept for callers that merge raw capability data in the
//! original's shape.
//!
//! # The self-view overlay
//!
//! `TailNode` (`types/node.go:1581`) overlays the manager's `NodeCapMap(id)`
//! on the node's baseline capabilities with `maps.Copy(capMap, selfPolicyCaps)`.
//! The port calls that merge [`my_node_cap_map`] / [`apply_self_policy_caps`]:
//! Go has no symbol named `myNodeCapMap`; the name stands for the overlay the
//! self view performs, where each policy capability replaces the baseline entry
//! of the same name (and a nil policy map, as peers pass, changes nothing).
//! `PolicyManager`'s per-node map, hashes and refresh bookkeeping live in
//! [`crate::policy::manager`].
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huscan -nodeattrs` runs the original's
//! `NewPolicyManager` and asks `NodeCapMap(id)` for every node of the
//! capture's topology; `rust/state-rs/tests/policy_nodeattrs.rs` does the same
//! over this module and compares the dumps.

use std::collections::BTreeMap;

use tailcfg_rs::RawMessage;

use crate::policy::compile::{Node, User, resolve_alias};
use crate::policy::ipset::IpSetBuilder;
use crate::policy::types::Policy;

/// `nodecap.RandomizeClientPort` (`tailcfg/nodecap/nodecap.go:148`).
pub const RANDOMIZE_CLIENT_PORT: &str = "randomize-client-port";

/// `tailcfg.NodeCapMap`: each capability name to its raw companion values.
///
/// Go's value is `[]tailcfg.RawMessage`; a nil slice marshals as `null`, and
/// a non-nil one as an array. `None` is that nil slice, `Some(empty)` an
/// explicit empty array.
pub type NodeCapMap = BTreeMap<String, Option<Vec<RawMessage>>>;

/// `TailNode`'s `maps.Copy(capMap, selfPolicyCaps)` (`types/node.go:1581`):
/// overlays a node's policy capabilities on its baseline capability map.
///
/// Every capability of `self_policy_caps` replaces the baseline entry of the
/// same name, an explicit `None` value included; capabilities the policy does
/// not stamp stay as they were. `None` (Go's nil map, which peers pass) changes
/// nothing. Go has no `myNodeCapMap` symbol; this is the port's name for that
/// merge.
pub fn apply_self_policy_caps(base: &mut NodeCapMap, self_policy_caps: Option<&NodeCapMap>) {
    let Some(caps) = self_policy_caps else {
        return;
    };

    for (name, values) in caps {
        base.insert(name.clone(), values.clone());
    }
}

/// The baseline map with the node's policy capabilities overlaid: the self
/// view's `capMap` after `maps.Copy(capMap, selfPolicyCaps)`. Go has no
/// `myNodeCapMap` symbol; this is the port's name for that merge.
#[must_use]
pub fn my_node_cap_map(baseline: &NodeCapMap, self_policy_caps: Option<&NodeCapMap>) -> NodeCapMap {
    let mut cap_map = baseline.clone();
    apply_self_policy_caps(&mut cap_map, self_policy_caps);
    cap_map
}

/// `Policy.compileNodeAttrs`: the capability map of every node the policy
/// names.
///
/// A node the policy stamps nothing on has no entry in the map, matching the
/// original's `NodeCapMap(id)` returning nil for it.
///
/// # Errors
///
/// An error when a target alias fails to resolve; no partial map is returned,
/// as the original returns nil alongside the error.
pub fn compile_node_attrs(
    policy: &Policy,
    users: &[User],
    nodes: &[Node],
) -> Result<BTreeMap<i64, NodeCapMap>, String> {
    let mut result: BTreeMap<i64, NodeCapMap> = BTreeMap::new();

    if policy.node_attrs.is_empty() && !policy.randomize_client_port {
        return Ok(result);
    }

    // `compileNodeAttrs` caches each node's IPs once for the whole compile.
    let node_ips: Vec<(i64, Vec<std::net::IpAddr>)> =
        nodes.iter().map(|node| (node.id, node.ips())).collect();

    let stamp = |result: &mut BTreeMap<i64, NodeCapMap>, id: i64, attr: &str| {
        let cap_map = result.entry(id).or_default();
        cap_map.entry(attr.to_owned()).or_insert(None);
    };

    if policy.randomize_client_port {
        for (id, _) in &node_ips {
            stamp(&mut result, *id, RANDOMIZE_CLIENT_PORT);
        }
    }

    for grant in &policy.node_attrs {
        if grant.attrs.is_empty() {
            continue;
        }

        // `Aliases.Resolve`: every target resolves or the compile fails.
        let mut builder = IpSetBuilder::new();

        for target in &grant.targets {
            let resolved = resolve_alias(policy, users, nodes, target)
                .map_err(|error| format!("nodeAttrs target: {error}"))?;
            builder.add_set(resolved.set());
        }

        let resolved = builder.build();

        for (id, ips) in &node_ips {
            if !ips.iter().any(|address| resolved.contains(*address)) {
                continue;
            }

            for attr in &grant.attrs {
                stamp(&mut result, *id, attr);
            }
        }
    }

    Ok(result)
}
