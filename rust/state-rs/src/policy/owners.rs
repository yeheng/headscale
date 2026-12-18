//! Tag owners and auto-approvers: the two address maps a policy compiles for
//! authorization, `resolveTagOwners` and `resolveAutoApprovers`, and the
//! decisions `PolicyManager` answers from them.
//!
//! # What the original does
//!
//! Two maps and one optional set are compiled from a policy, its users and its
//! nodes:
//!
//! - `tagOwners` becomes `tagOwnerMap`: for every declared tag, the addresses
//!   of the untagged nodes of the users and groups named as owners
//!   (`resolveTagOwners`, `policy.go:2488`). A tag named as an owner is only
//!   validated — the tag must be declared, and it contributes no address:
//!   ownership from tag to tag is `TagsOwnedByTags`'s one-hop lookup, not an
//!   address set. A tag with no resolvable owner still has a map entry, empty.
//! - `autoApprovers.routes` becomes `autoApproveMap`: for every prefix, the
//!   addresses of the users, groups and tags named as approvers
//!   (`resolveAutoApprovers`, `types.go:1703`). Here a tag *does* resolve, to
//!   every node carrying it.
//! - `autoApprovers.exitNode` becomes `exitSet`, `None` when no approver is
//!   listed (`nil` in the original) and an `IpSet` otherwise. The distinction
//!   is `NodeCanApproveRoute`'s: an exit route is answered from this set and
//!   never from `autoApproveMap`, even if a route names `0.0.0.0/0`.
//!
//! On top of the maps sit the decisions the mapper and the registration flows
//! ask (`PolicyManager`):
//!
//! - [`Owners::node_can_have_tag`] — a client asking for tags at registration:
//!   the tag exists, and either the node's address is in `tagOwnerMap[tag]` or
//!   (for a node not registered yet, so its address is not in the set) the
//!   node's user matches one of the tag's owners directly. A tagged node has no
//!   user, so the fallback cannot apply to it.
//! - [`Owners::user_can_have_tag`] — the user half, without the address set.
//! - [`Owners::policy_tags`], [`Owners::tag_exists`],
//!   [`Owners::undefined_tag`] — the declared tags.
//! - [`Owners::tags_owned_by_tags`] and [`Owners::tag_owned_by_tags`] — a
//!   credential's tags applied to further tags: the input tags themselves, plus
//!   each tag naming one of them as owner, one hop and no further, sorted and
//!   deduplicated.
//! - [`Owners::node_can_approve_route`] — exit routes from `exitSet`; any other
//!   route from the exact map key first, then any entry whose prefix is at
//!   least as wide and overlaps the route, because a node may approve a subnet
//!   of an auto-approved prefix.
//!
//! # The oracle
//!
//! `rust/harness/goread/cmd/huscan -owners` reads the two maps out of the
//! original's own `PolicyManager.DebugString()` (`policy.go:2237`), and asks
//! the original's `NodeCanHaveTag`, `UserCanHaveTag`, `NodeCanApproveRoute`,
//! `PolicyTags`, `TagExists`, `UndefinedTag`, `TagsOwnedByTags` and
//! `TagOwnedByTags` a truth table derived from the decoded policy and the
//! capture's topology. `rust/state-rs/tests/policy_owners.rs` builds the same
//! dump from this module and compares the two byte for byte, over the 207
//! accepted ACL captures and the fixtures in `tests/fixtures/policy-owners/`.
//!
//! `DebugString` prints `autoApproveMap` and `tagOwnerMap` but not `exitSet`.
//! The exit set only ever holds node addresses, and `NodeCanApproveRoute` for
//! `0.0.0.0/0` and `::/0` answers membership per node, so the truth table
//! observes it completely: one row per node for the exit route, plus the map
//! lines for everything else.
//!
//! # What a capture never exercises
//!
//! The corpus has no tag-as-tag-owner and no group tag owner, and only three
//! policies with an `exitNode` approver. `tests/fixtures/policy-owners/` puts
//! those shapes in front of both sides: a group owner, a tag owner, an empty
//! owner list, a tag approver, a group and a user approver, a wildcard username
//! (`user:*@domain`) as an approver, a `0.0.0.0/0` route, an exit approver set,
//! and a policy whose `tagOwners` names an undeclared tag (refused by both).
//!
//! # What this module does not do
//!
//! - The original's `validate()` runs inside `NewPolicyManager` before
//!   `resolveTagOwners` and refuses, among others, an undeclared group owner, a
//!   `user:*@` tag owner, an unmasked auto-approver route and an undeclared
//!   group or tag approver. That is `crate::policy::validate`'s job, ported
//!   separately and not called here: this module keeps the original's layering,
//!   so [`Owners::compile`] compiles those shapes instead of refusing them and
//!   only refuses the undefined tag reference `resolveTagOwners` itself checks.
//! - A user is always treated as a valid user: [`User`] has no invalid
//!   representation, so the original's `!user.Valid()` false answer cannot be
//!   asked.
//! - The original holds `tagOwners` and `autoApprovers.routes` in maps; this
//!   crate decodes them as ordered lists. Two spellings of one key would be one
//!   entry in the original and two here; no capture has one.

use std::collections::BTreeMap;

use crate::policy::compile::{self, Node, User};
use crate::policy::ipset::{IpSet, IpSetBuilder};
use crate::policy::types::{Owner, Policy, Prefix};

/// The compiled tag owners, auto-approvers and exit-node set of one policy,
/// `PolicyManager`'s `tagOwnerMap`, `autoApproveMap` and `exitSet`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Owners {
    tags: BTreeMap<String, IpSet>,
    auto_approvers: Vec<(Prefix, IpSet)>,
    exit_node: Option<IpSet>,
}

impl Owners {
    /// Compiles `resolveTagOwners` and `resolveAutoApprovers` for `policy`
    /// against `users` and `nodes`.
    ///
    /// # Errors
    ///
    /// A tag listed as an owner of a tag (`tagOwners`) that the policy does
    /// not declare: the original's `ErrUndefinedTagReference`, the one error
    /// `resolveTagOwners` returns. Resolver misses (a user no one matches, a
    /// group not declared) are not errors: they contribute no address, as in
    /// the original.
    pub fn compile(policy: &Policy, users: &[User], nodes: &[Node]) -> Result<Self, String> {
        let mut tag_owners = BTreeMap::new();

        for (tag, owners) in &policy.tag_owners {
            let mut builder = IpSetBuilder::new();

            for owner in owners {
                match owner {
                    // Validated, and no address of its own: a tag named as an
                    // owner is answered by `tags_owned_by_tags`.
                    Owner::Tag(owner_tag) => {
                        if !policy
                            .tag_owners
                            .iter()
                            .any(|(declared, _)| declared == owner_tag)
                        {
                            return Err(format!(
                                "tagOwners[{:?}]: {:?}: undefined tag reference",
                                tag.as_str(),
                                owner_tag.as_str(),
                            ));
                        }
                    }
                    Owner::User(username) => {
                        builder.add_set(&compile::user_set(users, nodes, username));
                    }
                    Owner::Group(group) => {
                        builder.add_set(&compile::group_set(policy, users, nodes, group));
                    }
                    // `autogroup:member` and `autogroup:tagged` name no
                    // address of their own: `NodeCanHaveTag` and
                    // `TagsOwnedByTags` read them per node and per credential.
                    Owner::AutoGroup(_) => {}
                }
            }

            tag_owners.insert(tag.as_str().to_owned(), builder.build());
        }

        let mut auto_approvers = Vec::with_capacity(policy.auto_approvers.routes.len());

        for (prefix, approvers) in &policy.auto_approvers.routes {
            // The zero prefix is kept by the original only to be hashed and
            // dumped: no route equals it, so no lookup misses it here.
            let Some(prefix) = prefix else {
                continue;
            };

            auto_approvers.push((*prefix, approver_set(policy, users, nodes, approvers)));
        }

        // A stable order for the dumps; no decision depends on it.
        auto_approvers.sort_by_cached_key(|(prefix, _)| prefix.to_text());

        // `nil` when the exitNode list is empty, an `IpSet` (possibly empty)
        // otherwise.
        let exit_node = (!policy.auto_approvers.exit_node.is_empty())
            .then(|| approver_set(policy, users, nodes, &policy.auto_approvers.exit_node));

        Ok(Self {
            tags: tag_owners,
            auto_approvers,
            exit_node,
        })
    }

    /// `tagOwnerMap`: every declared tag and the addresses its owners resolve
    /// to, in tag order.
    #[must_use]
    pub fn tag_owners(&self) -> &BTreeMap<String, IpSet> {
        &self.tags
    }

    /// `autoApproveMap`: every route prefix and the addresses its approvers
    /// resolve to, in the order written by the policy (then by prefix text for
    /// duplicate spellings).
    #[must_use]
    pub fn auto_approvers(&self) -> &[(Prefix, IpSet)] {
        &self.auto_approvers
    }

    /// `exitSet`: `None` when the policy names no exit-node approver.
    #[must_use]
    pub fn exit_node(&self) -> Option<&IpSet> {
        self.exit_node.as_ref()
    }

    /// `PolicyManager.PolicyTags`: every tag declared in `tagOwners`, sorted.
    #[must_use]
    pub fn policy_tags(&self) -> Vec<String> {
        self.tags.keys().cloned().collect()
    }

    /// `PolicyManager.TagExists`: whether the policy declares the tag.
    #[must_use]
    pub fn tag_exists(&self, tag: &str) -> bool {
        self.tags.contains_key(tag)
    }

    /// `PolicyManager.UndefinedTag`: the first of `tags` the policy does not
    /// declare, if any.
    #[must_use]
    pub fn undefined_tag(&self, tags: &[String]) -> Option<String> {
        tags.iter()
            .find(|tag| !self.tags.contains_key(tag.as_str()))
            .cloned()
    }

    /// `PolicyManager.NodeCanHaveTag`.
    ///
    /// `node` must be the node as the manager holds it: its `user_id` is
    /// `Some` for an untagged node and `None` for a tagged one, which is what
    /// the original asks with `node.User().Valid()`.
    #[must_use]
    pub fn node_can_have_tag(
        &self,
        policy: &Policy,
        users: &[User],
        node: &Node,
        tag: &str,
    ) -> bool {
        let Some((_, owners)) = policy
            .tag_owners
            .iter()
            .rev()
            .find(|(name, _)| name.as_str() == tag)
        else {
            return false;
        };

        if self
            .tags
            .get(tag)
            .is_some_and(|set| node.ips().iter().any(|ip| set.contains(*ip)))
        {
            return true;
        }

        // A node being registered has no address in the set yet; its user
        // proves ownership instead. A tagged node has no user, and an
        // autogroup owner is read off the node itself: `autogroup:tagged`
        // owns every tag for a tagged node, `autogroup:member` for none.
        for owner in owners {
            if let Owner::AutoGroup(group) = owner
                && node.user_id.is_none()
            {
                if group.as_str() == "autogroup:tagged" {
                    return true;
                }

                continue;
            }

            if let Some(user_id) = node.user_id
                && user_matches_owner(policy, users, user_id, owner)
            {
                return true;
            }
        }

        false
    }

    /// `PolicyManager.UserCanHaveTag`: whether the user is one of the tag's
    /// owners, directly or through a group.
    #[must_use]
    pub fn user_can_have_tag(
        &self,
        policy: &Policy,
        users: &[User],
        user: &User,
        tag: &str,
    ) -> bool {
        let Some((_, owners)) = policy
            .tag_owners
            .iter()
            .rev()
            .find(|(name, _)| name.as_str() == tag)
        else {
            return false;
        };

        owners
            .iter()
            .any(|owner| user_matches_owner(policy, users, user.id, owner))
    }

    /// `PolicyManager.TagsOwnedByTags`: `owner_tags`, plus every declared tag
    /// whose `tagOwners` names one of them, one hop and no further, sorted and
    /// without duplicates.
    #[must_use]
    pub fn tags_owned_by_tags(&self, policy: &Policy, owner_tags: &[String]) -> Vec<String> {
        let mut out: Vec<String> = owner_tags.to_vec();

        for (tag, owners) in &policy.tag_owners {
            // A tag named as owner, or `autogroup:tagged` for any credential
            // that holds a tag at all.
            let named = owners.iter().any(|owner| match owner {
                Owner::Tag(owner_tag) => {
                    owner_tags.iter().any(|tag| tag == owner_tag.as_str())
                }
                Owner::AutoGroup(group) => {
                    group.as_str() == "autogroup:tagged" && !owner_tags.is_empty()
                }
                _ => false,
            });

            if named {
                out.push(tag.as_str().to_owned());
            }
        }

        out.sort();
        out.dedup();

        out
    }

    /// `PolicyManager.TagOwnedByTags`: whether `owner_tags` may apply `tag`.
    #[must_use]
    pub fn tag_owned_by_tags(&self, policy: &Policy, tag: &str, owner_tags: &[String]) -> bool {
        self.tags_owned_by_tags(policy, owner_tags)
            .iter()
            .any(|owned| owned == tag)
    }

    /// `PolicyManager.NodeCanApproveRoute`.
    #[must_use]
    pub fn node_can_approve_route(&self, node: &Node, route: Prefix) -> bool {
        let node_ips = node.ips();
        let contains_node = |set: &IpSet| node_ips.iter().any(|ip| set.contains(*ip));

        // An exit route is never answered by `autoApproveMap`, even if the
        // policy names a default route there.
        if compile::is_exit_route(route) {
            return match &self.exit_node {
                Some(exit_node) => contains_node(exit_node),
                None => false,
            };
        }

        if self
            .auto_approvers
            .iter()
            .find(|(prefix, _)| *prefix == route)
            .is_some_and(|(_, approvers)| contains_node(approvers))
        {
            return true;
        }

        // The route may be a subnet of an approved prefix: a prefix at least as
        // wide whose network overlaps it can approve it.
        self.auto_approvers.iter().any(|(prefix, approvers)| {
            prefix.bits() <= route.bits() && prefix.overlaps(route) && contains_node(approvers)
        })
    }
}

/// `resolveAutoApprovers`' inner loop: every approver is an alias and resolves
/// to the addresses of the nodes it names. A tag resolves to the nodes
/// carrying it; a missing user or group resolves to the empty set rather than
/// failing the compile.
fn approver_set(policy: &Policy, users: &[User], nodes: &[Node], approvers: &[Owner]) -> IpSet {
    let mut builder = IpSetBuilder::new();

    for approver in approvers {
        let set = match approver {
            Owner::User(username) => compile::user_set(users, nodes, username),
            Owner::Group(group) => compile::group_set(policy, users, nodes, group),
            Owner::Tag(tag) => compile::tag_set(nodes, tag),
            // `parseAutoApprover` refuses an autogroup; the compile agrees.
            Owner::AutoGroup(_) => IpSetBuilder::new().build(),
        };

        builder.add_set(&set);
    }

    builder.build()
}

/// `PolicyManager.userMatchesOwner`: a user matches a username owner when the
/// username resolves to it, and a group owner when any member does. A tag
/// owner matches no user.
fn user_matches_owner(policy: &Policy, users: &[User], user_id: i64, owner: &Owner) -> bool {
    match owner {
        Owner::User(username) => compile::resolve_user(users, username.as_str()) == Some(user_id),
        Owner::Group(group) => policy
            .groups
            .iter()
            .rev()
            .find(|(name, _)| name == group)
            .is_some_and(|(_, members)| {
                members
                    .iter()
                    .any(|member| compile::resolve_user(users, member.as_str()) == Some(user_id))
            }),
        Owner::Tag(_) => false,
        // `autogroup:member` is every user the manager knows; a user view can
        // outlive its entry, which is what this asks.
        Owner::AutoGroup(group) => {
            group.as_str() == "autogroup:member" && users.iter().any(|user| user.id == user_id)
        }
    }
}
