//! The capability-version gates.
//!
//! A client's capability version decides what the server may emit to it and
//! which compatibility paths it still needs. Go keeps the gates in
//! `hscontrol/capver/capver.go`; this module holds the ones the mapper and
//! the batcher ask for:
//!
//! * [`first_peer_mutation_only`] — the clients that hand magicsock only the
//!   first DERP or endpoints change per peer of a patch-only map response
//!   (`hscontrol/capver/capver.go:32-36`, used at
//!   `hscontrol/mapper/mapper.go:392`).
//! * [`FULL_NETMAP_REMOVALS_CAP_VER`] — the version at which a client reports
//!   the peers a full netmap drops as removed
//!   (`hscontrol/capver/capver.go:18-21`).
//! * [`can_old_code_be_cleaned_up`] — the startup check that says an old
//!   compatibility path may be deleted (`hscontrol/capver/capver.go:38-53`).
//!
//! # The one deviation: a panic becomes a result
//!
//! Go's `CanOldCodeBeCleanedUp` panics at startup
//! (`hscontrol/capver/capver.go:45-53`, called from `hscontrol/serve.go:133`).
//! This port has no panics: the check answers a [`Result`] and the
//! application decides how to fail the startup. The text the answer carries
//! is Go's own, byte for byte, so the log says what Go's panic would have
//! said — Go's runtime only prefixes it with `panic: `.

use std::fmt;

use tailcfg_rs::CapabilityVersion;

/// The lowest capability version this server accepts.
///
/// Go's `MinSupportedCapabilityVersion`
/// (`hscontrol/capver/capver_generated.go:93-95`) — the floor the cleanup
/// check reads. It is [`tailcfg_rs::MIN_SUPPORTED_CAPABILITY_VERSION`],
/// re-exported here so the gates and the floor live in one place; it is not
/// defined a second time.
pub use tailcfg_rs::MIN_SUPPORTED_CAPABILITY_VERSION;

/// The highest capability version this server knows about.
///
/// Go's `tailcfg.CurrentCapabilityVersion` at headscale's pin of
/// `tailscale.com` v1.105.0-pre (`tailcfg/tailcfg.go:202`). It is
/// [`tailcfg_rs::CURRENT_CAPABILITY_VERSION`], re-exported here for the same
/// reason as the floor; it is not defined a second time.
pub use tailcfg_rs::CURRENT_CAPABILITY_VERSION;

/// The capability version of Tailscale main when clients started reporting
/// peers a full netmap drops as removed (tailscale/tailscale#15660); v1.104
/// is the first release at or above it.
///
/// Go's `fullNetmapRemovalsCapVer` (`hscontrol/capver/capver.go:18-21`).
pub const FULL_NETMAP_REMOVALS_CAP_VER: CapabilityVersion = CapabilityVersion(148);

/// The lower bound of the clients that pass magicsock only the first mutation
/// per peer of a patch-only map response: v1.84.
///
/// Go's `firstPeerMutationOnlyAfter` (`hscontrol/capver/capver.go:23-30`). The
/// bound is **exclusive**: a client at this version is not one of them.
pub const FIRST_PEER_MUTATION_ONLY_AFTER: CapabilityVersion = CapabilityVersion(116);

/// The upper bound of the clients that pass magicsock only the first mutation
/// per peer of a patch-only map response: v1.96.
///
/// Go's `firstPeerMutationOnlyBefore` (`hscontrol/capver/capver.go:23-30`). The
/// bound is **exclusive**: a client at this version is not one of them. The
/// clients in between are v1.86 to v1.94
/// (tailscale/tailscale#16271, reverted in tailscale/tailscale@dc1d811d48); the
/// bounds are the releases either side, as the dev builds between are unknown.
pub const FIRST_PEER_MUTATION_ONLY_BEFORE: CapabilityVersion = CapabilityVersion(133);

/// Whether a client at `v` hands magicsock only the first DERP or endpoints
/// change per peer of a patch-only map response.
///
/// Go's `FirstPeerMutationOnly` (`hscontrol/capver/capver.go:32-36`):
/// `v > firstPeerMutationOnlyAfter && v < firstPeerMutationOnlyBefore`. Both
/// bounds are exclusive, so a client sitting exactly on a bound is not one of
/// these clients.
#[must_use]
pub fn first_peer_mutation_only(v: CapabilityVersion) -> bool {
    v > FIRST_PEER_MUTATION_ONLY_AFTER && v < FIRST_PEER_MUTATION_ONLY_BEFORE
}

/// A compatibility path the supported floor has made obsolete.
///
/// Go's `CanOldCodeBeCleanedUp` panics with the message naming the path to
/// remove (`hscontrol/capver/capver.go:45-53`); this port answers the path
/// instead of panicking, and [`CleanupReady::message`] carries Go's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupReady {
    /// The tailscale/tailscale#15660 compat can be cleaned up: the floor has
    /// reached [`FULL_NETMAP_REMOVALS_CAP_VER`].
    ///
    /// Go's first panic (`hscontrol/capver/capver.go:46-48`).
    FullNetmapRemovals,

    /// The tailscale/tailscale#16271 compat can be cleaned up: the floor has
    /// reached [`FIRST_PEER_MUTATION_ONLY_BEFORE`].
    ///
    /// Go's second panic (`hscontrol/capver/capver.go:50-52`).
    FirstPeerMutationOnly,
}

impl CleanupReady {
    /// The message Go's panic carries, byte for byte.
    ///
    /// Go's runtime prefixes it with `panic: `; the text itself is the one
    /// here.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::FullNetmapRemovals => {
                "the tailscale/tailscale#15660 compat can be cleaned up: grep for it (hscontrol/mapper/batcher.go and its tests)"
            }
            Self::FirstPeerMutationOnly => {
                "the tailscale/tailscale#16271 compat can be cleaned up: grep for FirstPeerMutationOnly"
            }
        }
    }
}

impl fmt::Display for CleanupReady {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for CleanupReady {}

/// Whether an old compatibility path may be deleted, at the floor this server
/// supports.
///
/// Go's `CanOldCodeBeCleanedUp` (`hscontrol/capver/capver.go:38-53`), called
/// at startup (`hscontrol/serve.go:133`).
///
/// # Errors
///
/// [`CleanupReady`] when the supported floor has crossed a threshold, carrying
/// the message Go's panic would have carried.
pub fn can_old_code_be_cleaned_up() -> Result<(), CleanupReady> {
    can_old_code_be_cleaned_up_with_floor(MIN_SUPPORTED_CAPABILITY_VERSION)
}

/// The same check, with the floor as an argument.
///
/// Go's `CanOldCodeBeCleanedUp` reads the constant
/// `MinSupportedCapabilityVersion` (`hscontrol/capver/capver_generated.go:93-95`);
/// taking the floor as an argument makes both thresholds reachable from a
/// test. The order of the two checks is Go's: the tailscale/tailscale#15660
/// compat is reported first, so a floor past both thresholds reports that one.
///
/// # Errors
///
/// [`CleanupReady`] when the floor has crossed a threshold, carrying the
/// message Go's panic would have carried.
pub fn can_old_code_be_cleaned_up_with_floor(
    min_supported_capability_version: CapabilityVersion,
) -> Result<(), CleanupReady> {
    if min_supported_capability_version >= FULL_NETMAP_REMOVALS_CAP_VER {
        return Err(CleanupReady::FullNetmapRemovals);
    }

    if min_supported_capability_version >= FIRST_PEER_MUTATION_ONLY_BEFORE {
        return Err(CleanupReady::FirstPeerMutationOnly);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bounds_are_go_s_bounds() {
        // hscontrol/capver/capver.go:21, fullNetmapRemovalsCapVer.
        assert_eq!(FULL_NETMAP_REMOVALS_CAP_VER, CapabilityVersion(148));
        // hscontrol/capver/capver.go:28, firstPeerMutationOnlyAfter.
        assert_eq!(FIRST_PEER_MUTATION_ONLY_AFTER, CapabilityVersion(116));
        // hscontrol/capver/capver.go:29, firstPeerMutationOnlyBefore.
        assert_eq!(FIRST_PEER_MUTATION_ONLY_BEFORE, CapabilityVersion(133));
    }

    #[test]
    fn the_mutation_only_clients_are_the_ones_between_the_bounds() {
        assert!(!first_peer_mutation_only(CapabilityVersion(116)));
        assert!(first_peer_mutation_only(CapabilityVersion(117)));
        assert!(first_peer_mutation_only(CapabilityVersion(123)));
        assert!(first_peer_mutation_only(CapabilityVersion(131)));
        assert!(first_peer_mutation_only(CapabilityVersion(132)));
        assert!(!first_peer_mutation_only(CapabilityVersion(133)));
    }

    #[test]
    fn the_floor_is_below_both_thresholds() {
        assert!(MIN_SUPPORTED_CAPABILITY_VERSION < FIRST_PEER_MUTATION_ONLY_BEFORE);
        assert!(MIN_SUPPORTED_CAPABILITY_VERSION < FULL_NETMAP_REMOVALS_CAP_VER);
        assert_eq!(can_old_code_be_cleaned_up(), Ok(()));
    }

    #[test]
    fn a_floor_past_the_netmap_removals_names_that_compat() {
        let error = can_old_code_be_cleaned_up_with_floor(CapabilityVersion(148))
            .expect_err("the compat can be cleaned up");
        assert_eq!(error, CleanupReady::FullNetmapRemovals);
        assert_eq!(
            error.message(),
            "the tailscale/tailscale#15660 compat can be cleaned up: grep for it (hscontrol/mapper/batcher.go and its tests)"
        );
    }

    #[test]
    fn a_floor_past_the_mutation_only_names_that_compat() {
        let error = can_old_code_be_cleaned_up_with_floor(CapabilityVersion(133))
            .expect_err("the compat can be cleaned up");
        assert_eq!(error, CleanupReady::FirstPeerMutationOnly);
        assert_eq!(
            error.message(),
            "the tailscale/tailscale#16271 compat can be cleaned up: grep for FirstPeerMutationOnly"
        );
    }

    #[test]
    fn the_netmap_removals_compat_is_named_first() {
        // Go checks the #15660 compat before the #16271 one
        // (hscontrol/capver/capver.go:46-52), so a floor past both names the
        // first.
        let error = can_old_code_be_cleaned_up_with_floor(CapabilityVersion(200))
            .expect_err("the compat can be cleaned up");
        assert_eq!(error, CleanupReady::FullNetmapRemovals);
    }

    #[test]
    fn a_floor_below_both_thresholds_is_clean() {
        assert_eq!(
            can_old_code_be_cleaned_up_with_floor(CapabilityVersion(132)),
            Ok(())
        );
    }
}
