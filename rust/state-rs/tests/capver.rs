//! The capability-version gates, pinned to the Go original.
//!
//! The bounds are Go's own constants
//! (`hscontrol/capver/capver.go:18-30`) and the cleanup messages are Go's own
//! panic texts (`hscontrol/capver/capver.go:45-53`), so a change in either
//! has to be a change in the original first.

use state_rs::capver::{
    CleanupReady, FIRST_PEER_MUTATION_ONLY_AFTER, FIRST_PEER_MUTATION_ONLY_BEFORE,
    FULL_NETMAP_REMOVALS_CAP_VER, MIN_SUPPORTED_CAPABILITY_VERSION, can_old_code_be_cleaned_up,
    can_old_code_be_cleaned_up_with_floor, first_peer_mutation_only,
};
use tailcfg_rs::CapabilityVersion;

/// The version Go's `firstPeerMutationOnlyAfter` names (`capver.go:28`).
const AFTER: i64 = 116;

/// The version Go's `firstPeerMutationOnlyBefore` names (`capver.go:29`).
const BEFORE: i64 = 133;

#[test]
fn the_bounds_are_the_original_s() {
    // hscontrol/capver/capver.go:28-29.
    assert_eq!(FIRST_PEER_MUTATION_ONLY_AFTER, CapabilityVersion(AFTER));
    assert_eq!(FIRST_PEER_MUTATION_ONLY_BEFORE, CapabilityVersion(BEFORE));
    // hscontrol/capver/capver.go:21.
    assert_eq!(FULL_NETMAP_REMOVALS_CAP_VER, CapabilityVersion(148));
}

#[test]
fn the_first_bound_is_excluded() {
    // Go's `v > firstPeerMutationOnlyAfter` (`capver.go:35`): the version at
    // the bound is not one of these clients, the one above it is.
    assert!(!first_peer_mutation_only(CapabilityVersion(AFTER - 1)));
    assert!(!first_peer_mutation_only(CapabilityVersion(AFTER)));
    assert!(first_peer_mutation_only(CapabilityVersion(AFTER + 1)));
}

#[test]
fn the_second_bound_is_excluded() {
    // Go's `v < firstPeerMutationOnlyBefore` (`capver.go:35`): the version
    // below the bound is one of these clients, the one at it is not.
    assert!(first_peer_mutation_only(CapabilityVersion(BEFORE - 1)));
    assert!(!first_peer_mutation_only(CapabilityVersion(BEFORE)));
    assert!(!first_peer_mutation_only(CapabilityVersion(BEFORE + 1)));
}

#[test]
fn the_clients_in_between_are_the_ones_the_original_names() {
    // v1.86 (123) to v1.94 (131) are the affected releases
    // (`hscontrol/capver/capver.go:23-26`).
    for version in [123, 125, 130, 131] {
        assert!(
            first_peer_mutation_only(CapabilityVersion(version)),
            "v{version} is one of them"
        );
    }
    // v1.84 (116) and v1.96 (133) are the releases either side.
    assert!(!first_peer_mutation_only(CapabilityVersion(116)));
    assert!(!first_peer_mutation_only(CapabilityVersion(133)));
}

#[test]
fn nothing_is_ready_to_be_cleaned_up_today() {
    // The floor is the original's `MinSupportedCapabilityVersion`
    // (`hscontrol/capver/capver_generated.go:95`), 123.
    assert_eq!(MIN_SUPPORTED_CAPABILITY_VERSION, CapabilityVersion(123));
    assert_eq!(can_old_code_be_cleaned_up(), Ok(()));
}

#[test]
fn a_floor_past_the_netmap_removals_carries_go_s_own_message() {
    let error = can_old_code_be_cleaned_up_with_floor(CapabilityVersion(148))
        .expect_err("the compat can be cleaned up");
    assert_eq!(error, CleanupReady::FullNetmapRemovals);
    assert_eq!(
        error.to_string(),
        "the tailscale/tailscale#15660 compat can be cleaned up: grep for it (hscontrol/mapper/batcher.go and its tests)"
    );
}

#[test]
fn a_floor_past_the_mutation_only_carries_go_s_own_message() {
    let error = can_old_code_be_cleaned_up_with_floor(CapabilityVersion(133))
        .expect_err("the compat can be cleaned up");
    assert_eq!(error, CleanupReady::FirstPeerMutationOnly);
    assert_eq!(
        error.to_string(),
        "the tailscale/tailscale#16271 compat can be cleaned up: grep for FirstPeerMutationOnly"
    );
}

#[test]
fn the_netmap_removals_compat_is_reported_first() {
    // Go checks the #15660 compat before the #16271 one
    // (`hscontrol/capver/capver.go:46-52`).
    let error = can_old_code_be_cleaned_up_with_floor(CapabilityVersion(149))
        .expect_err("the compat can be cleaned up");
    assert_eq!(error, CleanupReady::FullNetmapRemovals);
}

#[test]
fn a_floor_below_both_thresholds_is_clean() {
    assert_eq!(
        can_old_code_be_cleaned_up_with_floor(CapabilityVersion(132)),
        Ok(())
    );
    assert_eq!(
        can_old_code_be_cleaned_up_with_floor(CapabilityVersion(0)),
        Ok(())
    );
}
