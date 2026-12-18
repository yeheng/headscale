//! The corpus check: every byte the Go server wrote must come back out of
//! the Rust types unchanged.
//!
//! The corpus (`rust/golden/corpus/`) holds the JSON the Go headscale itself
//! produced: the map responses it dumped while a real `tailscaled` was
//! connected, and the register request and response it logged. A captured map
//! response is Go's `json.MarshalIndent` output, a captured register request
//! or response is the compact JSON of the server log.
//!
//! The check is a round trip: parse the captured bytes into the Rust types,
//! write them out again, and compare. A field the Rust types do not have, a
//! field that is present when Go drops it, or a field in the wrong place all
//! break it.

mod support;

use support::{map_response_files, read, register_request_files, register_response_files};
use tailcfg_rs::{MapResponse, RegisterRequest, RegisterResponse};

/// The captured map responses.
#[test]
fn every_captured_map_response_round_trips() {
    let files = map_response_files();
    assert!(!files.is_empty(), "the corpus holds no map response");

    for path in files {
        let captured = read(&path);
        let parsed: MapResponse = serde_json::from_str(&captured)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let written = serde_json::to_string_pretty(&parsed)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_eq!(
            written,
            captured.trim_end(),
            "{} does not round trip",
            path.display()
        );
    }
}

/// The captured register responses.
#[test]
fn every_captured_register_response_round_trips() {
    let files = register_response_files();
    assert!(!files.is_empty(), "the corpus holds no register response");

    for path in files {
        let captured = read(&path);
        let parsed: RegisterResponse = serde_json::from_str(&captured)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let written = serde_json::to_string(&parsed)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_eq!(
            written,
            captured.trim_end(),
            "{} does not round trip",
            path.display()
        );
    }
}

/// The captured register requests.
#[test]
fn every_captured_register_request_round_trips() {
    let files = register_request_files();
    assert!(!files.is_empty(), "the corpus holds no register request");

    for path in files {
        let captured = read(&path);
        let parsed: RegisterRequest = serde_json::from_str(&captured)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let written = serde_json::to_string(&parsed)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_eq!(
            written,
            captured.trim_end(),
            "{} does not round trip",
            path.display()
        );
    }
}

/// The keys of the captured map responses, the one thing a client cannot do
/// without: a node must have a key, and the peers must have one too.
#[test]
fn the_captured_nodes_carry_their_keys() {
    for path in map_response_files() {
        let captured = read(&path);
        let parsed: MapResponse = serde_json::from_str(&captured).unwrap();
        for node in parsed.node.iter().chain(parsed.peers.iter().flatten()) {
            assert!(
                node.key.to_wire().starts_with("nodekey:"),
                "{}: the node key is not a node key",
                path.display()
            );
        }
    }
}
