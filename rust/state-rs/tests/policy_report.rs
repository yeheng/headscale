//! `report.go` against the original: for a policy text, `Explain` of the error
//! that `CheckPolicyText`+`CheckPolicy` answer, compared with
//! `rust/harness/bin/huscan -explain -text`, which prints
//! `config.PolicyRefusal` of the same call: every problem with its line and
//! column, every failed assertion at its entry, and the tests not run.
//!
//! The corpus is the three probe files of `tests/fixtures/policy-report/`
//! (a decode refusal per case, placed where the original places it) and the
//! documents of `report_test.go`: the problems it places, the duplicates it
//! finds, the failed tests and the tests not run.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value as Json;

use state_rs::policy::report::{Explanation, explain};
use state_rs::policy::test::check_policy_text_failure;

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// The `huscan` of the harness: the one an environment names, the one the
/// harness built, or one built from `rust/harness/goread` once per binary.
fn huscan_binary() -> &'static Path {
    static HUSCAN: OnceLock<PathBuf> = OnceLock::new();

    HUSCAN.get_or_init(|| {
        if let Some(named) = std::env::var_os(HUSCAN_BIN) {
            let named = PathBuf::from(named);
            assert!(named.is_file(), "{HUSCAN_BIN} names no file");

            return named;
        }

        let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("../harness/bin/huscan");

        if built.is_file() {
            return built;
        }

        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../harness/goread");
        let binary = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("huscan");

        let output = Command::new("go")
            .arg("build")
            .arg("-o")
            .arg(&binary)
            .arg("./cmd/huscan")
            .current_dir(&source)
            .env("GOFLAGS", "-mod=mod")
            .env("GOPROXY", "off")
            .output()
            .unwrap_or_else(|error| {
                panic!("running go build in {}: {error}", source.display())
            });

        assert!(
            output.status.success(),
            "go build: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        binary
    })
}

/// What the original answers for a text: `Ok(count)` or its `PolicyRefusal`.
fn the_original(text: &str) -> Result<usize, Json> {
    let output = Command::new(huscan_binary())
        .args(["-explain", "-text", text])
        .output()
        .expect("huscan to run");

    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    for line in said.lines() {
        if let Some(count) = line.strip_prefix("ok ") {
            return Ok(count.trim().parse().expect("a count"));
        }

        if line.starts_with('{')
            && let Ok(refusal) = serde_json::from_str::<Json>(line)
            && refusal.get("policyErrors").is_some()
        {
            return Err(refusal);
        }
    }

    panic!("huscan -explain -text {text:?} said: {said}");
}

/// The port's answer, as the original's shape.
fn ours(text: &str) -> Result<usize, Explanation> {
    check_policy_text_failure(text.as_bytes())
        .map_err(|failure| explain(text.as_bytes(), Some(&failure)))
}

fn field(entry: &Json, name: &str) -> Json {
    entry.get(name).cloned().unwrap_or(Json::Null)
}

/// A line or column: the original's `null` is the port's `0`.
fn placed(entry: &Json, name: &str) -> i64 {
    match field(entry, name) {
        Json::Null => 0,
        value => value.as_i64().expect("a line or a column"),
    }
}

/// Compares one answer; `what` names the case in a failure.
fn compare(what: &str, theirs: Result<usize, Json>, ours: Result<usize, Explanation>) {
    match (theirs, ours) {
        (Ok(theirs), Ok(ours)) => assert_eq!(theirs, ours, "{what}: the test count"),
        (Err(theirs), Err(ours)) => {
            let errors = theirs
                .get("policyErrors")
                .and_then(Json::as_array)
                .expect("policyErrors");

            assert_eq!(
                errors.len(),
                ours.errors.len(),
                "{what}: the problems shown\n{}",
                theirs
            );

            for (theirs, ours) in errors.iter().zip(&ours.errors) {
                assert_eq!(field(theirs, "message"), Json::String(ours.message.clone()), "{what}");
                assert_eq!(placed(theirs, "line"), ours.line, "{what}: {}", ours.message);
                assert_eq!(
                    placed(theirs, "column"),
                    ours.column,
                    "{what}: {}",
                    ours.message
                );
            }

            assert_eq!(
                theirs["policyErrorCount"].as_u64(),
                Some(ours.error_count as u64),
                "{what}: the problem count"
            );

            let failed = theirs
                .get("failedTests")
                .and_then(Json::as_array)
                .cloned()
                .unwrap_or_default();

            assert_eq!(failed.len(), ours.failed_tests.len(), "{what}: the failed tests");

            for (theirs, ours) in failed.iter().zip(&ours.failed_tests) {
                assert_eq!(field(theirs, "kind"), Json::String(ours.kind.clone()), "{what}");
                assert_eq!(field(theirs, "index").as_u64(), Some(ours.index as u64), "{what}");
                assert_eq!(field(theirs, "src"), Json::String(ours.src.clone()), "{what}");
                assert_eq!(field(theirs, "dst"), Json::String(ours.dst.clone()), "{what}");
                assert_eq!(field(theirs, "want"), Json::String(ours.want.clone()), "{what}");
                assert_eq!(field(theirs, "got"), Json::String(ours.got.clone()), "{what}");
                assert_eq!(placed(theirs, "line"), ours.line, "{what}");
                assert_eq!(placed(theirs, "column"), ours.column, "{what}");

                // The original writes no user for an ACL assertion.
                match theirs.get("user") {
                    Some(Json::Null) | None => assert!(ours.user.is_empty(), "{what}"),
                    Some(user) => assert_eq!(user, &Json::String(ours.user.clone()), "{what}"),
                }
            }

            assert_eq!(
                theirs["failedTestCount"].as_u64(),
                Some(ours.failed_test_count as u64),
                "{what}: the failed test count"
            );
            assert_eq!(
                theirs["testsNotRun"].as_u64(),
                Some(ours.tests_not_run as u64),
                "{what}: the tests not run"
            );
        }
        (Ok(theirs), Err(ours)) => panic!(
            "{what}: the original accepts ({theirs} tests), this port refuses: {ours:?}"
        ),
        (Err(theirs), Ok(ours)) => panic!(
            "{what}: this port accepts ({ours} tests), the original refuses: {theirs}"
        ),
    }
}

/// Every case of the three probe files.
#[test]
fn the_probes_are_explained_as_the_original_explains_them() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/policy-report");
    let mut cases: BTreeMap<String, (String, String)> = BTreeMap::new();

    for name in ["probe1.json", "probe2.json", "probe3.json"] {
        let probes: BTreeMap<String, Json> =
            serde_json::from_slice(&std::fs::read(dir.join(name)).expect("the probes"))
                .expect("the probes as JSON");

        for (case, probe) in probes {
            cases.insert(
                format!("{name}/{case}"),
                (
                    probe["text"].as_str().expect("a text").to_owned(),
                    probe["out"].as_str().expect("an answer").to_owned(),
                ),
            );
        }
    }

    assert_eq!(cases.len(), 146, "the probe corpus");

    for (case, (text, recorded)) in cases {
        let theirs = the_original(&text);

        // The recording is what the probe saw; the oracle is asked anew.
        let _ = recorded;

        // Two group values of the wrong shape: the original walks its map in
        // Go's random order and names either, so this one is not reproducible
        // there. This port names the first of the text.
        if case == "probe3.json/groups two bad" {
            assert_eq!(ours(&text).err().map(|e| e.error_count), Some(1), "{case}");

            continue;
        }

        compare(&case, theirs, ours(&text));
    }
}

/// The documents of `report_test.go`, and the refusals of the decode probed
/// one by one, each explained as the original explains it.
#[test]
fn the_report_test_documents_are_explained_as_the_original_explains_them() {
    let documents: Vec<&str> = vec![
        // TestExplainPlacesProblems.
        "{\n  \"acls\": [\n    {\"action\": \"accept\",, }\n  ]\n}",
        "{\"acls\": [{\"action\": \"accept\"} {\"action\": \"accept\"}]}",
        "{\n  \"groups\": {},\n  \"groups\": {}\n}",
        "{\"acls\": [{\"action\": \"accept\", \"src\": [\"*\"], \"action\": \"accept\", \"dst\": [\"*:*\"]}]}",
        "{\n\"acls\": [],\n\"A_CLS\": []\n}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:*\"],\n\"S-RC\":[\"*\"]}]}",
        "{\"A_CLS\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:*\"],\n\"bogus\":1}]}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\n\" tag:nope \",\n\"tag:nope\"],\"dst\":[\"*:*\"]}]}",
        "{\"sshTests\":[{\"src\":\"a@\",\n\"bogus\":1}]}",
        "{\n  // a comment\n  \"acls\": [],\n  \"bogus\": 1\n}",
        "{\n  \"tagOwners\": {\"tag:a\": 5}\n}",
        "{\n  \"acls\": [{\"action\": \"accept\",\n    \"src\": [\"tag:nope\", \"group:nope\"],\n    \"dst\": [\"nohost:22\", \"tag:nope:80\"]}]\n}",
        "{\"acls\": [{\"action\": \"accept\", \"src\": [\"*\"],\n  \"dst\": [\"tag:nope:22\"]}]}",
        "{\n\"ssh\":[{\"action\":\"accept\",\"src\":[\"bob@\"],\"dst\":[\"bob@\"],\"users\":[\"build\"]}],\n\"acls\":[{\"action\":\"accept\",\"src\":[\"bob@\"],\"dst\":[\"build:22\"]}]\n}",
        "{\n\"tests\":[{\"src\":\"bob@\",\"accept\":[\"tag:nope:22\"]}],\n\"grants\":[{\"src\":[\"bob@\"],\"dst\":[\"10.0.0.0/8\"],\"ip\":[\"*\"],\"via\":[\"tag:nope\"]}],\n\"acls\":[{\"action\":\"accept\",\"src\":[\"tag:nope\"],\"dst\":[\"*:*\"]}]\n}",
        "{\n\"ssh\":[{\"action\":\"accept\",\"src\":[\"bob@\"],\"dst\":[\"group:nope\"],\"users\":[\"root\"]}],\n\"acls\":[{\"action\":\"accept\",\"src\":[\"group:nope\"],\"dst\":[\"*:*\"]}]\n}",
        "{\"acls\": [{\"action\": \"accept\", \"src\": [\"autogroup:internet\"], \"dst\": [\"*:*\"]}]}",
        "[1, 2]",
        "\u{feff}{}",
        "{\"acls\": [",
        // TestExplainPlacesTheReviewersCases.
        "{\n\"hosts\": {\n\"#editor\": \"192.0.2.1\",\n\"#editor\": \"192.0.2.2\",\n\"lab\": \"192.0.2.1\",\n\"lab\": \"192.0.2.2\"\n}\n}",
        "{\n\"hosts\": {\"#editor\": \"192.0.2.1\", \"#editor\": \"192.0.2.2\"},\n\"acls\": [],\n\"A_CLS\": []\n}",
        "{\n\"hosts\": {\"lab\": \"192.0.2.1\",\n\"lab\": \"192.0.2.2\"\n}\n}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"app\":{\"example.com/cap\":[{\"#editor\":1,\n\"#editor\":2}]}}]}",
        "{\"acls\":[{\"#comment\":\"business hours\",\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:*\"]}],\n\"groups\":{},\n\"acls\":[]}",
        "{\"groups\":{\"#note\":\"hello\"},\n\"groups\":{}}",
        "{\"groups\":{\"#note\":{\"x\":1,\"x\":2}},\n\"acls\":[],\n\"A_CLS\":[]}",
        "{\"groups\":{\"#a\":[],\"#a\":[]},\n\"acls\":[],\n\"A_CLS\":[]}",
        "{\"hosts\":{\"#memo\":\"1.2.3.4\",\n\"#memo\":\"1.2.3.4\",\n\"alpha\":\"1.2.3.4\",\n\"alpha\":\"1.2.3.5\"}}",
        "{\"#memo\":1,\n\"#memo\":2,\n\"acls\":[],\n\"A_CLS\":[]}",
        "{\"groups\":{\"group:one\":[]},\n\"acls\":[],\n\"A_CLS\":[{\"action\":\"accept\",\"action\":\"accept\"}]}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"app\":{\"example.com/cap\":[{\"\":1,\n\"\":2}]}}]}",
        "{\"autoApprovers\":{\"routes\":{\"2001:db8::/32\":[],\n\"2001:0db8::/32\":[]}}}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\n\" tag:nope \"],\"dst\":[\"*::*\"]}]}",
        "{\"sshTests\":[{\"src\":\"alice@\",\n\"S_RC\":\"bob@\"}]}",
        "{\"#note\":\"abc\",\"S-SH_TESTS\":[{\"src\":\"a@\",\n\"S_\\u0052C\":\"bob@\"}]}",
        "{\"acls\":[],\n\"sshTests\":[{\"src\":\"a@\",\n\"S_RC\":\"bob@\"}]}",
        "{\"sshTests\":[{\"#note\":\"abc\",\"src\":\"a@\",\n\"S_RC\":\"bob@\"}]}",
        "{\"sshTests\":[{\"src\":\"a@\",\"S_RC\":\"a@\",\n\"src\":\"a@\"}]}",
        // TestExplainPlacesDuplicateKeys.
        "{\"groups\":{\"group:a\":[],\n\"group:a\":[]}}",
        "{\"hosts\":{\"h\":\"1.2.3.4\",\n\"h\":\"1.2.3.4\"}}",
        "{\"tagOwners\":{\"tag:a\":[],\n\"tag:a\":[]}}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"app\":{\"example.com/cap\":[],\n\"example.com/cap\":[]}}]}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"app\":{\"example.com/cap\":[{\"a b\":1,\n\"a b\":1}]}}]}",
        "{\"autoApprovers\":{\"routes\":{\"10.0.0.0/8\":[],\n\"10.0.0.0/8\":[]}}}",
        "{\"derpMap\":{\"HomeParams\":{\"RegionScore\":{\"900\":1,\n\"900\":1}}}}",
        "{\"derpMap\":{\"Regions\":{\"900\":null,\n\"900\":null}}}",
        // TestExplainPlacesTwiceInEveryObject.
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:*\"],\"proto\":\"tcp\",\n\"PROTO\":\"tcp\"}]}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"ip\":[\"*\"],\"via\":[],\n\"Via\":[]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"attr\":[],\n\"ATTR\":[]}]}",
        "{\"autoApprovers\":{\"routes\":{},\"exitNode\":[],\n\"Exit_Node\":[]}}",
        "{\"ssh\":[{\"action\":\"accept\",\"src\":[\"autogroup:member\"],\"dst\":[\"autogroup:self\"],\"users\":[\"root\"],\"acceptEnv\":[],\n\"accept-env\":[]}]}",
        "{\"tests\":[{\"src\":\"alice@\",\"accept\":[\"alice@:22\"],\"deny\":[],\n\"DENY\":[]}]}",
        "{\"sshTests\":[{\"src\":\"alice@\",\"dst\":[\"alice@\"],\"accept\":[\"root\"],\"deny\":[],\n\"Deny\":[]}]}",
        "{\"derpMap\":{\"Regions\":{},\"OmitDefaultRegions\":true,\n\"omitdefaultregions\":true}}",
        "{\"derpMap\":{\"HomeParams\":{\"RegionScore\":{},\n\"region_score\":{}}}}",
        "{\"derpMap\":{\"Regions\":{\"900\":{\"RegionID\":900,\"RegionCode\":\"x\",\n\"region-code\":\"x\"}}}}",
        "{\"derpMap\":{\"Regions\":{\"900\":{\"RegionID\":900,\"Nodes\":[{\"Name\":\"a\",\"HostName\":\"a.example.com\",\n\"hostname\":\"a.example.com\"}]}}}}",
        // The decode, probed one refusal at a time.
        "{\"acls\":[{\"action\":{\"a\":1,\"a\":2}}]}",
        "{\"acls\":[{\"action\":{\"x\":1}}]}",
        "{\"acls\":[{\"action\":[\"accept\"]}]}",
        "{\"hosts\":{\"h\":true}}",
        "{\"groups\":{\"group:g\":{}}}",
        "{\"groups\":{\"group:g\":[true]}}",
        "{\"groups\":{\"group:g\":[null]}}",
        "{\"ssh\":[{\"action\":\"check\",\"checkPeriod\":{\"a\":1,\"a\":2}}]}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"app\":{\"example.com/cap\":[{\"a\":1,\"a\":2}]}}]}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:22\"],\"#c\":1,\"dst\":[\"*:22\"]}]}",
        "{\"tests\":[{\"src\":\"a@\",\"accept\":[\"x:22\"],\"accept\":[\"y:22\"]}]}",
        "{\"autoApprovers\":{\"exitNode\":\"a@\"}}",
        "{\"nodeAttrs\":[{\"target\":\"*\"}]}",
        "{\"hosts\":{\"h\":\"1.2.3.4/33\"}}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"app\":{\"a/b~c\":[1],\"a/b~c\":[2]}}]}",
        "{\"derpMap\":{\"Regions\":{\"900\":{\"RegionID\":900.0}}}}",
        "{\"derpMap\":{\"Regions\":{\"900\":{\"RegionID\":true}}}}",
        "{\"derpMap\":{\"Regions\":{\"900\":{\"RegionID\":900,\"Nodes\":[null]}}}}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"[fd7a::1]/128:80,443-445\"]}]}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"[fd7a::1]x:80\"]}]}",
        "{\"tests\":[{\"src\":\"a@\",\"accept\":[1]}]}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"\"]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"ipPool\":[\"010.0.0.0/8\"]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"ipPool\":[\"fe80::1%eth0/64\"]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"ipPool\":[\"10.0.0.0/33\"]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"ipPool\":[\"10.0.0.0/08\"]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"ipPool\":[\"1.2.3\"]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"ipPool\":[\"fd7a::1::1/64\"]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"ipPool\":[\"::ffff:1.2.3.256/128\"]}]}",
        "{\"tagOwners\":{\"tag:a\":[\"autogroup:member\",\"autogroup:tagged\"]}}",
        "{\"tagOwners\":{\"tag:a\":[\"autogroup:self\"]}}",
        "{\"autoApprovers\":{\"exitNode\":[\"autogroup:tagged\"]}}",
        "{\"hosts\":{\"#m\":\"1.2.3.4\",\"#m\":\"1.2.3.5\",\"h\":\"1.2.3.4\"}}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"APP\":{\"#x\":1,\"#x\":2}}]}",
        "{\"acls\":5,\"acls\":[]}",
        "{\"acls\":[{\"action\":5,\"action\":\"accept\"}]}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":5,\"src\":[\"*\"]}]}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"app\":{\"c\":5,\"c\":[]}}]}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"app\":{\"c\":[],\"x\":{\"a\":1,\"a\":2}}]}",
        "{\"autoApprovers\":{\"routes\":{\"\":[]}}}",
        "{\"autoApprovers\":{\"routes\":{\"10.0.0.0/8\":[\"a@\"],\"\":[\"a@\"],\"2001:db8::/32\":[\"b@\"]}}}",
        "{\"autoApprovers\":{\"routes\":{\"10.0.0.1/8\":[\"a@\"],\"\":[\"a@\"]}}}",
        "{\"autoApprovers\":{\"routes\":{\"\":[\"a@\"]}}}",
        "{\"hosts\":{\"h\":\"fe80::1%eth0\",\"g\":\"fe80::2\"}}",
        "{\"ssh\":[{\"action\":\"accept\",\"src\":[\"fe80::1%eth0\"],\"dst\":[\"autogroup:self\"],\"users\":[\"root\"]}]}",
        "{\"ssh\":[{\"action\":\"accept\",\"src\":[\"autogroup:member\"],\"dst\":[\"fe80::1%eth0\"],\"users\":[\"root\"]}]}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"[fe80::1%eth0]:80\",\"fe80::1%eth1:80-90\"]}]}",
        "{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"[fe80::1%eth0]x:80\"]}]}",
        "{\"tests\":[{\"src\":\"fe80::1%eth0\",\"accept\":[\"a@:22\"]}]}",
        "{\"hosts\":{\"h\":\"fe80::1%eth0\"},\"tests\":[{\"src\":\"h\",\"accept\":[\"a@:22\"]}]}",
        "{\"grants\":[{\"src\":[\"*\"],\"dst\":[\"fe80::1%eth0/64\"],\"ip\":[\"*\"]}]}",
        // The validation's own sentences.
        "{\"nodeAttrs\":[{\"target\":[\"*\"],\"ipPool\":[null]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"tag:nope\"],\"attr\":[\"funnel\"],\"ipPool\":[\"100.100.100.0/24\"]}]}",
        "{\"ssh\":[{\"action\":\"check\",\"src\":[\"*\"],\"dst\":[\"10.0.0.0/8\"],\"users\":[\"root\"],\"checkPeriod\":\"-1m\"},{\"action\":\"accept\",\"src\":[\"autogroup:self\"],\"dst\":[\"autogroup:member\"],\"users\":[\"\"],\"checkPeriod\":\"169h\"}]}",
        "{\"grants\":[{\"src\":[\"autogroup:self\"],\"dst\":[\"0.0.0.0/0\"],\"app\":{\"https://x\":[]}}]}",
        "{\"tagOwners\":{\"tag:a\":[\"group:nope\",\"tag:b\",\"user:*@x\"]}}",
        "{\"autoApprovers\":{\"routes\":{\"10.0.0.1/8\":[\"tag:nope\"]}}}",
        "{\"derpMap\":{\"OmitDefaultRegions\":true,\"Regions\":{\"899\":{\"RegionID\":900,\"Nodes\":[null,{\"Name\":\"a\",\"HostName\":\"tailscale.com\"}]}}}}",
        "{\"acls\":[{\"action\":\"accept\",\"proto\":\"icmp\",\"src\":[\"*\"],\"dst\":[\"*:22\"]},{\"action\":\"accept\",\"src\":[\"tag:a\"],\"dst\":[\"autogroup:self\"]}],\"tagOwners\":{\"tag:a\":[\"a@\"]}}",
        "{\"tests\":[{\"src\":\"a@\",\"proto\":\"icmp\",\"accept\":[\"x:80-90\",\"10.0.0.0/8:22\",\"autogroup:internet:22\"]}]}",
        "{\"sshTests\":[{}, {\"src\":\"10.0.0.0/8\",\"dst\":[\"autogroup:member\",\"tag:nope\",\"nohost\"]}, {\"src\":\"a@\",\"dst\":[\"10.0.0.0/8\"]}]}",
    ];

    for (index, text) in documents.iter().enumerate() {
        compare(&format!("document {index}: {text}"), the_original(text), ours(text));
    }
}

/// `TestExplainFailedTests`, `TestExplainTestsNotRun` and `TestExplainBounds`:
/// the failed assertions at their entries, and the entries that could not run.
#[test]
fn failed_tests_and_tests_not_run_are_the_originals() {
    let failed = r#"{
  "tagOwners": {"tag:server": ["alice@"], "tag:prod": ["alice@"]},
  "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:server:22"]}],
  "ssh": [
    {"action": "accept", "src": ["alice@"], "dst": ["tag:server"], "users": ["root"]},
    {"action": "check", "src": ["bob@"], "dst": ["tag:prod"], "users": ["root"]}
  ],
  "tests": [
    {"src": "alice@", "accept": ["tag:server:22"]},
    {"src": "bob@", "accept": ["tag:server:22"], "deny": ["tag:prod:22"]},
    {"src": "alice@", "deny": ["tag:server:22", "tag:prod:22"]},
    {"src": "nobody@", "accept": ["tag:server:22"]}
  ],
  "sshTests": [
    {"src": "alice@", "dst": ["tag:server"], "check": ["root"]},
    {"src": "bob@", "dst": ["tag:prod"], "deny": ["root"]},
    {"src": "alice@", "dst": ["tag:server"], "deny": ["root"]},
    {"src": "bob@", "dst": ["tag:server"], "accept": ["root"], "check": ["root"]}
  ]
}"#;

    compare("failed tests", the_original(failed), ours(failed));

    let not_run = r#"{"acls": [{"action": "accept", "src": ["tag:nope"], "dst": ["*:*"]}], "tests": [{"src": "alice@", "accept": ["bob@:22"]}], "sshTests": [{"src": "alice@", "dst": ["bob@"], "accept": ["root"]}]}"#;

    compare("not run", the_original(not_run), ours(not_run));

    let only_failed = r#"{"acls": [], "tests": [{"src": "alice@", "accept": ["bob@:22"]}, {"src": "bob@", "accept": ["alice@:22"]}]}"#;

    compare("only failed", the_original(only_failed), ours(only_failed));

    let mut bounds = String::from(
        r#"{"acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:server:22"]}], "tagOwners": {"tag:server": ["alice@"]}, "tests": ["#,
    );

    for i in 0..105 {
        if i > 0 {
            bounds.push(',');
        }

        bounds.push_str(r#"{"src": "bob@", "accept": ["tag:server:22"]}"#);
    }

    bounds.push_str("]}");

    let explanation = ours(&bounds).expect_err("the tests fail");

    compare("bounds", the_original(&bounds), Err(explanation));
}

/// The whole of `headscale check policy` as the original prints it: for every
/// text of the corpus and the documents, its verdict on stdout, or
/// `policyInvalid` of the explanation on stderr, byte for byte.
#[test]
fn the_cli_text_is_the_originals() {
    let original = Path::new(env!("CARGO_MANIFEST_DIR")).join("../harness/bin/headscale-original");

    if !original.is_file() {
        eprintln!("skipped: {} is not here, so the CLI text cannot be compared", original.display());

        return;
    }

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/policy-report");
    let mut texts: Vec<String> = Vec::new();

    for name in ["probe1.json", "probe2.json", "probe3.json"] {
        let probes: BTreeMap<String, Json> =
            serde_json::from_slice(&std::fs::read(dir.join(name)).expect("the probes"))
                .expect("the probes as JSON");

        texts.extend(probes.values().map(|probe| probe["text"].as_str().expect("a text").to_owned()));
    }

    texts.extend([
        "   \n\t",
        "[]",
        "{\"acls\": [], \"tests\": [\"x\", \"y\", \"z\"]}",
        "{\"autoApprovers\":{\"routes\":{\"10.0.0.0/8\":[\"a@\"],\"\":[\"a@\"]}}}",
        "{\"hosts\":{\"h\":\"fe80::1%eth0\"},\"tests\":[{\"src\":\"h\",\"accept\":[\"a@:22\"]}]}",
        "{\"ssh\":[{\"action\":\"accept\",\"src\":[\"fe80::1%eth0\"],\"dst\":[\"autogroup:self\"],\"users\":[\"root\"]}]}",
        "{\"nodeAttrs\":[{\"target\":[\"tag:nope\"],\"attr\":[\"funnel\"],\"ipPool\":[\"100.100.100.0/24\"]}]}",
        "{\"ssh\":[{\"action\":\"check\",\"src\":[\"*\"],\"dst\":[\"10.0.0.0/8\"],\"users\":[\"root\"],\"checkPeriod\":\"-1m\"}]}",
        "{\"acls\": [{\"action\": \"accept\", \"src\": [\"tag:nope\"], \"dst\": [\"*::*\"]}], \"tests\": [{\"src\": \"alice@\", \"accept\": [\"bob@:22\"]}], \"sshTests\": [{\"src\": \"alice@\", \"dst\": [\"bob@\"], \"accept\": [\"root\"]}]}",
    ].map(String::from));

    let work = std::env::temp_dir().join(format!("headscale-report-cli-{}", std::process::id()));
    std::fs::create_dir_all(&work).expect("the work directory");
    let file = work.join("policy.hujson");
    let mut compared = 0;

    for text in &texts {
        // The original walks its maps in a random order; which of two refused
        // group values it names is not reproducible there.
        if text.starts_with("{\"groups\":{\"group:b\"") {
            continue;
        }

        std::fs::write(&file, text).expect("the policy file");

        let theirs = Command::new(&original)
            .args(["check", "policy"])
            .arg(&file)
            .output()
            .expect("the original to run");

        let (code, stdout, stderr) = match check_policy_text_failure(text.as_bytes()) {
            Ok(count) => (
                0,
                match count {
                    0 => String::from("Policy is valid (no tests).\n"),
                    1 => String::from("Policy is valid (1 test passed).\n"),
                    tests => format!("Policy is valid ({tests} tests passed).\n"),
                },
                String::new(),
            ),
            Err(failure) => (
                1,
                String::new(),
                format!(
                    "Error: {}\n",
                    state_rs::policy::report::policy_invalid(&explain(text.as_bytes(), Some(&failure)), false)
                ),
            ),
        };

        assert_eq!(
            theirs.status.code(),
            Some(code),
            "{text:?}: stdout {}, stderr {}",
            String::from_utf8_lossy(&theirs.stdout),
            String::from_utf8_lossy(&theirs.stderr)
        );
        assert_eq!(theirs.stdout, stdout.as_bytes(), "{text:?}");
        assert_eq!(theirs.stderr, stderr.as_bytes(), "{text:?}");
        compared += 1;
    }

    let _ = std::fs::remove_dir_all(&work);

    assert!(compared > 150, "{compared} texts compared");
}

/// The old text is refused for a NUL byte, for being empty, and for not being
/// an object, each as the original refuses it.
#[test]
fn the_text_refusals_are_placed_as_the_original_places_them() {
    // A NUL byte cannot ride in an argument: the first one is placed, as
    // `CheckPolicyText` places it, and the policy is refused before its tests.
    let nul = "{\"acls\": [], \"tests\": [{\"src\": \"a@\"}]}\u{0}";
    let refusal = ours(nul).expect_err("a NUL byte is refused");

    assert_eq!(
        refusal.errors,
        vec![state_rs::policy::report::PolicyError {
            message: String::from(
                "the text has a NUL byte, which a policy cannot hold; remove it"
            ),
            line: 1,
            column: 39,
        }]
    );
    // The text does not parse, so no test of it is counted.
    assert_eq!(refusal.tests_not_run, 0);

    for text in [
        "   \n\t",
        "null",
        "5",
        "\u{feff}{}",
        "\n\u{feff}{}",
        "{\"acls\": []} x",
            ] {
        compare(&format!("text {text:?}"), the_original(text), ours(text));
    }
}
