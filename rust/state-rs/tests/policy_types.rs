//! The policy types, decoded here and by the original, on the captured policies.
//!
//! `hscontrol/policy/v2/testdata/acl_results/` is 231 policies an operator wrote
//! and the hosted control plane accepted (`rust/research/policy-oracle.md`); the
//! 402 MB are the specification of the engine, and the ACL family is the first
//! table of it. `rust/harness/goread/cmd/huscan -policy` decodes each capture's
//! `input.full_policy` with the original's own types and prints a canonical
//! dump; this test decodes the same text with `state_rs::policy::types` and
//! prints the same dump. The dumps are compared as bytes.
//!
//! What that proves is the decode, not the compile: every alias, port range,
//! owner and prefix of 231 real policies is the one the original holds, in the
//! order it holds it. The compile is held separately by `tests/policy_filter.rs`
//! against the original's own `huscan -filter` output on the ACL and grant
//! captures.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use state_rs::policy::types::{
    self, Alias, AliasWithPorts, Owner, Policy, PolicyTest, SshAction, SshCheckPeriod,
    SshPolicyTest,
};

/// The variable that names a `huscan` binary to use instead of building one.
const HUSCAN_BIN: &str = "HEADSCALE_TEST_HUSCAN";

/// The captures of the ACL family.
fn corpus() -> Option<Vec<PathBuf>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("hscontrol/policy/v2/testdata/acl_results");

    if !dir.is_dir() {
        eprintln!(
            "skipped: {} is not here, so the captured policies cannot be decoded",
            dir.display()
        );

        return None;
    }

    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("the captures to be listed")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "hujson")
        })
        .collect();
    files.sort();

    assert!(!files.is_empty(), "{} holds no capture", dir.display());

    Some(files)
}

/// The `huscan` of the harness: the one an environment names, or one built from
/// `rust/harness/goread` once per test binary.
fn huscan_binary() -> &'static Path {
    static HUSCAN: OnceLock<PathBuf> = OnceLock::new();

    HUSCAN.get_or_init(|| {
        if let Some(named) = std::env::var_os(HUSCAN_BIN) {
            let named = PathBuf::from(named);
            assert!(
                named.is_file(),
                "{HUSCAN_BIN} names {}, which is not a file",
                named.display()
            );

            return named;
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
                panic!(
                    "running go build in {}: {error}; set {HUSCAN_BIN} to a huscan binary",
                    source.display()
                )
            });

        assert!(
            output.status.success(),
            "go build of {}: {}",
            source.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );

        binary
    })
}

/// The original's dumps, one per file, in the order the files were named.
fn the_original(files: &[PathBuf]) -> Vec<String> {
    let output = Command::new(huscan_binary())
        .arg("-policy")
        .args(files)
        .output()
        .expect("huscan to run");

    assert!(
        output.status.success(),
        "huscan -policy: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );

    let stdout = String::from_utf8(output.stdout).expect("huscan to print UTF-8");

    // A marker line starts each dump; a dump is every line after it, with the
    // newline that ended each line, so every dump ends with one.
    let mut dumps: Vec<String> = Vec::new();

    for line in stdout.lines() {
        if line.starts_with("--- ") {
            dumps.push(String::new());

            continue;
        }

        if let Some(dump) = dumps.last_mut() {
            dump.push_str(line);
            dump.push('\n');
        }
    }

    assert_eq!(
        dumps.len(),
        files.len(),
        "one dump per file: {}",
        stdout.chars().take(200).collect::<String>()
    );

    dumps
}

/// The policy of a capture: `input.full_policy`, a string in some captures and a
/// JSON value in others.
fn policy_text(capture: &[u8]) -> Result<Vec<u8>, String> {
    let standard = state_rs::policy::hujson::standardize(capture)
        .map_err(|error| format!("capture: {error}"))?;
    let json: serde_json::Value =
        serde_json::from_slice(&standard).map_err(|error| format!("capture: {error}"))?;

    match &json["input"]["full_policy"] {
        serde_json::Value::String(text) => Ok(text.clone().into_bytes()),
        serde_json::Value::Null => Err(String::from("capture holds no input.full_policy")),
        value => serde_json::to_vec(value).map_err(|error| format!("capture: {error}")),
    }
}

/// The canonical dump, as `huscan -policy` prints it.
fn dump(policy: &Policy) -> String {
    let mut out = String::new();

    let mut groups: Vec<String> = policy
        .groups
        .iter()
        .map(|(group, members)| {
            format!(
                "{group}|{}",
                members
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )
        })
        .collect();
    section(&mut out, "groups", &mut groups);

    let mut hosts: Vec<String> = policy
        .hosts
        .iter()
        .map(|(host, prefix)| format!("{host}|{prefix}"))
        .collect();
    section(&mut out, "hosts", &mut hosts);

    let mut owners: Vec<String> = policy
        .tag_owners
        .iter()
        .map(|(tag, owners)| format!("{tag}|{}", owner_text(owners)))
        .collect();
    section(&mut out, "tagOwners", &mut owners);

    let mut acls: Vec<String> = policy
        .acls
        .iter()
        .map(|acl| {
            format!(
                "{}|{}|{}|{}",
                acl.action
                    .map(|action| action.to_string())
                    .unwrap_or_default(),
                acl.protocol,
                acl.sources
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                acl.destinations
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
        })
        .collect();
    section(&mut out, "acls", &mut acls);

    let mut routes: Vec<String> = policy
        .auto_approvers
        .routes
        .iter()
        .map(|(route, owners)| {
            format!(
                "{}|{}",
                route.map_or_else(|| String::from("invalid Prefix"), |p| p.to_text()),
                owner_text(owners)
            )
        })
        .collect();
    section(&mut out, "autoApprovers.routes", &mut routes);

    // The original always prints one line here, empty when the policy has no
    // exit-node approvers, so the count is 1 either way.
    let mut exit_node = vec![owner_text(&policy.auto_approvers.exit_node)];
    section(&mut out, "autoApprovers.exitNode", &mut exit_node);

    out
}

fn section(out: &mut String, name: &str, entries: &mut Vec<String>) {
    use std::fmt::Write;

    entries.sort();

    let _ = writeln!(out, "{name} {}", entries.len());

    for entry in entries {
        out.push_str(entry);
        out.push('\n');
    }
}

fn owner_text(owners: &[Owner]) -> String {
    owners
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn the_captured_policies_decode_to_what_the_original_decodes() {
    let Some(files) = corpus() else {
        return;
    };

    let answers = the_original(&files);
    let mut agreed = 0;
    let mut decoded = 0;
    let mut refused = 0;

    for (path, answer) in files.iter().zip(&answers) {
        let capture = std::fs::read(path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        let text =
            policy_text(&capture).unwrap_or_else(|error| panic!("{}: {error}", path.display()));

        let ours = types::decode(&text);
        let theirs = answer.strip_prefix("err ");

        match (ours, theirs) {
            (Ok(policy), None) => {
                assert_eq!(
                    dump(&policy),
                    *answer,
                    "{} decodes differently from the original",
                    path.display()
                );
                decoded += 1;
                agreed += 1;
            }
            (Err(_), Some(_)) => {
                refused += 1;
                agreed += 1;
            }
            (Ok(_), Some(error)) => panic!(
                "{} decodes here, the original refuses it: {error}",
                path.display()
            ),
            (Err(error), None) => panic!(
                "{} is refused here, the original decodes it: {error}",
                path.display()
            ),
        }
    }

    eprintln!(
        "{agreed} of {} captures decode the same way, {decoded} of them decoded and {refused} \
         refused",
        files.len()
    );
    assert_eq!(agreed, files.len());
}

#[test]
fn a_policy_member_that_is_not_one_is_refused() {
    let policy = br#"{"acls": [], "nonsense": 1}"#;
    let error = types::decode(policy).expect_err("an unknown member");

    assert_eq!(error.path(), "policy");
    assert!(error.message().contains("unknown field"), "{error}");

    // `grants` decode through the same member table.
    let policy = br#"{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["tcp:22"]}]}"#;
    let decoded = types::decode(policy).expect("grants decode");
    assert_eq!(decoded.grants.len(), 1);
    assert!(decoded.has_grants);

    // `tests` and `sshTests` decode now: their fields, the original's
    // null-to-zero spellings and its trim rules.
    let decoded = types::decode(
        br#"{
            "tests": [
                {"src": " odin@example.com ", "proto": "TCP", "accept": ["tag:server:22 ", null], "deny": null},
                null,
                {}
            ],
            "sshTests": [
                {"src": " odin@example.com ", "dst": [" tag:server ", "10.0.0.1", null], "accept": [" root ", null], "deny": null, "check": ["localpart:*@example.com"]},
                null,
                {"src": "   "}
            ]
        }"#,
    )
    .expect("tests and sshTests decode");

    assert_eq!(decoded.tests.len(), 3);
    assert_eq!(decoded.tests[0].src, " odin@example.com ");
    assert_eq!(decoded.tests[0].proto.as_str(), "tcp");
    assert_eq!(decoded.tests[0].accept, vec!["tag:server:22 ", ""]);
    assert_eq!(decoded.tests[0].deny, Vec::<String>::new());
    assert_eq!(decoded.tests[1], PolicyTest::default());
    assert_eq!(decoded.tests[2], PolicyTest::default());

    assert_eq!(decoded.ssh_tests.len(), 3);
    let ssh = &decoded.ssh_tests[0];
    assert_eq!(
        ssh.src,
        Some(Alias::parse("odin@example.com").expect("the alias"))
    );
    assert_eq!(
        ssh.dst,
        vec![
            Alias::parse("tag:server").expect("the alias"),
            Alias::parse("10.0.0.1").expect("the alias"),
            Alias::parse("").expect("the empty host alias"),
        ]
    );
    assert_eq!(ssh.accept, vec!["root", ""]);
    assert_eq!(ssh.deny, Vec::<String>::new());
    assert_eq!(ssh.check, vec!["localpart:*@example.com"]);
    assert_eq!(decoded.ssh_tests[1], SshPolicyTest::default());
    assert_eq!(decoded.ssh_tests[2], SshPolicyTest::default());

    // `null` and `[]` carry nothing and are accepted.
    for field in ["tests", "sshTests"] {
        types::decode(format!(r#"{{"{field}": null}}"#).as_bytes())
            .expect("null tests field decodes");
        types::decode(format!(r#"{{"{field}": []}}"#).as_bytes())
            .expect("empty tests field decodes");
    }

    // The test blocks keep their own field rules: a bad or non-string
    // protocol is refused, a `tests` source keeps its spaces, an `sshTests`
    // source that is not an alias is refused, and neither block accepts an
    // unknown member.
    let decoded = types::decode(
        br#"{"tests":[{"src":"*","accept":["*:*"],"proto":6},{"src":"*","accept":["*:*"],"proto":17}]}"#,
    )
    .expect("a numeric protocol decodes");
    assert_eq!(decoded.tests[0].proto.as_str(), "tcp");
    assert_eq!(decoded.tests[1].proto.as_str(), "udp");
    assert!(types::decode(br#"{"tests":[{"src":"*","accept":["*:*"],"proto":999}]}"#).is_err());
    assert!(types::decode(br#"{"tests":[{"src":"*","accept":["*:*"],"proto":"bogus"}]}"#).is_err());
    assert!(types::decode(br#"{"tests":[{"src":"*","accept":["*:*"],"proto":null}]}"#).is_err());
    let error = types::decode(br#"{"sshTests":[{"src":"foo:bar"}]}"#)
        .expect_err("an invalid alias is refused");
    assert_eq!(error.path(), "sshTests[0].src");
    assert!(error.message().contains("invalid alias format"), "{error}");
    let error = types::decode(br#"{"tests":[{"src":"*","accept":["*:*"],"nonsense":1}]}"#)
        .expect_err("an unknown member is refused");
    assert!(error.message().contains("unknown field"), "{error}");
    let error = types::decode(br#"{"sshTests":[{"src":"*","nonsense":1}]}"#)
        .expect_err("an unknown member is refused");
    assert!(error.message().contains("unknown field"), "{error}");
}

#[test]
fn every_alias_form_is_read_the_way_the_original_reads_it() {
    // The forms the captures hold, and the refusals around them.
    let aliases = [
        ("*", Alias::Wildcard),
        (
            "autogroup:member",
            Alias::parse("autogroup:member").unwrap(),
        ),
        ("group:admins", Alias::parse("group:admins").unwrap()),
        ("tag:exit", Alias::parse("tag:exit").unwrap()),
        (
            "odin@example.com",
            Alias::parse("odin@example.com").unwrap(),
        ),
        ("10.0.0.0/8", Alias::parse("10.0.0.0/8").unwrap()),
        ("100.64.0.1", Alias::parse("100.64.0.1").unwrap()),
    ];

    for (text, expected) in aliases {
        assert_eq!(Alias::parse(text).expect(text), expected, "{text}");
    }

    // A bare address is a prefix of its whole width, not a host.
    let address = Alias::parse("100.64.0.1").expect("an address");
    assert_eq!(address.to_string(), "100.64.0.1/32");

    // A source asks no more than the form: `tag:` with no letter is a tag.
    assert_eq!(
        Alias::parse("tag:")
            .expect("a tag-shaped source")
            .to_string(),
        "tag:"
    );

    // A destination asks the alias to validate itself, and a tag without a
    // letter is refused there.
    assert!(
        AliasWithPorts::parse("tag::22").is_err(),
        "tag: has no letter"
    );
    // A destination always names its ports.
    assert!(AliasWithPorts::parse("group:admins").is_err(), "no ports");

    // The bracketed IPv6 forms of a destination.
    assert_eq!(
        AliasWithPorts::parse("[fd7a::1]:80")
            .expect("a bracketed address")
            .to_string(),
        "fd7a::1/128:80"
    );
    assert_eq!(
        AliasWithPorts::parse("[fd7a::1]/128:80,443-445")
            .expect("a bracketed prefix")
            .to_string(),
        "fd7a::1/128:80,443-445"
    );
    assert!(
        AliasWithPorts::parse("[10.0.0.1]:80").is_err(),
        "brackets are only for IPv6"
    );
}

#[test]
fn a_prefix_is_read_as_netip_reads_it() {
    for (text, printed) in [
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("10.0.0.1/8", "10.0.0.1/8"),
        ("100.64.0.1", "100.64.0.1/32"),
        ("::/0", "::/0"),
        ("fd7a::/64", "fd7a::/64"),
        ("::ffff:1.2.3.4", "::ffff:1.2.3.4/128"),
    ] {
        let prefix = types::parse_prefix(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(prefix.to_text(), printed, "{text}");
    }

    for refused in [
        "",
        "10.0.0.1/33",
        "10.0.0.1/-1",
        "010.0.0.1/8",
        "fd7a::/129",
    ] {
        assert!(types::parse_prefix(refused).is_err(), "{refused}");
    }
}

#[test]
fn empty_and_null_policies_are_the_zero_policy() {
    assert_eq!(types::decode(b"").expect("empty text"), Policy::default());
    assert_eq!(
        types::decode(b"null").expect("null policy"),
        Policy::default()
    );

    let policy = types::decode(
        br#"{
            "groups": null,
            "hosts": null,
            "tagOwners": null,
            "acls": null,
            "grants": null,
            "nodeAttrs": null,
            "autoApprovers": null,
            "ssh": null,
            "randomizeClientPort": null,
            "derpMap": null
        }"#,
    )
    .expect("null sections");

    assert_eq!(policy, Policy::default());
    assert!(!policy.has_acls);
    assert!(!policy.has_grants);

    // An explicit empty list is present, unlike `null` or an absent member.
    let policy = types::decode(br#"{"acls": [], "grants": []}"#).expect("empty lists");
    assert!(policy.has_acls);
    assert!(policy.has_grants);
}

#[test]
fn the_new_fields_decode_with_the_originals_null_and_trim_rules() {
    let policy = types::decode(
        br#"{
            "grants": [{"src": null, "dst": null, "ip": null, "app": null, "via": null}],
            "nodeAttrs": [{"target": null, "attr": null, "ipPool": null}],
            "ssh": [{
                "action": " accept ",
                "src": null,
                "dst": null,
                "users": [" root ", " localpart:*@Example.com "],
                "checkPeriod": "1.5h",
                "acceptEnv": null
            }],
            "randomizeClientPort": null
        }"#,
    )
    .expect("the new fields decode");

    assert_eq!(policy.grants.len(), 1);
    assert_eq!(policy.grants[0].sources.len(), 0);
    assert_eq!(policy.grants[0].destinations.len(), 0);
    assert_eq!(policy.grants[0].internet_protocols.len(), 0);
    assert!(policy.grants[0].app.is_none());
    assert_eq!(policy.grants[0].via.len(), 0);

    assert_eq!(policy.node_attrs.len(), 1);
    assert_eq!(policy.node_attrs[0].targets.len(), 0);
    assert_eq!(policy.node_attrs[0].attrs.len(), 0);
    assert_eq!(policy.node_attrs[0].ip_pool.len(), 0);

    assert_eq!(policy.ssh.len(), 1);
    assert_eq!(policy.ssh[0].action, SshAction::Accept);
    assert_eq!(policy.ssh[0].sources.len(), 0);
    assert_eq!(policy.ssh[0].destinations.len(), 0);
    assert_eq!(
        policy.ssh[0].users,
        vec![
            String::from("root"),
            String::from("localpart:*@Example.com")
        ]
    );
    assert_eq!(
        policy.ssh[0].check_period,
        Some(SshCheckPeriod::Duration(5_400_000_000_000))
    );
    assert_eq!(policy.ssh[0].accept_env.len(), 0);
    assert!(!policy.randomize_client_port);

    // A JSON null action is refused; checkPeriod is not trimmed; checkPeriod
    // null is absent.
    assert!(types::decode(br#"{"ssh": [{"action": null}]}"#).is_err());
    assert!(types::decode(br#"{"ssh": [{"checkPeriod": " always "}]}"#).is_err());
    let policy = types::decode(br#"{"ssh": [{"checkPeriod": null}]}"#).expect("null checkPeriod");
    assert_eq!(policy.ssh[0].check_period, None);

    // `ipPool`: null and "" are the invalid zero prefix; a bare address is
    // refused (a prefix must carry its width).
    let policy = types::decode(
        br#"{"nodeAttrs": [{"target": ["*"], "attr": ["x"], "ipPool": [null, "", "100.64.0.0/16"]}]}"#,
    )
    .expect("ipPool");
    assert_eq!(policy.node_attrs[0].ip_pool.len(), 3);
    assert_eq!(policy.node_attrs[0].ip_pool[0], None);
    assert_eq!(policy.node_attrs[0].ip_pool[1], None);
    assert_eq!(
        policy.node_attrs[0].ip_pool[2].map(types::Prefix::to_text),
        Some(String::from("100.64.0.0/16"))
    );
    assert!(types::decode(br#"{"nodeAttrs": [{"ipPool": ["100.64.0.1"]}]}"#).is_err());

    // Strict scalar fields: booleans, integers and protocol-port entries.
    assert!(types::decode(br#"{"randomizeClientPort": "true"}"#).is_err());
    assert!(types::decode(br#"{"grants": [{"ip": [1]}]}"#).is_err());
    assert!(types::decode(br#"{"grants": [{"ip": ["TCP:22"]}]}"#).is_err());
    assert_eq!(
        types::decode(br#"{"grants": [{"ip": ["*"]}]}"#)
            .expect("wildcard ip")
            .grants[0]
            .internet_protocols[0]
            .ports,
        vec![types::PortRange::ANY]
    );
}

/// `Grant.App` is Go's `tailcfg.PeerCapMap`: `null` is the nil map and `{}` a
/// non-nil empty one, a `null` value is a present key with a nil slice and `[]`
/// one with an empty slice, and each element keeps the raw JSON text. Go's
/// `tailcfg.RawMessage` keeps the source bytes; this decoder re-serializes the
/// parsed value compactly, which is the same bytes for the captured corpus's
/// compact policies.
#[test]
fn grant_app_keeps_nil_versus_present_and_raw_values() {
    let policy = types::decode(br#"{"grants": [{"app": null}, {"app": {}}]}"#)
        .expect("null and empty app maps");
    assert!(policy.grants[0].app.is_none());
    assert_eq!(policy.grants[1].app, Some(types::PeerCapMap::new()));

    let policy = types::decode(
        br#"{"grants": [{"app": {
            "example.com/cap/x": null,
            "example.com/cap/y": [],
            "example.com/cap/z": [{"a": [1, "two", null], "b": 2}]
        }}]}"#,
    )
    .expect("capability values");
    let app = policy.grants[0]
        .app
        .as_ref()
        .expect("the app map is present");

    assert_eq!(app.get("example.com/cap/x"), Some(&None));
    assert_eq!(app.get("example.com/cap/y"), Some(&Some(Vec::new())));
    assert_eq!(
        app.get("example.com/cap/z"),
        Some(&Some(vec![String::from(r#"{"a": [1, "two", null], "b": 2}"#)]))
    );

    // The map must be an object and each present value an array.
    for refused in [
        br#"{"grants": [{"app": []}]}"#.as_slice(),
        br#"{"grants": [{"app": {"example.com/cap/x": {}}}]}"#.as_slice(),
        br#"{"grants": [{"app": {"example.com/cap/x": "text"}}]}"#.as_slice(),
    ] {
        assert!(types::decode(refused).is_err(), "{refused:?}");
    }
}

#[test]
fn ssh_check_periods_follow_go_duration_parsing() {
    for (text, expected) in [
        ("always", SshCheckPeriod::Always),
        ("0", SshCheckPeriod::Duration(0)),
        ("+1s", SshCheckPeriod::Duration(1_000_000_000)),
        ("-1m", SshCheckPeriod::Duration(-60_000_000_000)),
        ("1h30m", SshCheckPeriod::Duration(5_400_000_000_000)),
        ("1.5h", SshCheckPeriod::Duration(5_400_000_000_000)),
        (".5s", SshCheckPeriod::Duration(500_000_000)),
        ("5.s", SshCheckPeriod::Duration(5_000_000_000)),
        ("1µs", SshCheckPeriod::Duration(1_000)),
        ("1μs", SshCheckPeriod::Duration(1_000)),
        ("168h", SshCheckPeriod::Duration(604_800_000_000_000)),
    ] {
        let text = format!(r#"{{"ssh": [{{"checkPeriod": "{text}"}}]}}"#);
        let policy =
            types::decode(text.as_bytes()).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(policy.ssh[0].check_period, Some(expected), "{text}");
    }

    for refused in ["", "1", "1d", ".s", "1e3s", "2562047h47m16.854775808s"] {
        let text = format!(r#"{{"ssh": [{{"checkPeriod": "{refused}"}}]}}"#);
        assert!(types::decode(text.as_bytes()).is_err(), "{refused}");
    }
}

#[test]
fn a_derp_map_decodes_its_regions_nodes_and_nulls() {
    let policy = types::decode(
        br#"{
            "derpMap": {
                "HomeParams": {"RegionScore": {"-0": null, "900": 1.5}},
                "Regions": {
                    "900": {
                        "RegionID": 900,
                        "RegionCode": "x",
                        "RegionName": "name",
                        "Latitude": 1.0,
                        "Longitude": null,
                        "Avoid": true,
                        "NoMeasureNoHome": null,
                        "Nodes": [
                            null,
                            {
                                "Name": "900a",
                                "RegionID": 900,
                                "HostName": "example.com",
                                "CertName": null,
                                "IPv4": "100.64.0.1",
                                "STUNPort": 3478,
                                "STUNOnly": false,
                                "DERPPort": 443,
                                "InsecureForTests": null,
                                "CanPort80": true
                            }
                        ]
                    },
                    "901": null
                },
                "OmitDefaultRegions": null
            }
        }"#,
    )
    .expect("derpMap");

    let derp = policy.derp_map.expect("a derp map");
    assert!(!derp.omit_default_regions);

    let home = derp.home_params.expect("home params");
    let scores = home.region_score.expect("region scores");
    assert_eq!(scores.len(), 2);
    assert_eq!(scores.get("0"), Some(&0.0));
    assert_eq!(scores.get("900"), Some(&1.5));

    let regions = derp.regions.expect("regions");
    assert_eq!(regions.len(), 2);
    assert_eq!(regions.get("901"), Some(&None));

    let region = regions
        .get("900")
        .and_then(Option::as_ref)
        .expect("region 900");
    assert_eq!(region.region_id.0, 900);
    assert_eq!(region.region_code, "x");
    assert_eq!(region.region_name, "name");
    assert_eq!(region.latitude, 1.0);
    assert_eq!(region.longitude, 0.0);
    assert!(region.avoid);
    assert!(!region.no_measure_no_home);
    assert_eq!(region.nodes.as_ref().map(Vec::len), Some(2));
    let nodes = region.nodes.as_ref().expect("nodes");
    assert_eq!(nodes[0], None);
    let node = nodes[1].as_ref().expect("node");
    assert_eq!(node.name, "900a");
    assert_eq!(node.host_name, "example.com");
    assert_eq!(node.cert_name, "");
    assert_eq!(node.ipv4, "100.64.0.1");
    assert_eq!(node.ipv6, "");
    assert_eq!(node.stun_port, 3478);
    assert!(!node.stun_only);
    assert_eq!(node.derp_port, 443);
    assert!(!node.insecure_for_tests);
    assert!(node.can_port_80);

    // Invalid DERP keys and field types are refused rather than coerced.
    assert!(types::decode(br#"{"derpMap": {"Regions": {"0900": null}}}"#).is_err());
    assert!(types::decode(br#"{"derpMap": {"Regions": {"+900": null}}}"#).is_err());
    assert!(types::decode(br#"{"derpMap": {"Regions": {"900.0": null}}}"#).is_err());
    assert!(types::decode(br#"{"derpMap": {"Regions": {"900": {"RegionID": 900.0}}}}"#).is_err());
    assert!(types::decode(br#"{"derpMap": {"Unknown": true}}"#).is_err());
}

#[test]
fn metadata_members_are_stripped_before_decoding_except_inside_app() {
    let decoded = types::decode(
        br##"{
            "#ha-meta": {"version": 1},
            "groups": {"#group-meta": "ignored", "group:all": ["odin@example.com"]},
            "hosts": {"#host-meta": {"x": 1}, "box": "100.64.0.5"},
            "tagOwners": {"#tag-meta": "ignored", "tag:web": ["odin@example.com"]},
            "acls": [
                {
                    "#description": "Allow access to web servers",
                    "action": "accept",
                    "src": ["group:all"],
                    "dst": ["tag:web:22"],
                    "#last": {"x": ["#inner"]},
                }
            ],
            "grants": [
                {
                    "#ha-meta": {"name": "web"},
                    "src": ["*"],
                    "dst": ["*"],
                    "ip": ["*"],
                    "app": {
                        "example.com/cap/web": [
                            {"#note": "kept", "domain": ["example.com"]}
                        ]
                    }
                }
            ],
            "nodeAttrs": [
                {"#ha-meta": {"name": "all"}, "target": ["tag:web"], "attr": ["randomize-client-port"]}
            ],
            "autoApprovers": {
                "#auto-meta": {"ignored": true},
                "routes": {"10.0.0.0/8": ["tag:web"]},
                "exitNode": ["odin@example.com"]
            },
            "ssh": [
                {"#ha-meta": {"name": "admins"}, "action": "accept", "src": ["odin@example.com"], "dst": ["autogroup:self"], "users": ["root"]}
            ],
            "tests": [
                {"#note": "reaches", "src": "odin@example.com", "accept": ["tag:web:22"]}
            ],
            "sshTests": [
                {"#note": "ssh", "src": "odin@example.com", "dst": ["tag:web"], "accept": ["root"]}
            ]
        }"##,
    )
    .expect("metadata members are stripped before decoding");

    assert_eq!(decoded.groups.len(), 1);
    assert_eq!(decoded.groups[0].0.as_str(), "group:all");
    assert_eq!(decoded.hosts.len(), 1);
    assert_eq!(decoded.hosts[0].0.as_str(), "box");
    assert_eq!(decoded.tag_owners.len(), 1);
    assert_eq!(decoded.tag_owners[0].0.as_str(), "tag:web");
    assert_eq!(decoded.acls.len(), 1);
    assert_eq!(decoded.acls[0].action, Some(types::Action::Accept));
    assert_eq!(decoded.node_attrs.len(), 1);
    assert_eq!(decoded.auto_approvers.routes.len(), 1);
    assert_eq!(decoded.auto_approvers.exit_node.len(), 1);
    assert_eq!(decoded.ssh.len(), 1);
    assert_eq!(decoded.tests.len(), 1);
    assert_eq!(decoded.tests[0].src, "odin@example.com");
    assert_eq!(decoded.ssh_tests.len(), 1);
    assert_eq!(
        decoded.ssh_tests[0].src,
        Some(Alias::parse("odin@example.com").expect("the alias"))
    );

    // The grant's `app` payload is opaque and left untouched: its `#note`
    // key survives, while the `#ha-meta` beside it is stripped.
    let app = decoded.grants[0].app.as_ref().expect("the app map");
    assert_eq!(app.len(), 1);
    let values = app
        .get("example.com/cap/web")
        .expect("the capability")
        .as_ref()
        .expect("a present list");
    assert_eq!(values.len(), 1);
    // As written: the original keeps the raw bytes, spaces and all.
    assert!(values[0].contains("\"#note\": \"kept\""), "{}", values[0]);
    assert!(
        values[0].contains("\"domain\": [\"example.com\"]"),
        "{}",
        values[0]
    );

    // An object holding only metadata decodes as the zero policy.
    let metadata_only = types::decode(br##"{"#ha-meta": {"version": 1}}"##).expect("metadata only");
    assert_eq!(metadata_only, types::Policy::default());

    // Stripping metadata does not accept a different unknown member.
    let error = types::decode(
        br##"{"#ha-meta": 1, "acls": [{"#note": "x", "action": "accept", "src": ["*"], "dst": ["*:80"], "protocol": "tcp"}]}"##,
    )
    .expect_err("an unknown member beside metadata is refused");
    assert!(error.message().contains("unknown field"), "{error}");
}
