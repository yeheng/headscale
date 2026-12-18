//! The SSH policy: what the server tells a node about incoming SSH
//! connections.
//!
//! `tailcfg.SSHPolicy` (`tailcfg/tailcfg.go:2675-2693`),
//! `tailcfg.SSHRule` (`tailcfg/tailcfg.go:2695-2736`),
//! `tailcfg.SSHPrincipal` (`tailcfg/tailcfg.go:2738-2757`),
//! `tailcfg.SSHAction` (`tailcfg/tailcfg.go:2759-2822`) and
//! `tailcfg.SSHRecorderFailureAction` (`tailcfg/tailcfg.go:2824-2844`).
//!
//! The policy must always be present in a map response: an absent policy
//! means "keep the rules the client already has", not "no rules"
//! (`hscontrol/policy/v2/filter.go:500-502`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ids::StableNodeID;
use crate::serde_util::{is_false, is_none_or_empty};

/// `tailcfg.SSHPolicy`: the rules for incoming SSH connections.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SSHPolicy {
    /// The rules, in the order they are tried.
    ///
    /// Go gives this field the tag `rules` and no `omitempty`, so it is
    /// always written: `null` for a nil list, `[]` for an empty one.
    #[serde(rename = "rules")]
    pub rules: Option<Vec<SSHRule>>,
}

/// `tailcfg.SSHRule`: a match and an action for an incoming SSH connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SSHRule {
    /// When the rule stops matching.
    #[serde(rename = "ruleExpires", skip_serializing_if = "Option::is_none")]
    pub rule_expires: Option<String>,
    /// Who the rule matches.
    #[serde(rename = "principals")]
    pub principals: Option<Vec<SSHPrincipal>>,
    /// The SSH users the rule matches, and the local user they become.
    #[serde(rename = "sshUsers")]
    pub ssh_users: Option<BTreeMap<String, String>>,
    /// What happens when the rule matches.
    #[serde(rename = "action")]
    pub action: Option<SSHAction>,
    /// The environment variables the rule allows.
    #[serde(rename = "acceptEnv", skip_serializing_if = "is_none_or_empty")]
    pub accept_env: Option<Vec<String>>,
}

/// `tailcfg.SSHPrincipal`: a node or a user the rule matches.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SSHPrincipal {
    /// The node the rule matches.
    #[serde(rename = "node", skip_serializing_if = "StableNodeID::is_zero")]
    pub node: StableNodeID,
    /// The address of the node the rule matches.
    #[serde(rename = "nodeIP", skip_serializing_if = "String::is_empty")]
    pub node_ip: String,
    /// The login of the user the rule matches.
    #[serde(rename = "userLogin", skip_serializing_if = "String::is_empty")]
    pub user_login: String,
    /// Whether the rule matches any connection.
    #[serde(rename = "any", skip_serializing_if = "is_false")]
    pub any: bool,
    /// A field Go keeps but does nothing with.
    #[serde(rename = "pubKeys", skip_serializing_if = "is_none_or_empty")]
    pub unused_pub_keys: Option<Vec<String>>,
}

/// `tailcfg.SSHAction`: what happens to a matching SSH connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SSHAction {
    /// The message shown before the action happens.
    #[serde(rename = "message", skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// Whether the connection is rejected.
    #[serde(rename = "reject", skip_serializing_if = "is_false")]
    pub reject: bool,
    /// Whether the connection is accepted without a prompt.
    #[serde(rename = "accept", skip_serializing_if = "is_false")]
    pub accept: bool,
    /// How long the session may last, in nanoseconds.
    #[serde(rename = "sessionDuration", skip_serializing_if = "Option::is_none")]
    pub session_duration: Option<i64>,
    /// Whether the connection may forward the SSH agent.
    #[serde(rename = "allowAgentForwarding", skip_serializing_if = "is_false")]
    pub allow_agent_forwarding: bool,
    /// A URL that serves the verdict of the connection.
    #[serde(rename = "holdAndDelegate", skip_serializing_if = "String::is_empty")]
    pub hold_and_delegate: String,
    /// Whether the connection may forward local ports.
    #[serde(rename = "allowLocalPortForwarding", skip_serializing_if = "is_false")]
    pub allow_local_port_forwarding: bool,
    /// Whether the connection may forward remote ports.
    #[serde(rename = "allowRemotePortForwarding", skip_serializing_if = "is_false")]
    pub allow_remote_port_forwarding: bool,
    /// Where the session is recorded.
    #[serde(rename = "recorders", skip_serializing_if = "is_none_or_empty")]
    pub recorders: Option<Vec<String>>,
    /// What to do when the recording fails.
    #[serde(rename = "onRecordingFailure", skip_serializing_if = "Option::is_none")]
    pub on_recording_failure: Option<SSHRecorderFailureAction>,
}

/// `tailcfg.SSHRecorderFailureAction`: what to do when a recording fails.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SSHRecorderFailureAction {
    /// The message shown when the session is rejected.
    #[serde(
        rename = "RejectSessionWithMessage",
        skip_serializing_if = "String::is_empty"
    )]
    pub reject_session_with_message: String,
    /// The message shown when the session is ended.
    #[serde(
        rename = "TerminateSessionWithMessage",
        skip_serializing_if = "String::is_empty"
    )]
    pub terminate_session_with_message: String,
    /// The URL to notify when the recording fails.
    #[serde(rename = "NotifyURL", skip_serializing_if = "String::is_empty")]
    pub notify_url: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_policy_writes_an_empty_rule_list() {
        // headscale sends {"rules":[]} when it has no SSH policy, and a
        // missing policy would keep the client's old rules.
        assert_eq!(
            serde_json::to_string(&SSHPolicy {
                rules: Some(Vec::new())
            })
            .unwrap(),
            r#"{"rules":[]}"#
        );
    }

    #[test]
    fn a_rule_keeps_go_s_field_order() {
        let rule = SSHRule {
            principals: Some(vec![SSHPrincipal {
                node_ip: "100.64.0.1".to_owned(),
                ..Default::default()
            }]),
            ssh_users: Some(BTreeMap::from([
                ("*".to_owned(), "=".to_owned()),
                ("root".to_owned(), "root".to_owned()),
            ])),
            action: Some(SSHAction {
                accept: true,
                allow_agent_forwarding: true,
                allow_local_port_forwarding: true,
                allow_remote_port_forwarding: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&rule).unwrap(),
            concat!(
                r#"{"principals":[{"nodeIP":"100.64.0.1"}],"#,
                r#""sshUsers":{"*":"=","root":"root"},"#,
                r#""action":{"accept":true,"allowAgentForwarding":true,"#,
                r#""allowLocalPortForwarding":true,"allowRemotePortForwarding":true}}"#
            )
        );
    }

    #[test]
    fn the_principal_drops_what_go_drops() {
        assert_eq!(
            serde_json::to_string(&SSHPrincipal::default()).unwrap(),
            "{}"
        );
    }

    #[test]
    fn an_action_keeps_go_s_field_order() {
        let action = SSHAction {
            message: "hello".to_owned(),
            reject: false,
            accept: true,
            session_duration: Some(1_000_000_000),
            allow_agent_forwarding: true,
            hold_and_delegate: "https://control/hold".to_owned(),
            allow_local_port_forwarding: true,
            allow_remote_port_forwarding: false,
            recorders: Some(vec!["100.64.0.1:1234".to_owned()]),
            on_recording_failure: Some(SSHRecorderFailureAction {
                reject_session_with_message: "no recording".to_owned(),
                terminate_session_with_message: String::new(),
                notify_url: "https://control/notify".to_owned(),
            }),
        };
        assert_eq!(
            serde_json::to_string(&action).unwrap(),
            concat!(
                r#"{"message":"hello","accept":true,"sessionDuration":1000000000,"#,
                r#""allowAgentForwarding":true,"holdAndDelegate":"https://control/hold","#,
                r#""allowLocalPortForwarding":true,"recorders":["100.64.0.1:1234"],"#,
                r#""onRecordingFailure":{"RejectSessionWithMessage":"no recording","#,
                r#""NotifyURL":"https://control/notify"}}"#
            )
        );
    }

    #[test]
    fn the_recorder_failure_action_drops_what_go_drops() {
        assert_eq!(
            serde_json::to_string(&SSHRecorderFailureAction::default()).unwrap(),
            "{}"
        );
    }
}
