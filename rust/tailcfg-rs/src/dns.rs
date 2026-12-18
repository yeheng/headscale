//! The DNS configuration of a node.
//!
//! `tailcfg.DNSConfig` (`tailcfg/tailcfg.go:1790-1857`),
//! `tailcfg.DNSRecord` (`tailcfg/tailcfg.go:1859-1875`) and
//! `dnstype.Resolver` (`tailscale.com/types/dnstype`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::serde_util::{is_false, is_none_or_empty, is_none_or_empty_map};

/// `tailcfg.DNSConfig`: the DNS settings of a node.
///
/// A `nil` DNS configuration means "no change"; headscale always sends one,
/// which serialises to `{}` when it has nothing to say.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DNSConfig {
    /// The resolvers to use, in order of preference.
    #[serde(rename = "Resolvers", skip_serializing_if = "is_none_or_empty")]
    pub resolvers: Option<Vec<Resolver>>,
    /// The resolvers to use per name suffix.
    #[serde(rename = "Routes", skip_serializing_if = "is_none_or_empty_map")]
    pub routes: Option<BTreeMap<String, Option<Vec<Resolver>>>>,
    /// The resolvers to use when the split DNS configuration is not usable.
    #[serde(rename = "FallbackResolvers", skip_serializing_if = "is_none_or_empty")]
    pub fallback_resolvers: Option<Vec<Resolver>>,
    /// The search domains.
    #[serde(rename = "Domains", skip_serializing_if = "is_none_or_empty")]
    pub domains: Option<Vec<String>>,
    /// Whether MagicDNS is on.
    #[serde(rename = "Proxied", skip_serializing_if = "is_false")]
    pub proxied: bool,
    /// The global nameservers. Deprecated in Go, kept for old clients.
    #[serde(rename = "Nameservers", skip_serializing_if = "is_none_or_empty")]
    pub nameservers: Option<Vec<String>>,
    /// The names the control server helps with TLS certificates.
    #[serde(rename = "CertDomains", skip_serializing_if = "is_none_or_empty")]
    pub cert_domains: Option<Vec<String>>,
    /// The extra records to add to the MagicDNS configuration.
    #[serde(rename = "ExtraRecords", skip_serializing_if = "is_none_or_empty")]
    pub extra_records: Option<Vec<DNSRecord>>,
    /// The suffixes an exit node DNS proxy must not answer.
    #[serde(
        rename = "ExitNodeFilteredSet",
        skip_serializing_if = "is_none_or_empty"
    )]
    pub exit_node_filtered_set: Option<Vec<String>>,
    /// An internal field of Tailscale's own, not used by headscale.
    #[serde(
        rename = "TempCorpIssue13969",
        skip_serializing_if = "String::is_empty"
    )]
    pub temp_corp_issue_13969: String,
}

/// `tailcfg.DNSRecord`: an extra DNS record for MagicDNS.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DNSRecord {
    /// The name of the record. The trailing dot is optional.
    #[serde(rename = "Name")]
    pub name: String,
    /// The type of the record. Empty means A or AAAA.
    #[serde(rename = "Type", skip_serializing_if = "String::is_empty")]
    pub record_type: String,
    /// The value of the record.
    #[serde(rename = "Value")]
    pub value: String,
}

/// `dnstype.Resolver`: one DNS resolver.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Resolver {
    /// The address of the resolver.
    #[serde(rename = "Addr", skip_serializing_if = "String::is_empty")]
    pub addr: String,
    /// The addresses to resolve the resolver's host name to.
    #[serde(
        rename = "BootstrapResolution",
        skip_serializing_if = "is_none_or_empty"
    )]
    pub bootstrap_resolution: Option<Vec<String>>,
    /// Whether the resolver is used when an exit node is in use.
    #[serde(rename = "UseWithExitNode", skip_serializing_if = "is_false")]
    pub use_with_exit_node: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_dns_config_is_an_empty_object() {
        assert_eq!(serde_json::to_string(&DNSConfig::default()).unwrap(), "{}");
    }

    #[test]
    fn dns_config_keeps_go_s_field_order() {
        let config = DNSConfig {
            resolvers: Some(vec![Resolver {
                addr: "100.100.100.100".to_owned(),
                ..Default::default()
            }]),
            domains: Some(vec!["tailnet.internal".to_owned()]),
            proxied: true,
            cert_domains: Some(vec!["example.com".to_owned()]),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&config).unwrap(),
            concat!(
                r#"{"Resolvers":[{"Addr":"100.100.100.100"}],"#,
                r#""Domains":["tailnet.internal"],"Proxied":true,"#,
                r#""CertDomains":["example.com"]}"#
            )
        );
    }

    #[test]
    fn dns_record_always_writes_the_name_and_the_value() {
        let record = DNSRecord {
            name: "foo.example.com".to_owned(),
            record_type: "A".to_owned(),
            value: "1.2.3.4".to_owned(),
        };
        assert_eq!(
            serde_json::to_string(&record).unwrap(),
            r#"{"Name":"foo.example.com","Type":"A","Value":"1.2.3.4"}"#
        );
    }

    #[test]
    fn resolver_keeps_go_s_field_order() {
        let resolver = Resolver {
            addr: "https://resolver.com/path".to_owned(),
            bootstrap_resolution: Some(vec!["1.2.3.4".to_owned()]),
            use_with_exit_node: true,
        };
        assert_eq!(
            serde_json::to_string(&resolver).unwrap(),
            concat!(
                r#"{"Addr":"https://resolver.com/path","#,
                r#""BootstrapResolution":["1.2.3.4"],"UseWithExitNode":true}"#
            )
        );
        assert_eq!(serde_json::to_string(&Resolver::default()).unwrap(), "{}");
    }
}
