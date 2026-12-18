//! In-memory node registry: the minimum a control server needs to hand a real
//! client a netmap. Nothing is persisted; a restart forgets every node.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use chrono::{DateTime, Utc};

use crate::tailcfg::{Hostinfo, parse_key, NODEKEY};

/// headscale's tailnet prefixes (`hscontrol/db/ip.go`):
/// `100.64.0.0/10` (CGNAT) and `fd7a:115c:a1e0::/48`.
pub const V4_PREFIX: &str = "100.64.0.0/10";
pub const V6_PREFIX: &str = "fd7a:115c:a1e0::/48";

#[derive(Debug, Clone)]
pub struct Node {
    pub id: u64,
    pub node_key: String,
    pub machine_key: String,
    pub disco_key: String,
    pub hostname: String,
    pub given_name: String,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub created: DateTime<Utc>,
    pub endpoints: Vec<String>,
    pub hostinfo: Option<Hostinfo>,
    pub user_id: i64,
}

impl Node {
    pub fn addresses(&self) -> Vec<String> {
        vec![
            format!("{}/32", self.ipv4),
            format!("{}/128", self.ipv6),
        ]
    }

    pub fn fqdn(&self, base_domain: &str) -> String {
        if base_domain.is_empty() {
            self.given_name.clone()
        } else {
            format!("{}.{}.", self.given_name, base_domain)
        }
    }
}

pub struct Config {
    /// The pre-auth key `tailscale up --authkey` must present.
    pub auth_key: String,
    /// `dns.base_domain`; headscale's default is `tailnet.internal`.
    pub base_domain: String,
    /// `MapResponse.Domain` = the `server_url` hostname
    /// (`hscontrol/types/config.go:1024-1031`).
    pub domain: String,
    /// Advertised DERP node host/port (no DERP server runs in the spike).
    pub derp_host: String,
    pub derp_port: u16,
    /// Keep-alive interval for the long-poll map stream.
    pub keepalive_secs: u64,
    pub user_id: i64,
    pub user_login: String,
    pub user_display: String,
}

pub struct State {
    pub cfg: Config,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    next_id: u64,
    by_node_key: HashMap<String, Node>,
    by_machine_key: HashMap<String, Vec<String>>,
}

impl State {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            inner: Mutex::new(Inner {
                next_id: 1,
                ..Default::default()
            }),
        }
    }

    /// Register (or refresh) a node from a `/machine/register` request.
    ///
    /// The machine key comes from the Noise session, never from the request
    /// body — that is the whole point of `controlbase`.
    pub fn register(
        &self,
        node_key: &str,
        machine_key: &str,
        hostname: &str,
        hostinfo: Option<Hostinfo>,
    ) -> Result<Node, String> {
        if parse_key(NODEKEY, node_key).is_none() {
            return Err(format!("invalid node key {node_key:?}"));
        }
        let mut g = self.inner.lock().unwrap();
        if let Some(existing) = g.by_node_key.get(node_key) {
            if existing.machine_key != machine_key {
                return Err("node exists with a different machine key".to_string());
            }
            let mut n = existing.clone();
            if !hostname.is_empty() {
                n.hostname = hostname.to_string();
            }
            if hostinfo.is_some() {
                n.hostinfo = hostinfo;
            }
            g.by_node_key.insert(node_key.to_string(), n.clone());
            return Ok(n);
        }

        let id = g.next_id;
        g.next_id += 1;
        let node = Node {
            id,
            node_key: node_key.to_string(),
            machine_key: machine_key.to_string(),
            disco_key: String::new(),
            hostname: hostname.to_string(),
            given_name: sanitize_hostname(hostname, id),
            // 100.64.0.1 + id, fd7a:115c:a1e0::1 + id. The spike never
            // exhausts either range.
            ipv4: Ipv4Addr::new(100, 64, ((id >> 8) & 0xff) as u8, (id & 0xff) as u8),
            ipv6: {
                let mut o = [0u16; 8];
                o[0] = 0xfd7a;
                o[1] = 0x115c;
                o[2] = 0xa1e0;
                o[7] = id as u16;
                Ipv6Addr::from(o)
            },
            created: Utc::now(),
            endpoints: Vec::new(),
            hostinfo,
            user_id: self.cfg.user_id,
        };
        g.by_node_key.insert(node_key.to_string(), node.clone());
        g.by_machine_key
            .entry(machine_key.to_string())
            .or_default()
            .push(node_key.to_string());
        Ok(node)
    }

    /// Look a node up by node key and validate the Noise session's machine key.
    /// `hscontrol/noise.go:1119-1136` (`getAndValidateNode`) — a 404 here is
    /// read by clients >= 1.106 as *removal from the tailnet*.
    pub fn get_and_validate(&self, node_key: &str, machine_key: &str) -> Option<Node> {
        let g = self.inner.lock().unwrap();
        let n = g.by_node_key.get(node_key)?;
        if n.machine_key != machine_key {
            return None;
        }
        Some(n.clone())
    }

    pub fn update_from_map_request(
        &self,
        node_key: &str,
        disco_key: &str,
        endpoints: Vec<String>,
        hostinfo: Option<Hostinfo>,
    ) -> Option<Node> {
        let mut g = self.inner.lock().unwrap();
        let n = g.by_node_key.get_mut(node_key)?;
        // Only a well-formed `discokey:<64 hex>` replaces the stored key; a
        // malformed one leaves the previous value in place.
        if parse_key(crate::tailcfg::DISCOKEY, disco_key).is_some() {
            n.disco_key = disco_key.to_string();
        }
        n.endpoints = endpoints;
        if hostinfo.is_some() {
            n.hostinfo = hostinfo;
        }
        Some(n.clone())
    }

    pub fn count(&self) -> usize {
        self.inner.lock().unwrap().by_node_key.len()
    }
}

/// A stand-in for `util/dnsname.SanitizeHostname` (`tailscale.com/util/dnsname`):
/// lowercase, keep `[a-z0-9-]`, collapse runs of `-`, trim leading/trailing
/// `-` and `.`, cap at 63 octets.
pub fn sanitize_hostname(hostname: &str, fallback_id: u64) -> String {
    let mut out = String::with_capacity(hostname.len());
    let mut last_dash = false;
    for c in hostname.chars() {
        let c = c.to_ascii_lowercase();
        let keep = c.is_ascii_alphanumeric() || c == '-';
        if !keep {
            continue;
        }
        if c == '-' {
            if last_dash || out.is_empty() {
                continue;
            }
            last_dash = true;
        } else {
            last_dash = false;
        }
        out.push(c);
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        return format!("node-{fallback_id}");
    }
    if out.len() > 63 {
        out.truncate(63);
        while out.ends_with('-') {
            out.pop();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            auth_key: "k".into(),
            base_domain: "tailnet.internal".into(),
            domain: "127.0.0.1".into(),
            derp_host: "127.0.0.1".into(),
            derp_port: 8080,
            keepalive_secs: 25,
            user_id: 1,
            user_login: "spike@example.com".into(),
            user_display: "spike".into(),
        }
    }

    #[test]
    fn registers_and_validates() {
        let st = State::new(cfg());
        let nk = crate::tailcfg::key_string(NODEKEY, &[7u8; 32]);
        let mk = crate::tailcfg::key_string(crate::tailcfg::MKEY, &[8u8; 32]);
        let n = st.register(&nk, &mk, "spike-1", None).unwrap();
        assert_eq!(n.id, 1);
        assert_eq!(n.addresses(), vec!["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]);
        assert_eq!(n.fqdn("tailnet.internal"), "spike-1.tailnet.internal.");
        assert_eq!(st.count(), 1);

        // re-register with the same machine key is idempotent
        let n2 = st.register(&nk, &mk, "spike-1", None).unwrap();
        assert_eq!(n2.id, 1);
        assert_eq!(st.count(), 1);

        // a different machine key is refused
        let other = crate::tailcfg::key_string(crate::tailcfg::MKEY, &[9u8; 32]);
        assert!(st.register(&nk, &other, "spike-1", None).is_err());
        assert!(st.get_and_validate(&nk, &other).is_none());
        assert!(st.get_and_validate(&nk, &mk).is_some());
    }

    #[test]
    fn rejects_malformed_node_key() {
        let st = State::new(cfg());
        let mk = crate::tailcfg::key_string(crate::tailcfg::MKEY, &[8u8; 32]);
        assert!(st.register("not-a-key", &mk, "h", None).is_err());
    }

    #[test]
    fn only_a_well_formed_disco_key_is_stored() {
        let st = State::new(cfg());
        let nk = crate::tailcfg::key_string(NODEKEY, &[7u8; 32]);
        let mk = crate::tailcfg::key_string(crate::tailcfg::MKEY, &[8u8; 32]);
        st.register(&nk, &mk, "spike-1", None).unwrap();

        let good = crate::tailcfg::key_string(crate::tailcfg::DISCOKEY, &[6u8; 32]);
        let n = st
            .update_from_map_request(&nk, &good, vec!["192.0.2.1:41641".into()], None)
            .unwrap();
        assert_eq!(n.disco_key, good);
        assert_eq!(n.endpoints, vec!["192.0.2.1:41641".to_string()]);

        let n = st.update_from_map_request(&nk, "nope", vec![], None).unwrap();
        assert_eq!(n.disco_key, good, "a malformed disco key must not overwrite");
    }

    #[test]
    fn hostname_sanitisation() {
        assert_eq!(sanitize_hostname("spike-1", 1), "spike-1");
        assert_eq!(sanitize_hostname("Spike_1.local", 1), "spike1local");
        assert_eq!(sanitize_hostname("--x--", 1), "x");
        assert_eq!(sanitize_hostname("", 7), "node-7");
        assert_eq!(sanitize_hostname("a b", 1), "ab");
    }
}
