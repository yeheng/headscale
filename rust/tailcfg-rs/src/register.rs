//! Registering a node: what the client sends and what the server answers.
//!
//! `tailcfg.RegisterRequest` (`tailcfg/tailcfg.go:1320-1372`),
//! `tailcfg.RegisterResponse` (`tailcfg/tailcfg.go:1374-1388`),
//! `tailcfg.RegisterResponseAuth` (`tailcfg/tailcfg.go:1306-1318`),
//! `tailcfg.Oauth2Token` (`tailcfg/tailcfg.go:2459-2483`) and
//! `tailcfg.SignatureType` (`tailcfg/tailcfg.go:1239-1304`).
//!
//! `RegisterResponse` has **no json tags at all** in Go: every field is
//! always written, and `NodeKeySignature` (a `[]byte`) is `null` when it is
//! unset.

use serde::{Deserialize, Serialize};

use crate::ids::CapabilityVersion;
use crate::keys::{NodeKey, TLKey};
use crate::node::Hostinfo;
use crate::serde_util::{Bytes, is_false, is_none_or_empty_bytes};
use crate::user::{Login, User};

/// `tailcfg.RegisterRequest`: what the client sends to
/// `POST /machine/register`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisterRequest {
    /// The client's capability version.
    #[serde(rename = "Version")]
    pub version: CapabilityVersion,
    /// The node key the client wants to register.
    #[serde(rename = "NodeKey")]
    pub node_key: NodeKey,
    /// The node key the client had before, if it is re-registering.
    #[serde(rename = "OldNodeKey")]
    pub old_node_key: NodeKey,
    /// The tailnet lock key of the client.
    #[serde(rename = "NLKey")]
    pub nl_key: TLKey,
    /// The credentials the client registers with.
    #[serde(rename = "Auth", skip_serializing_if = "Option::is_none")]
    pub auth: Option<RegisterResponseAuth>,
    /// The key expiry the client asks for.
    ///
    /// Go gives this field no tag, so it is always written; the Go zero time
    /// is `0001-01-01T00:00:00Z`.
    #[serde(rename = "Expiry")]
    pub expiry: String,
    /// The URL the client polls while it waits for a registration.
    #[serde(rename = "Followup")]
    pub followup: String,
    /// What the client says about itself.
    #[serde(rename = "Hostinfo")]
    pub hostinfo: Option<Hostinfo>,
    /// Whether the node should be deleted when it stops being active.
    #[serde(rename = "Ephemeral", skip_serializing_if = "is_false")]
    pub ephemeral: bool,
    /// The node key signature, re-signed for the new node key.
    ///
    /// Go gives this field no tag, so it is always written; it is `null` when
    /// the client has none.
    #[serde(rename = "NodeKeySignature")]
    pub node_key_signature: Option<Bytes>,
    /// The scheme the request is signed with.
    #[serde(rename = "SignatureType", skip_serializing_if = "Option::is_none")]
    pub signature_type: Option<SignatureType>,
    /// When the request was made, to keep a replay from working.
    #[serde(rename = "Timestamp", skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// The certificate of the device, for a signed request.
    #[serde(rename = "DeviceCert", skip_serializing_if = "is_none_or_empty_bytes")]
    pub device_cert: Option<Bytes>,
    /// The signature of the request.
    #[serde(rename = "Signature", skip_serializing_if = "is_none_or_empty_bytes")]
    pub signature: Option<Bytes>,
    /// The tailnet the node should join.
    #[serde(rename = "Tailnet", skip_serializing_if = "String::is_empty")]
    pub tailnet: String,
}

/// `tailcfg.RegisterResponse`: the answer to a register request.
///
/// Go gives this type no json tags at all, so every field is always written.
/// A permanent error comes back as an HTTP 200 with `Error` set, not as an
/// HTTP error (`hscontrol/noise.go:1085-1113`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisterResponse {
    /// The user the node belongs to.
    #[serde(rename = "User")]
    pub user: User,
    /// The login the node was registered with.
    #[serde(rename = "Login")]
    pub login: Login,
    /// Whether the node's key has to be replaced.
    #[serde(rename = "NodeKeyExpired")]
    pub node_key_expired: bool,
    /// Whether the node may use the tailnet.
    #[serde(rename = "MachineAuthorized")]
    pub machine_authorized: bool,
    /// The URL the user must visit to authorize the node.
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    /// The node key signature the client has to sign with its tailnet lock
    /// key. `null` when there is none.
    #[serde(rename = "NodeKeySignature")]
    pub node_key_signature: Option<Bytes>,
    /// Why the registration failed. Empty when it did not.
    #[serde(rename = "Error")]
    pub error: String,
}

/// `tailcfg.RegisterResponseAuth`: the credentials of a register request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisterResponseAuth {
    /// An OAuth 2 token, used by the Android clients before 1.66.
    #[serde(rename = "Oauth2Token", skip_serializing_if = "Option::is_none")]
    pub oauth2_token: Option<Oauth2Token>,
    /// An auth key, `hskey-auth-...`.
    #[serde(rename = "AuthKey", skip_serializing_if = "String::is_empty")]
    pub auth_key: String,
}

/// `tailcfg.Oauth2Token`: an OAuth 2 token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Oauth2Token {
    /// The token itself.
    #[serde(rename = "access_token")]
    pub access_token: String,
    /// The kind of the token.
    #[serde(rename = "token_type", skip_serializing_if = "String::is_empty")]
    pub token_type: String,
    /// The token that refreshes the access token.
    #[serde(rename = "refresh_token", skip_serializing_if = "String::is_empty")]
    pub refresh_token: String,
    /// When the access token expires.
    #[serde(rename = "expiry", skip_serializing_if = "Option::is_none")]
    pub expiry: Option<String>,
}

/// `tailcfg.SignatureType`: the scheme a register request is signed with.
///
/// Go writes it as text (`signature-v1`), not as a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureType {
    /// The request is not signed.
    None,
    /// A scheme this server does not know.
    Unknown,
    /// The first signature scheme.
    V1,
    /// The second signature scheme.
    V2,
    /// A scheme Go does not know either.
    Other(i64),
}

impl SignatureType {
    /// The text Go writes for this scheme.
    #[must_use]
    pub fn as_str(self) -> String {
        match self {
            Self::None => "signature-none".to_owned(),
            Self::Unknown => "signature-unknown".to_owned(),
            Self::V1 => "signature-v1".to_owned(),
            Self::V2 => "signature-v2".to_owned(),
            Self::Other(value) => format!("signature-unknown({value})"),
        }
    }

    /// The scheme Go names by this text.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "signature-none" => Some(Self::None),
            "signature-unknown" => Some(Self::Unknown),
            "signature-v1" => Some(Self::V1),
            "signature-v2" => Some(Self::V2),
            other => other
                .strip_prefix("signature-unknown(")?
                .strip_suffix(')')?
                .parse::<i64>()
                .ok()
                .map(Self::Other),
        }
    }
}

impl Serialize for SignatureType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_str())
    }
}

impl<'de> Deserialize<'de> for SignatureType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, Visitor};

        struct SignatureTypeVisitor;

        impl Visitor<'_> for SignatureTypeVisitor {
            type Value = SignatureType;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a signature type")
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
                SignatureType::parse(value)
                    .ok_or_else(|| E::custom(format!("unknown signature type {value:?}")))
            }
        }

        deserializer.deserialize_str(SignatureTypeVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::UserID;

    #[test]
    fn register_response_always_writes_every_field() {
        let response = RegisterResponse {
            user: User {
                id: UserID(1),
                display_name: "alice".to_owned(),
                ..Default::default()
            },
            login: Login {
                id: crate::ids::LoginID(1),
                login_name: "alice".to_owned(),
                display_name: "alice".to_owned(),
                ..Default::default()
            },
            machine_authorized: true,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            concat!(
                r#"{"User":{"ID":1,"DisplayName":"alice"},"#,
                r#""Login":{"ID":1,"Provider":"","LoginName":"alice","DisplayName":"alice"},"#,
                r#""NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"","#,
                r#""NodeKeySignature":null,"Error":""}"#
            )
        );
    }

    #[test]
    fn register_request_always_writes_the_zero_time() {
        let request = RegisterRequest::default();
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains(r#""Expiry":"""#));
        assert!(json.contains(r#""Followup":"""#));
        assert!(json.contains(r#""Hostinfo":null"#));
        assert!(json.contains(r#""NodeKeySignature":null"#));
        // Dropped.
        assert!(!json.contains("Auth"));
        assert!(!json.contains("Ephemeral"));
        assert!(!json.contains("Tailnet"));
    }

    #[test]
    fn signature_type_is_written_as_text() {
        assert_eq!(
            serde_json::to_string(&SignatureType::V1).unwrap(),
            "\"signature-v1\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureType::V2).unwrap(),
            "\"signature-v2\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureType::Other(9)).unwrap(),
            "\"signature-unknown(9)\""
        );
        assert_eq!(
            serde_json::from_str::<SignatureType>("\"signature-none\"").unwrap(),
            SignatureType::None
        );
        assert_eq!(
            serde_json::from_str::<SignatureType>("\"signature-unknown(9)\"").unwrap(),
            SignatureType::Other(9)
        );
    }

    #[test]
    fn register_response_auth_drops_what_go_drops() {
        assert_eq!(
            serde_json::to_string(&RegisterResponseAuth::default()).unwrap(),
            "{}"
        );
        let auth = RegisterResponseAuth {
            oauth2_token: Some(Oauth2Token {
                access_token: "token".to_owned(),
                token_type: "Bearer".to_owned(),
                refresh_token: "refresh".to_owned(),
                expiry: Some("2026-12-04T15:00:00Z".to_owned()),
            }),
            auth_key: "hskey-auth-abc".to_owned(),
        };
        assert_eq!(
            serde_json::to_string(&auth).unwrap(),
            concat!(
                r#"{"Oauth2Token":{"access_token":"token","token_type":"Bearer","#,
                r#""refresh_token":"refresh","expiry":"2026-12-04T15:00:00Z"},"#,
                r#""AuthKey":"hskey-auth-abc"}"#
            )
        );
    }
}
