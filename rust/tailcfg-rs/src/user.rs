//! The users of a tailnet.
//!
//! `tailcfg.User` (`tailcfg/tailcfg.go:288-295`), `tailcfg.Login`
//! (`tailcfg/tailcfg.go:297-307`) and `tailcfg.UserProfile`
//! (`tailcfg/tailcfg.go:309-321`).

use serde::{Deserialize, Serialize};

use crate::ids::{LoginID, UserID};
use crate::serde_util::is_none_or_empty;

/// `tailcfg.User`: a user of the tailnet.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    /// The user ID.
    #[serde(rename = "ID")]
    pub id: UserID,
    /// The name of the user, when it differs from the login's.
    #[serde(rename = "DisplayName")]
    pub display_name: String,
    /// The picture of the user, when it differs from the login's.
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "String::is_empty")]
    pub profile_pic_url: String,
    /// When the user was created.
    #[serde(rename = "Created", skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

/// `tailcfg.Login`: a user of one identity provider.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Login {
    /// The login ID. The Tailscale client does not use it.
    #[serde(rename = "ID")]
    pub id: LoginID,
    /// The identity provider, `google`, `github`, `okta_foo` and so on.
    #[serde(rename = "Provider")]
    pub provider: String,
    /// The login name, an email address or something like it.
    #[serde(rename = "LoginName")]
    pub login_name: String,
    /// The name the identity provider gave.
    #[serde(rename = "DisplayName")]
    pub display_name: String,
    /// The picture the identity provider gave.
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "String::is_empty")]
    pub profile_pic_url: String,
}

/// `tailcfg.UserProfile`: what a node is told about a user.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserProfile {
    /// The user ID.
    #[serde(rename = "ID")]
    pub id: UserID,
    /// The login name, for display only.
    #[serde(rename = "LoginName")]
    pub login_name: String,
    /// The display name.
    #[serde(rename = "DisplayName")]
    pub display_name: String,
    /// The picture of the user.
    #[serde(rename = "ProfilePicURL", skip_serializing_if = "String::is_empty")]
    pub profile_pic_url: String,
    /// The groups of the user the control server reported.
    #[serde(rename = "Groups", skip_serializing_if = "is_none_or_empty")]
    pub groups: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_drops_what_go_drops() {
        assert_eq!(
            serde_json::to_string(&User::default()).unwrap(),
            r#"{"ID":0,"DisplayName":""}"#
        );
    }

    #[test]
    fn login_always_writes_its_fields() {
        assert_eq!(
            serde_json::to_string(&Login::default()).unwrap(),
            r#"{"ID":0,"Provider":"","LoginName":"","DisplayName":""}"#
        );
    }

    #[test]
    fn user_profile_drops_the_groups_when_there_are_none() {
        assert_eq!(
            serde_json::to_string(&UserProfile::default()).unwrap(),
            r#"{"ID":0,"LoginName":"","DisplayName":""}"#
        );
        let profile = UserProfile {
            groups: Some(vec!["group:eng".to_owned()]),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&profile).unwrap(),
            r#"{"ID":0,"LoginName":"","DisplayName":"","Groups":["group:eng"]}"#
        );
    }
}
