//! User accounts, sessions, and per-task credential records.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const USER_SOURCE_LOCAL: &str = "local";
pub const USER_SOURCE_OIDC: &str = "oidc";
pub const USER_SOURCE_SAML: &str = "saml";
pub const USER_SOURCE_LDAP: &str = "ldap";
pub const USER_SOURCE_SCIM: &str = "scim";

pub const USERNAME_MAX_CHARS: usize = 128;
pub const SESSION_USER_AGENT_MAX: usize = 512;
pub const SESSION_CLIENT_IP_MAX: usize = 64;

/// A stored user. An empty password hash denotes an account without a local password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip)]
    pub password_hash: String,
    pub source: String,
    pub is_break_glass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<DateTime<Utc>>,
}

/// An empty source means local. Only the migration may seed a break-glass account.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NewUser {
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub password_hash: String,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSession {
    pub id: String,
    pub user_id: i64,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    pub user_agent: String,
    pub client_ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub user_disabled: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl UserSession {
    /// The session must be unrevoked, unexpired, and belong to an enabled user.
    pub fn active(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && !self.user_disabled && now < self.expires_at
    }
}

/// A dedicated test account. The HTTP layer must mask `password` before exposing it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskCredential {
    pub id: i64,
    pub task_id: i64,
    pub domain: String,
    pub username: String,
    pub password: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct TaskCredentialInput {
    pub domain: String,
    pub username: String,
    pub password: String,
    pub source: String,
    pub note: String,
}
