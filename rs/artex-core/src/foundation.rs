//! Shared database foundation value types and constants.

use chrono::{DateTime, Utc};

/// Persisted backend log row (`server_logs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbLog {
    pub id: i64,
    pub created_at: DateTime<Utc>,
    pub level: String,
    pub tag: String,
    pub text: String,
}

/// State origins used by persisted tasks and facts.
pub const STATE_ORIGIN: &str = "origin";
/// Deleted-state marker used by persistence APIs.
pub const STATE_INTENT_DELETED: &str = "deleted";
/// Schema migration advisory-lock key shared with the Go service.
pub const SCHEMA_MIGRATION_LOCK_KEY: i64 = 7_337_741_001;
/// Maximum database connections used by the production pool.
pub const MAX_OPEN_CONNECTIONS: u32 = 32;
