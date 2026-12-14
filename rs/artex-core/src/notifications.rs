//! Notification channels, events and delivery history. JSON-bearing types are
//! generic so callers can use their own JSON representation without a core dependency.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const NOTIFY_STATE_PENDING: &str = "pending";
pub const NOTIFY_STATE_SENDING: &str = "sending";
pub const NOTIFY_STATE_SENT: &str = "sent";
pub const NOTIFY_STATE_FAILED: &str = "failed";
pub const NOTIFY_STATE_SKIPPED: &str = "skipped";
pub const NOTIFY_MODE_REALTIME: &str = "realtime";
pub const NOTIFY_MODE_DIGEST: &str = "digest";
pub const MAX_NOTIFY_ATTEMPTS: i64 = 3;
pub const MAX_DIGEST_BATCH_SIZE: i64 = 500;
pub const EVENT_FINDING_CREATED: &str = "finding_created";
pub const EVENT_FINDING_STATUS_CHANGED: &str = "finding_status_changed";
pub const GOAL_INVALIDATING_FINDING_STATUSES: [&str; 3] =
    ["false_positive", "duplicate", "ignored"];

pub fn valid_notify_mode(mode: &str) -> bool {
    matches!(mode, NOTIFY_MODE_REALTIME | NOTIFY_MODE_DIGEST)
}

pub fn finding_status_invalidates_goal(status: &str) -> bool {
    GOAL_INVALIDATING_FINDING_STATUSES.contains(&status.trim().to_lowercase().as_str())
}

/// Go's zero time, distinct from the Unix epoch.
pub fn zero_time() -> DateTime<Utc> {
    // A fixed, valid Gregorian date.
    chrono::NaiveDate::from_ymd_opt(1, 1, 1)
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map_or(DateTime::UNIX_EPOCH, |dt| dt.and_utc())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    default,
    bound(serialize = "J: Serialize", deserialize = "J: Deserialize<'de>")
)]
pub struct NotificationChannel<J> {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub mode: String,
    pub config: Option<J>,
    pub filter: Option<J>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    pub rate_per_min: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl<J> Default for NotificationChannel<J> {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            kind: String::new(),
            mode: String::new(),
            config: None,
            filter: None,
            enabled: None,
            rate_per_min: 0,
            created_at: zero_time(),
            updated_at: zero_time(),
        }
    }
}

impl<J> NotificationChannel<J> {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NotificationEvent<J> {
    pub id: i64,
    pub kind: String,
    pub finding_id: i64,
    pub snapshot: J,
    pub created_at: DateTime<Utc>,
}

/// Local mirror of `notify.Snapshot` (the JSON contract of an event snapshot).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub kind: String,
    pub finding_id: i64,
    pub task_id: i64,
    pub vulnclass: String,
    pub name: String,
    pub severity: String,
    pub summary: String,
    pub asset_ids: Option<Vec<i64>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from_status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub to_status: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingStatusBatchResult {
    pub id: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub from: String,
    pub found: bool,
    pub changed: bool,
    pub notified: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationStats {
    pub channels: i64,
    pub channels_on: i64,
    pub pending: i64,
    pub failed: i64,
    pub sent_today: i64,
    pub backlog_age_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(bound(serialize = "J: Serialize", deserialize = "J: Deserialize<'de>"))]
pub struct NotificationDelivery<J> {
    pub id: i64,
    pub event_id: i64,
    pub channel_id: i64,
    pub state: String,
    pub attempts: i64,
    pub next_attempt_at: DateTime<Utc>,
    pub last_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<i64>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<J>,
    #[serde(skip)]
    pub channel: Option<NotificationChannel<J>>,
    #[serde(with = "string_id")]
    pub finding_id: i64,
    pub event_kind: String,
    pub channel_name: String,
    pub channel_kind: String,
}

mod string_id {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &i64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(id)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationDeliveryFilter {
    pub channel_id: i64,
    pub state: String,
    pub event_kind: String,
}

/// Local activity mirror for the outbox payload. Detail is serialized separately
/// in the outbox; it is never present in the regular activity JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    default,
    bound(serialize = "J: Serialize", deserialize = "J: Deserialize<'de>")
)]
pub struct Activity<J> {
    pub id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub worker: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tool: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tool_use_id: String,
    pub is_error: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip)]
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<J>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<i64>,
    #[serde(skip_serializing_if = "is_zero")]
    pub source_task_id: i64,
    #[serde(skip_serializing_if = "is_false")]
    pub inherited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_seg: Option<i64>,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}
fn is_false(b: &bool) -> bool {
    !b
}

impl<J> Default for Activity<J> {
    fn default() -> Self {
        Self {
            id: 0,
            node_id: None,
            worker: String::new(),
            kind: String::new(),
            tool: String::new(),
            tool_use_id: String::new(),
            is_error: false,
            summary: String::new(),
            detail: String::new(),
            metadata: None,
            created_at: zero_time(),
            input_tokens: None,
            output_tokens: None,
            cache_read_tokens: None,
            cache_write_tokens: None,
            source_task_id: 0,
            inherited: false,
            main_seg: None,
        }
    }
}
