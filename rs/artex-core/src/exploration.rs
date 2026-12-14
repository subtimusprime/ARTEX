//! Exploration graph, activity and task metrics. The JSON type is supplied by
//! the caller (`serde_json::Value` in artex-db), keeping this crate format-neutral.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const INTENT_CLAIM_TTL: Duration = Duration::from_secs(90);
pub const INTENT_CLAIM_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

fn is_zero(n: &i64) -> bool {
    *n == 0
}
fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node<P> {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub finding_id: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub finding_node_id: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub traffic_count: i64,
    pub id: i64,
    pub kind: String,
    pub payload: P,
    pub priority: i64,
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blocked_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub delete_reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<i64>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub source_task_id: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub inherited: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity<P> {
    pub id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub worker: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_use_id: String,
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip)]
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<P>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<i64>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub source_task_id: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub inherited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_seg: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub worker: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTokenUsage {
    pub session: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyTokenBucket {
    pub day: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentCleanup {
    pub intents: i64,
    pub facts: i64,
    pub findings: i64,
    pub activities: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeFilter {
    pub kinds: Vec<String>,
    pub states: Vec<String>,
    pub query: String,
    pub asc: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: i64,
    pub rel: String,
    pub to: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactOnlyIntent {
    pub intent_id: i64,
    pub summary: String,
    pub facts: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GoalCounts {
    pub total: i64,
    pub met: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindingSeverityCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskListMetrics {
    pub tokens: TokenUsage,
    pub last_activity: i64,
    pub goals: GoalCounts,
    pub running_intents: i64,
    pub findings: FindingSeverityCounts,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActivitySessionFilter {
    pub worker: String,
    pub node_id: Option<i64>,
    pub main: bool,
    pub main_seg: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainSession {
    pub seq: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRef {
    pub id: i64,
    pub kind: String,
    pub state: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub source_task_id: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub inherited: bool,
}

/// Minimal projection of the foreign tasks domain; not a task write model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskSource {
    pub task_id: i64,
    pub exploration_id: i64,
    pub description: String,
    pub goal: String,
    pub status: String,
}

/// Direct source relation. Its exploration ID replaces a Go store handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectSourceStore {
    pub task: TaskSource,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lesson {
    pub id: i64,
    pub kind: String,
    pub cue: String,
    pub action: String,
    pub category_id: i64,
    pub company_id: i64,
    pub status: String,
    pub support: i64,
    pub evidence: Vec<String>,
}
