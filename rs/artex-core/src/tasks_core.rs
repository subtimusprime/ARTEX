//! Task registry, templates, scheduling and execution record domain types.
use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const MIN_PLAN_HEARTBEAT_SECONDS: i64 = 600;
pub const MAX_TASK_SOURCE_COUNT: usize = 8;
pub const MAX_TASK_COMPANY_COUNT: usize = 32;
pub const MAX_TASK_CATEGORY_NAME_RUNES: usize = 80;
pub const MAX_TASK_CATEGORY_BATCH_SIZE: usize = 100;
pub const MAX_TASK_TEMPLATE_NAME_RUNES: usize = 120;
pub const MAX_TASK_TEMPLATE_TEXT_RUNES: usize = 16000;
pub const ERR_TASK_COMPANY_IDS_INVALID: &str = "invalid task company ids";
pub const ERR_TASK_COMPANY_NOT_FOUND: &str = "task company not found";
pub const ERR_TASK_CATEGORY_INVALID: &str = "invalid task category";
pub const ERR_TASK_CATEGORY_NAME_CONFLICT: &str = "task category name already exists";
pub const ERR_TASK_CATEGORY_NOT_FOUND: &str = "task category not found";
pub const ERR_TASK_CATEGORY_TASK_NOT_FOUND: &str = "task not found";
pub const ERR_TASK_TEMPLATE_INVALID: &str = "invalid task template";
pub const ERR_TASK_TEMPLATE_NAME_CONFLICT: &str = "task template name already exists";
pub const ERR_TASK_TEMPLATE_NOT_FOUND: &str = "task template not found";
pub const TERMINAL_STATUSES: [&str; 3] = ["done", "failed", "timeout"];

pub fn is_terminal(status: &str) -> bool {
    TERMINAL_STATUSES.contains(&status)
}

/// Validate and deduplicate company IDs without reordering operator input.
pub fn normalize_task_company_ids(ids: &[i64]) -> Result<Vec<i64>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for &id in ids {
        if id <= 0 {
            return Err(format!("{ERR_TASK_COMPANY_IDS_INVALID}: company id must be positive"));
        }
        if seen.insert(id) {
            out.push(id);
            if out.len() > MAX_TASK_COMPANY_COUNT {
                return Err(format!("{ERR_TASK_COMPANY_IDS_INVALID}: got more than {MAX_TASK_COMPANY_COUNT} unique companies"));
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Task {
    pub id: i64,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category_id: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub category_name: String,
    pub pinned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_at: Option<DateTime<Utc>>,
    pub description: String,
    pub goal: String,
    pub exploration_id: i64,
    pub status: String,
    pub paused: bool,
    pub queued: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queued_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub queue_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_profile_id: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub llm_profile_ids: Vec<i64>,
    #[serde(skip)]
    pub ready_llm_profile_ids: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_llm_profile_id: Option<i64>,
    #[serde(skip)]
    pub llm_chain_revision: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub llm_failover_state: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub llm_failover_reason: String,
    pub llm_rotate: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_task_ids: Vec<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub company_ids: Vec<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub parent_ref: String,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
    pub timeout_seconds: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline_at: Option<DateTime<Utc>>,
    pub plan_heartbeat_seconds: i64,
    pub plan_quiet_mode: bool,
    pub target_gate: bool,
    pub turbo: bool,
    pub coverage_enabled: bool,
    pub task_mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub coverage_profile: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub coverage_risk_classes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskDeleteResult {
    pub assets_deleted: i64,
    pub assets_detached: i64,
    pub findings_deleted: i64,
    pub llm_records_deleted: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskDeletePreparation {
    pub exploration_id: i64,
    pub traffic_hosts: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct TaskCreateOptions {
    pub name: String,
    pub category_id: Option<i64>,
    pub source_task_ids: Vec<i64>,
    pub company_ids: Vec<i64>,
    pub llm_profile_ids: Vec<i64>,
    pub timeout_seconds: i64,
    pub plan_heartbeat_seconds: i64,
    pub plan_quiet_mode: Option<bool>,
    pub coverage_enabled: Option<bool>,
    pub task_mode: String,
    pub coverage_profile: String,
    pub coverage_risk_classes: Vec<String>,
    pub intercept_rules: Vec<TaskInterceptRuleInput>,
    pub llm_rotate: Option<bool>,
    pub target_gate: Option<bool>,
    pub turbo: bool,
    pub turbo_changed_by: String,
    pub turbo_client_ip: String,
    pub company_scope_by_agent: bool,
    pub company_scope_caller_id: i64,
}

#[derive(Clone, Debug, Default)]
pub struct TaskPatch {
    pub name: Option<String>,
    pub pinned: Option<bool>,
    pub plan_quiet_mode: Option<bool>,
    pub target_gate: Option<bool>,
    pub turbo: Option<bool>,
    pub changed_by: String,
    pub client_ip: String,
}

/// Local mirror of the interception domain's creation input.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaskInterceptRuleInput {
    pub enabled: bool,
    pub action: String,
    pub kind: String,
    pub pattern: String,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskCategory {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    pub nkey: String,
    pub task_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskTemplate {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    pub nkey: String,
    pub description: String,
    pub goal: String,
    pub category_id: Option<i64>,
    pub intercept_rules: Vec<TaskInterceptRuleInput>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default)]
pub struct TaskTemplateInput {
    pub name: String,
    pub description: String,
    pub goal: String,
    pub category_id: Option<i64>,
    pub intercept_rules: Vec<TaskInterceptRuleInput>,
}

#[derive(Clone, Debug, Default)]
pub struct TaskTemplatePatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub goal: Option<String>,
    pub category_id: Option<i64>,
    pub set_category_id: bool,
    pub intercept_rules: Vec<TaskInterceptRuleInput>,
    pub set_intercept_rules: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRecord {
    pub id: i64,
    #[serde(rename = "exploration_id")]
    pub exp_id: i64,
    pub worker: String,
    pub tool: String,
    pub command: String,
    pub output: String,
    pub is_error: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStat {
    pub tool: String,
    pub total: i64,
    pub errors: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LLMRecord {
    pub id: i64,
    pub ts: DateTime<Utc>,
    pub model: String,
    pub profile_name: String,
    pub session_id: String,
    pub task_id: String,
    pub worker: String,
    pub latency_ms: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub request_body: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub response_body: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub raw_request: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub raw_response: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTokenStat {
    pub model: String,
    pub calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LLMTask {
    pub task_id: String,
    pub count: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentTrigger {
    pub id: i64,
    pub agent_key: String,
    pub enabled: bool,
    pub interval_sec: i64,
    pub on_finding: bool,
    pub on_goal_met: bool,
    pub on_task_timeout: bool,
    pub on_tool_call: bool,
    pub on_task_create: bool,
    pub interval_message: String,
    pub finding_message: String,
    pub goal_message: String,
    pub task_timeout_message: String,
    pub tool_call_message: String,
    pub task_create_message: String,
    pub tool_names: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_fire: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEvent {
    pub node_id: i64,
    pub task_id: i64,
    #[serde(rename = "task_description")]
    pub task_desc: String,
    pub task_goal: String,
    pub summary: String,
    #[serde(rename = "vulnclass")]
    pub vuln_class: String,
    pub severity: String,
    pub tool: String,
    pub tool_input: String,
    pub tool_output: String,
    pub tool_is_err: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOutcomeFindings {
    pub total: i64,
    pub confirmed: i64,
    pub open: i64,
    pub false_positive: i64,
    pub duplicate: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOutcomeRetests {
    pub reproduced: i64,
    pub fixed: i64,
    pub inconclusive: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOutcomeTokens {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOutcome {
    pub task_id: i64,
    pub status: String,
    pub category_id: i64,
    pub company_id: i64,
    pub findings: TaskOutcomeFindings,
    pub retests: TaskOutcomeRetests,
    pub tokens: TaskOutcomeTokens,
    pub tool_calls: i64,
    pub skill_misses: i64,
    pub wall_seconds: i64,
}

/// JSON representation is supplied by the persistence adapter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tool<Json> {
    pub key: String,
    pub system: bool,
    pub description: String,
    pub schema: Json,
    pub agents: Vec<String>,
    pub enabled: bool,
    pub kind: String,
    pub exec: Json,
    pub deferred: bool,
    pub calls: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolUsage {
    pub tool_key: String,
    pub agent_key: String,
    pub task_id: i64,
    pub exploration_id: i64,
    pub intent_id: i64,
    pub session_id: String,
}
