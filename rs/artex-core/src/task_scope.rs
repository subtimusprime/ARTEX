//! Task coverage, operator egress grants and target-gate records.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn is_zero(x: &i64) -> bool { *x == 0 }
fn is_false(x: &bool) -> bool { !*x }

/// Coverage scope, not an enforcement grant unless explicitly approved.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaskScope {
    pub id: i64,
    pub task_id: i64,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_id: Option<i64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub company_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub net: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
    pub source: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "is_false")]
    pub expanded: bool,
    pub approved_by_operator: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageAsset {
    pub id: i64,
    #[serde(rename = "type")]
    pub asset_type: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageByType {
    #[serde(rename = "type")]
    pub asset_type: String,
    pub total: i64,
    pub tested: i64,
}

/// Foreign ledger and frontier wire documents. The scope store doesn't populate
/// them; their owning cluster defines the typed reports.
pub type CoverageLedger = std::collections::BTreeMap<String, Value>;
pub type CoverageFrontierReport = Value;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Coverage {
    pub enabled: bool,
    pub scope_rows: i64,
    pub denominator: i64,
    pub tested: i64,
    pub pct: Option<f64>,
    pub by_type: Vec<CoverageByType>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<CoverageLedger>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frontier: Option<CoverageFrontierReport>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoverageGraphNode {
    pub key: String,
    pub kind: String,
    pub label: String,
    pub tested: bool,
    pub in_scope: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub asset_id: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub company_id: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub root_domain: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub port: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub service_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub app_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub page_title: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub status_code: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGraphEdge { pub src: String, pub dst: String }

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGraphData { pub nodes: Vec<CoverageGraphNode>, pub edges: Vec<CoverageGraphEdge> }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeEgress { pub kind: String, pub value: String }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetGatePosture {
    pub ungated_unfinished_tasks: i64,
    pub explicit_opt_out_tasks: i64,
    pub turbo_unfinished_tasks: i64,
    pub observed_at: DateTime<Utc>,
}

/// Exactly one ID must be positive. A missing scope component is zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TargetScopeRef { pub task_id: i64, pub conversation_id: i64 }

/// The port is the part after the last colon, including for IPv6 and CIDRs.
pub fn target_key(host: &str, port: i64) -> String { format!("{host}:{port}") }

pub const TARGET_PIN_ACTIVE: &str = "active";
pub const TARGET_PIN_SUPERSEDED: &str = "superseded";
pub const TARGET_PIN_REVOKED: &str = "revoked";
pub const TARGET_PIN_REVOKED_BY_OPERATOR: &str = "operator";
pub const TARGET_PIN_REVOKED_TASK_DELETED: &str = "task_deleted";
pub const TARGET_PIN_REVOKED_CONVERSATION_DELETE: &str = "conversation_deleted";
pub const TARGET_GATE_DISABLED_REASON: &str = "the target gate was switched off; nothing was pinned";
pub const ERR_TARGET_GATE_DISABLED: &str = "the target gate was disabled before the target approval was decided";
pub const ERR_TARGET_PIN_EMPTY: &str = "the target request lists no resolved address; an approval never pins an empty address list";
pub const SETTING_TARGET_EXEMPT_HOSTS: &str = "target_gate_exempt_hosts";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetPin {
    pub id: i64,
    pub task_id: Option<i64>,
    pub conversation_id: Option<i64>,
    pub host: String,
    pub port: i64,
    pub version: i64,
    pub pinned_ips: Vec<String>,
    pub resolver: String,
    pub resolved_at: DateTime<Utc>,
    pub status: String,
    pub intercept_id: Option<i64>,
    pub decided_by: String,
    pub decided_from: String,
    pub name_only_effective: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revoked_reason: String,
    pub created_at: DateTime<Utc>,
}

/// Local mirror of the fields used by target resolution; retain the other
/// interception fields as a flattened wire document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterceptAudit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<InterceptTarget>>,
    pub correlation: String,
    #[serde(skip_serializing_if = "is_false")]
    pub merged_ask: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub human_only: bool,
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterceptTarget {
    pub host: String,
    pub port: i64,
    pub resolved_ips: Option<Vec<String>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resolver: String,
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "is_zero")]
    pub pin_id: i64,
    #[serde(skip_serializing_if = "is_zero")]
    pub pin_version: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pinned_ips: Vec<String>,
    pub outcome: String,
    #[serde(skip_serializing_if = "is_false")]
    pub name_only_effective: bool,
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetRequest {
    pub scope: TargetScopeRef,
    pub host: String,
    pub port: i64,
    pub rule_id: i64,
    pub agent_name: String,
    pub tool_name: String,
    pub tool_input: Vec<u8>,
    pub reason: String,
    pub audit: Option<InterceptAudit>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetAddresses {
    pub ips: Vec<String>,
    pub resolver: String,
    pub resolved_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetDecision {
    pub scope: TargetScopeRef,
    pub agent_name: String,
    pub tool_name: String,
    pub tool_input: Vec<u8>,
    pub status: String,
    pub reason: String,
    pub audit: Option<InterceptAudit>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetExemption {
    pub host: String,
    pub port: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetExemptionChange {
    pub id: i64,
    pub changed_at: DateTime<Utc>,
    pub changed_by: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
    pub digest: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetargetResult {
    pub task_id: i64,
    pub old_host: String,
    pub new_host: String,
    pub new_base_url: String,
    pub goals_updated: i64,
    pub constraints_updated: i64,
    pub scopes_updated: i64,
    pub updated_goal: String,
}
