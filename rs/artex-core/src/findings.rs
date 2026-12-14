//! Standalone findings, human triage, machine verification, and retest records.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FINDING_PENDING: &str = "pending";
pub const FINDING_IN_PROGRESS: &str = "in_progress";
pub const FINDING_CONFIRMED: &str = "confirmed";
pub const FINDING_RESOLVED: &str = "resolved";
pub const FINDING_FIXED: &str = "fixed";
pub const FINDING_FALSE_POSITIVE: &str = "false_positive";
pub const FINDING_IGNORED: &str = "ignored";
pub const FINDING_DUPLICATE: &str = "duplicate";
pub const FINDING_RISK_ACCEPTED: &str = "risk_accepted";

pub const FINDING_REPORT_NONE: &str = "none";
pub const FINDING_REPORT_SUBMITTED: &str = "submitted";
pub const FINDING_REPORT_ACCEPTED: &str = "accepted";
pub const FINDING_REPORT_REJECTED: &str = "rejected";
pub const FINDING_REPORT_DUPLICATE: &str = "duplicate";

pub const SEVERITY_CRITICAL: &str = "critical";
pub const SEVERITY_HIGH: &str = "high";
pub const SEVERITY_MEDIUM: &str = "medium";
pub const SEVERITY_LOW: &str = "low";

pub const VERIFICATION_VERIFIED: &str = "verified";
pub const VERIFICATION_UNVERIFIED: &str = "unverified";
pub const VERIFICATION_BLOCKED: &str = "blocked";
pub const VERIFICATION_NOT_ASSESSED: &str = "not_assessed";
pub const VERIFICATION_FALSE_POSITIVE: &str = "false_positive";

pub const FINDING_UNASSIGNED_TASK: &str = "__unassigned__";
pub const FINDING_UNASSIGNED_ASSET: &str = "__none__";
pub const FINDING_RETEST_AGENT_KEY: &str = "retester";
pub const ERR_FINDING_ORIGIN_UNAVAILABLE: &str = "finding origin is no longer available";
pub const ERR_RETEST_NOT_RUNNING: &str =
    "this retest has ended or has not started; please start a new retest from the finding details";

pub fn valid_finding_status(status: &str) -> bool {
    matches!(
        status,
        FINDING_PENDING
            | FINDING_IN_PROGRESS
            | FINDING_CONFIRMED
            | FINDING_RESOLVED
            | FINDING_FIXED
            | FINDING_FALSE_POSITIVE
            | FINDING_IGNORED
            | FINDING_DUPLICATE
            | FINDING_RISK_ACCEPTED
    )
}
pub fn valid_finding_report_state(state: &str) -> bool {
    matches!(
        state,
        FINDING_REPORT_NONE
            | FINDING_REPORT_SUBMITTED
            | FINDING_REPORT_ACCEPTED
            | FINDING_REPORT_REJECTED
            | FINDING_REPORT_DUPLICATE
    )
}
pub fn valid_severity(severity: &str) -> bool {
    matches!(
        severity,
        SEVERITY_CRITICAL | SEVERITY_HIGH | SEVERITY_MEDIUM | SEVERITY_LOW
    )
}
pub fn valid_verification_status(status: &str) -> bool {
    matches!(
        status,
        VERIFICATION_VERIFIED
            | VERIFICATION_UNVERIFIED
            | VERIFICATION_BLOCKED
            | VERIFICATION_NOT_ASSESSED
            | VERIFICATION_FALSE_POSITIVE
    )
}

/// Standalone row; retained when its originating task is deleted.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DbFinding {
    pub id: i64,
    pub task_id: Option<i64>,
    pub node_id: Option<i64>,
    pub vuln_class: String,
    pub name: String,
    pub severity: String,
    pub summary: String,
    pub evidence: String,
    pub worker: String,
    pub asset_ids: Vec<i64>,
    pub status: String,
    pub report_state: String,
    pub poe_level: i64,
    pub verification_status: String,
    pub verification_note: String,
    pub report: String,
    pub created_at: DateTime<Utc>,
    pub task_description: String,
    pub counterevidence: String,
    pub confidence_rationale: String,
    pub traffic_count: i64,
    pub evidence_version: i64,
    pub report_evidence_version: i64,
    pub traffic_bindings: Vec<FindingTrafficBinding>,
}

/// Empty fields do not constrain results. Company and asset scope compose.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindingFilter {
    pub severity: String,
    pub status: String,
    pub report_state: String,
    pub verification_status: String,
    pub vuln_class: String,
    pub task_id: String,
    pub query: String,
    pub sort: String,
    pub asset_scope: String,
    pub company: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingGroup {
    pub task_id: Option<i64>,
    pub task_name: String,
    pub task_description: String,
    pub task_status: String,
    pub count: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub last_found_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FindingStats {
    pub total: i64,
    pub pending: i64,
    pub submitted: i64,
    pub accepted: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    #[serde(rename = "vulnclasses")]
    pub vuln_classes: Vec<String>,
    pub tasks: Vec<FindingTaskOption>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingTaskOption {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub count: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingReportStateBatchResult {
    pub id: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    pub found: bool,
    pub changed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindingMeta {
    pub id: i64,
    pub status: String,
    pub asset_ids: Vec<i64>,
    pub traffic_count: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindingQuality {
    pub meta: FindingMeta,
    pub poe_level: i64,
    pub verification_status: String,
    pub verification_note: String,
    pub counterevidence: String,
    pub confidence_rationale: String,
    pub report: String,
    pub evidence_version: i64,
    pub report_evidence_version: i64,
}
impl FindingQuality {
    pub fn report_stale(&self) -> bool {
        !self.report.is_empty() && self.evidence_version != self.report_evidence_version
    }
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingAssetNode {
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent: String,
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub asset_id: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub company_id: i64,
    /// Direct attachments; total includes descendants, counted once per finding.
    #[serde(rename = "self")]
    pub self_count: i64,
    pub total: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub last_found_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingAssetTree {
    pub nodes: Vec<FindingAssetNode>,
    pub finding_total: i64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_kinds: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FindingRetest {
    pub id: i64,
    pub finding_id: i64,
    pub conversation_id: Option<i64>,
    pub status: String,
    pub verdict: String,
    pub notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<FindingJson>,
    pub summary: String,
    pub evidence: String,
    pub error: String,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}
impl FindingRetest {
    pub fn initial_message(&self) -> String {
        let mut msg = format!("Please retest vulnerability #{}. First call get_finding_retest_context to read the original evidence and constraints associated with this conversation, then perform targeted verification, and finally call record_finding_retest_result to save the conclusion.", self.finding_id);
        if !self.notes.is_empty() {
            msg.push_str("\n\nAdditional notes for this retest:\n");
            msg.push_str(&self.notes);
        }
        msg
    }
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveFindingRetest {
    pub id: i64,
    #[serde(with = "string_id")]
    pub finding_id: i64,
    pub conversation_id: i64,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindingDedupMeta {
    pub asset_ids: Vec<i64>,
    pub status: String,
}

/// JSON carried by findings' foreign projections without a core serde_json dependency.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FindingJson {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

/// Local projection of the exploration node returned by the dedup pool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FindingNode {
    pub id: i64,
    pub kind: String,
    pub payload: FindingJson,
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
    pub created_at: DateTime<Utc>,
    pub finding_id: i64,
    pub source_task_id: i64,
    pub inherited: bool,
}

/// Local activity projection used when recording a follow-up intent.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FindingActivity {
    pub id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<FindingJson>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<i64>,
}

/// Local conversation projection returned on retest creation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingConversation {
    pub id: i64,
    pub agent_key: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_profile_id: Option<i64>,
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub target_gate: bool,
}

/// Local projection for export consumers; snapshot contents are kept as JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FindingTrafficBinding {
    #[serde(with = "string_id")]
    pub id: i64,
    #[serde(with = "string_id")]
    pub finding_id: i64,
    pub snapshot_id: String,
    pub role: String,
    pub note: String,
    pub position: i64,
    pub created_at: DateTime<Utc>,
    pub snapshot: FindingJson,
}
