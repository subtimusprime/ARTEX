//! Compact task archive metadata and the portable manifest format.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const TASK_ARCHIVE_FORMAT_VERSION: i64 = 3;
pub const TASK_ARCHIVE_LEGACY_FORMAT_VERSION: i64 = 1;
pub const TASK_ARCHIVE_LLM_RECORDS_PATH: &str = "database/llm_records.ndjson";

pub fn is_task_archive_format_supported(version: i64) -> bool {
    (TASK_ARCHIVE_LEGACY_FORMAT_VERSION..=TASK_ARCHIVE_FORMAT_VERSION).contains(&version)
}

pub const ARCHIVE_QUEUED: &str = "archive_queued";
pub const ARCHIVING: &str = "archiving";
pub const ARCHIVE_FAILED: &str = "archive_failed";
pub const ARCHIVE_READY: &str = "ready";
pub const RESTORE_QUEUED: &str = "restore_queued";
pub const RESTORING: &str = "restoring";
pub const RESTORE_FAILED: &str = "restore_failed";
pub const DELETE_QUEUED: &str = "delete_queued";
pub const DELETING: &str = "deleting";
pub const DELETE_FAILED: &str = "delete_failed";

/// JSON payloads are generic so the domain crate does not need a JSON backend.
/// The database crate supplies aliases using `serde_json::Value`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TaskArchive<J> {
    pub id: i64,
    pub task_id: i64,
    pub state: String,
    pub phase: String,
    pub progress: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub warnings: J,
    pub format_version: i64,
    #[serde(skip)]
    pub archive_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub storage: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    pub original_size: i64,
    pub compressed_size: i64,
    pub task_name: String,
    pub task_description: String,
    pub task_goal: String,
    pub original_status: String,
    #[serde(rename = "category_id", skip_serializing_if = "Option::is_none")]
    pub category_id_snapshot: Option<i64>,
    #[serde(
        rename = "category_name",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub category_name_snapshot: String,
    pub source_task_ids: Vec<i64>,
    pub remaining_timeout_seconds: i64,
    pub data_counts: J,
    pub aggregate_stats: J,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
    pub requested_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TaskArchivePage<J> {
    pub items: Vec<TaskArchive<J>>,
    pub total: i64,
    pub page: i64,
    pub size: i64,
}

/// Retain compatibility with Go manifests that emit null for empty ID lists.
fn null_vec<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(bound(deserialize = "J: Deserialize<'de>"))]
pub struct TaskArchiveSnapshot<J> {
    pub format_version: i64,
    pub created_at: DateTime<Utc>,
    pub task_id: i64,
    pub exploration_id: i64,
    #[serde(default, deserialize_with = "null_vec")]
    pub source_task_ids: Vec<i64>,
    #[serde(default, deserialize_with = "null_vec")]
    pub hosts: Vec<String>,
    #[serde(default, deserialize_with = "null_vec")]
    pub exclusive_hosts: Vec<String>,
    #[serde(default, deserialize_with = "null_vec")]
    pub exclusive_asset_ids: Vec<i64>,
    pub tables: BTreeMap<String, J>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub streamed_tables: BTreeMap<String, String>,
    #[serde(default)]
    pub data_counts: BTreeMap<String, i64>,
    #[serde(default)]
    pub aggregate_stats: BTreeMap<String, J>,
}

// Minimal foreign-domain shapes used by archived dashboard summaries.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileUsage {
    pub profile_name: String,
    pub calls: i64,
    pub tasks: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_eur: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileDayUsage {
    pub profile_name: String,
    pub date: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SkillStat {
    pub skill: String,
    pub calls: i64,
    pub tasks: i64,
    #[serde(deserialize_with = "null_vec")]
    pub agents: Vec<String>,
    pub last_used: Option<DateTime<Utc>>,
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
    #[serde(deserialize_with = "null_vec")]
    pub vulnclasses: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaskArchiveAggregate {
    #[serde(deserialize_with = "null_vec")]
    pub token_profiles: Vec<ProfileUsage>,
    #[serde(deserialize_with = "null_vec")]
    pub token_daily: Vec<ProfileDayUsage>,
    pub skills: BTreeMap<String, i64>,
    #[serde(deserialize_with = "null_vec")]
    pub skill_stats: Vec<SkillStat>,
    #[serde(deserialize_with = "null_vec")]
    pub missing_skill_stats: Vec<SkillStat>,
    pub tools: BTreeMap<String, i64>,
    pub finding_stats: FindingStats,
}

pub fn merge_archived_skill_stats(
    live: Vec<SkillStat>,
    archived: &[TaskArchiveAggregate],
    missing: bool,
) -> Vec<SkillStat> {
    let mut by_name: HashMap<_, _> = live.into_iter().map(|s| (s.skill.clone(), s)).collect();
    for aggregate in archived {
        let cold = if missing {
            &aggregate.missing_skill_stats
        } else {
            &aggregate.skill_stats
        };
        if !missing && cold.is_empty() {
            for (skill, &calls) in &aggregate.skills {
                let current = by_name.entry(skill.clone()).or_insert_with(|| SkillStat {
                    skill: skill.clone(),
                    ..SkillStat::default()
                });
                current.calls += calls;
                current.tasks += 1;
            }
        }
        for cold in cold {
            let current = by_name
                .entry(cold.skill.clone())
                .or_insert_with(|| SkillStat {
                    skill: cold.skill.clone(),
                    ..SkillStat::default()
                });
            current.calls += cold.calls;
            current.tasks += cold.tasks;
            let mut seen = HashSet::new();
            current
                .agents
                .retain(|s| !s.is_empty() && seen.insert(s.clone()));
            current.agents.extend(
                cold.agents
                    .iter()
                    .filter(|s| !s.is_empty() && seen.insert((*s).clone()))
                    .cloned(),
            );
            current.last_used = current.last_used.max(cold.last_used);
        }
    }
    let mut out: Vec<_> = by_name.into_values().collect();
    out.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.skill.cmp(&b.skill)));
    out
}
