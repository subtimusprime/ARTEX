//! Task coverage configuration, frontier selection, and agent-reported ledger.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const TASK_MODE_GOAL: &str = "goal";
pub const TASK_MODE_COVERAGE: &str = "coverage";

pub const FRONTIER_STATE_UNTESTED: &str = "untested";
pub const FRONTIER_STATE_RUNNING: &str = "running";
pub const FRONTIER_STATE_VERIFIED_CLEAN: &str = "verified_clean";
pub const FRONTIER_STATE_VULNERABLE: &str = "vulnerable";
pub const FRONTIER_STATE_WAIVED: &str = "waived";
pub const FRONTIER_STATE_OUT_OF_SCOPE: &str = "out_of_scope";

pub const OUTCOME_REPORTED: &str = "reported";
pub const OUTCOME_NO_ISSUE_FOUND: &str = "no_issue_found";
pub const OUTCOME_RULED_OUT: &str = "ruled_out";
pub const OUTCOME_NOT_APPLICABLE: &str = "not_applicable";
pub const OUTCOME_NEEDS_FOLLOW_UP: &str = "needs_follow_up";

pub const GAP_NEEDS_FOLLOW_UP: &str = "needs_follow_up";
pub const GAP_UNRECORDED_RISK_CLASS: &str = "unrecorded_risk_class";
pub const GAP_MISSING_EVIDENCE: &str = "missing_evidence";
pub const GAP_MISSING_REASON: &str = "missing_reason";
pub const END_REASON_BUDGET: &str = "budget";

pub const MAX_FRONTIER_CELLS_PER_TASK: i64 = 2000;
pub const MAX_COVERAGE_ROWS_PER_TASK: i64 = 2000;
pub const MAX_COVERAGE_RISK_CLASSES: usize = 32;
pub const MAX_COVERAGE_SURFACE: usize = 200;
pub const MAX_COVERAGE_RISK_AREA: usize = 64;
pub const MAX_COVERAGE_EVIDENCE: usize = 500;
pub const MAX_COVERAGE_REASON: usize = 500;
pub const MAX_COVERAGE_ACTOR: usize = 128;
pub const MAX_FRONTIER_ACTORS: i64 = 8;
pub const MAX_WAIVER_REASON: usize = 500;

const PROFILES: &[(&str, &[&str])] = &[
    (
        "auth_access",
        &[
            "authn_bypass",
            "session_mgmt",
            "idor_bola",
            "privilege_escalation",
            "csrf_cors",
        ],
    ),
    (
        "recon_surface",
        &[
            "subdomain_asset",
            "port_service",
            "route_discovery",
            "js_static_secrets",
            "misconfig",
        ],
    ),
    (
        "web_api",
        &[
            "route_discovery",
            "authn_authz",
            "idor_bola",
            "injection",
            "ssrf",
            "business_logic",
            "misconfig",
        ],
    ),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageError {
    TaskModeInvalid,
    CoverageProfileInvalid(String),
    WaiverReasonRequired,
    FrontierInvalidInput(String),
    InvalidEntry(String),
}

impl fmt::Display for CoverageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TaskModeInvalid => f.write_str("invalid task_mode: must be goal or coverage"),
            Self::CoverageProfileInvalid(profile) => write!(
                f,
                "unknown coverage_profile: {profile:?} (valid: {})",
                coverage_profile_names().join(", ")
            ),
            Self::WaiverReasonRequired => f.write_str("waiver reason is required"),
            Self::FrontierInvalidInput(message) => {
                write!(f, "invalid coverage frontier input: {message}")
            }
            Self::InvalidEntry(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CoverageError {}

/// An asset projection used for explicitly seeding the frontier.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrontierAsset {
    pub id: i64,
    pub url: String,
    pub domain: String,
    pub ip: String,
}

/// Ordered candidate surface with an optional asset anchor (zero means absent).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrontierSurface {
    pub surface: String,
    pub asset_id: i64,
}

/// Task coverage mode, profile and ordered risk classes.
pub type TaskCoverageConfig = (String, String, Vec<String>);

fn is_zero(id: &i64) -> bool {
    *id == 0
}
fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierKey {
    pub surface: String,
    pub risk_area: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierCell {
    pub surface: String,
    pub risk_area: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub asset_id: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub intent_id: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub waiver_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub waived_by: String,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Display for FrontierCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} @ {}", self.risk_area, self.surface)?;
        if !self.actor.is_empty() {
            write!(f, " [actor={}]", self.actor)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageFrontierReport {
    pub task_mode: String,
    #[serde(
        default,
        rename = "coverage_profile",
        skip_serializing_if = "String::is_empty"
    )]
    pub profile: String,
    #[serde(rename = "coverage_risk_classes")]
    pub risk_classes: Vec<String>,
    pub counts_by_state: HashMap<String, i64>,
    pub open_count: i64,
    pub total_count: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub capped: bool,
    pub top_uncovered: Vec<FrontierCell>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageEntry {
    pub surface: String,
    pub risk_area: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    pub outcome: String,
    pub evidence: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub worker: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub intent_id: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub surface: String,
    pub risk_area: String,
}

impl fmt::Display for CoverageGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ", self.kind)?;
        if !self.surface.is_empty() {
            write!(f, "{} ", self.surface)?;
        }
        f.write_str(&self.risk_area)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageCompleteness {
    pub complete: bool,
    pub state: String,
    pub caveat: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub entries: Vec<CoverageEntry>,
    pub gaps: Vec<CoverageGap>,
    pub unexamined: Vec<String>,
    pub findings_by_class: HashMap<String, i64>,
    pub completeness: CoverageCompleteness,
}

/// Sorted names of the built-in profiles.
pub fn coverage_profile_names() -> Vec<&'static str> {
    PROFILES.iter().map(|(name, _)| *name).collect()
}

/// A copy of the built-in risk classes, in profile order.
pub fn coverage_profile_classes(profile: &str) -> Option<Vec<String>> {
    let profile = profile.trim().to_lowercase();
    PROFILES
        .iter()
        .find(|(name, _)| *name == profile)
        .map(|(_, classes)| classes.iter().map(ToString::to_string).collect())
}

/// Validates configuration and defaults unconfigured coverage mode to `web_api`.
pub fn normalize_task_mode_and_coverage(
    mode: &str,
    profile: &str,
    classes: &[String],
) -> Result<TaskCoverageConfig, CoverageError> {
    let mut mode = mode.trim().to_lowercase();
    if mode.is_empty() {
        mode = TASK_MODE_GOAL.into();
    }
    if mode != TASK_MODE_GOAL && mode != TASK_MODE_COVERAGE {
        return Err(CoverageError::TaskModeInvalid);
    }
    let mut profile = profile.trim().to_lowercase();
    let mut merged = if profile.is_empty() {
        Vec::new()
    } else {
        coverage_profile_classes(&profile)
            .ok_or_else(|| CoverageError::CoverageProfileInvalid(profile.clone()))?
    };
    for class in classes {
        let c = normalize_risk_area(class);
        if c.chars().count() > MAX_COVERAGE_RISK_AREA {
            return Err(CoverageError::InvalidEntry(format!(
                "coverage risk class {c:?} exceeds max length {MAX_COVERAGE_RISK_AREA}"
            )));
        }
        if !c.is_empty() {
            merged.push(c);
        }
    }
    if mode == TASK_MODE_COVERAGE && merged.is_empty() {
        profile = "web_api".into();
        merged = coverage_profile_classes(&profile).unwrap_or_default();
    }
    let mut seen = HashSet::new();
    merged.retain(|c| seen.insert(c.clone()));
    merged.truncate(MAX_COVERAGE_RISK_CLASSES);
    Ok((mode, profile, merged))
}

/// Fold whitespace and control characters to single spaces for one-line fields.
pub fn normalize_coverage_field(s: &str) -> String {
    s.split(|c: char| c.is_control() || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Risk classes use the same field normalization and are lowercase.
pub fn normalize_risk_area(s: &str) -> String {
    normalize_coverage_field(s)
        .chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

pub fn normalize_coverage_actor(s: &str) -> Result<String, CoverageError> {
    let actor = normalize_coverage_field(s);
    if actor.chars().count() > MAX_COVERAGE_ACTOR {
        return Err(CoverageError::InvalidEntry(format!(
            "actor too long (max {MAX_COVERAGE_ACTOR})"
        )));
    }
    Ok(actor)
}

pub fn valid_coverage_outcome(outcome: &str) -> bool {
    matches!(
        outcome,
        OUTCOME_REPORTED
            | OUTCOME_NO_ISSUE_FOUND
            | OUTCOME_RULED_OUT
            | OUTCOME_NOT_APPLICABLE
            | OUTCOME_NEEDS_FOLLOW_UP
    )
}

pub fn normalize_coverage_entry(mut entry: CoverageEntry) -> Result<CoverageEntry, CoverageError> {
    entry.surface = normalize_coverage_field(&entry.surface);
    entry.risk_area = normalize_risk_area(&entry.risk_area);
    entry.evidence = normalize_coverage_field(&entry.evidence);
    entry.reason = normalize_coverage_field(&entry.reason);
    entry.actor = normalize_coverage_actor(&entry.actor)?;
    if entry.surface.is_empty() || entry.risk_area.is_empty() {
        return Err(CoverageError::InvalidEntry(
            "task, surface and risk_area are required".into(),
        ));
    }
    if !valid_coverage_outcome(&entry.outcome) {
        return Err(CoverageError::InvalidEntry("outcome must be one of reported, no_issue_found, ruled_out, not_applicable, needs_follow_up".into()));
    }
    for (name, value, limit) in [
        ("surface", &entry.surface, MAX_COVERAGE_SURFACE),
        ("risk_area", &entry.risk_area, MAX_COVERAGE_RISK_AREA),
        ("evidence", &entry.evidence, MAX_COVERAGE_EVIDENCE),
        ("reason", &entry.reason, MAX_COVERAGE_REASON),
    ] {
        if value.chars().count() > limit {
            return Err(CoverageError::InvalidEntry(format!(
                "{name} too long (max {limit})"
            )));
        }
    }
    Ok(entry)
}

/// A negative outcome closes the cell only when it carries evidence or a reason.
pub fn frontier_state_for_outcome(entry: &CoverageEntry) -> &'static str {
    match entry.outcome.trim().to_lowercase().as_str() {
        OUTCOME_REPORTED => FRONTIER_STATE_VULNERABLE,
        OUTCOME_NO_ISSUE_FOUND if !entry.evidence.trim().is_empty() => {
            FRONTIER_STATE_VERIFIED_CLEAN
        }
        OUTCOME_RULED_OUT | OUTCOME_NOT_APPLICABLE if !entry.reason.trim().is_empty() => {
            FRONTIER_STATE_OUT_OF_SCOPE
        }
        _ => FRONTIER_STATE_UNTESTED,
    }
}

fn actor_scoped(risk: &str) -> bool {
    matches!(
        risk,
        "authn_authz"
            | "authn_bypass"
            | "session_mgmt"
            | "idor_bola"
            | "privilege_escalation"
            | "csrf_cors"
    )
}

pub fn is_actor_scoped_risk_area(risk: &str) -> bool {
    actor_scoped(&normalize_risk_area(risk))
}

fn risk_priority(risk: &str) -> u8 {
    match normalize_risk_area(risk).as_str() {
        "route_discovery" | "subdomain_asset" | "port_service" | "js_static_secrets" => 0,
        risk if actor_scoped(risk) => 1,
        "injection" | "sqli" | "xss" | "ssrf" | "business_logic" | "misconfig" => 2,
        _ => 3,
    }
}

/// Open cells rank by state, then workflow stage, risk class, surface, and actor.
pub fn build_frontier_summary(
    mode: &str,
    profile: &str,
    risk_classes: &[String],
    cells: &[FrontierCell],
    top_n: i64,
) -> CoverageFrontierReport {
    let mut counts_by_state = HashMap::new();
    let mut open = Vec::new();
    for cell in cells {
        *counts_by_state.entry(cell.state.clone()).or_insert(0) += 1;
        if matches!(
            cell.state.as_str(),
            FRONTIER_STATE_UNTESTED | FRONTIER_STATE_RUNNING
        ) {
            open.push(cell);
        }
    }
    let open_count = open.len() as i64;
    let total_count = cells.len() as i64;
    open.sort_by_key(|c| {
        (
            c.state != FRONTIER_STATE_UNTESTED,
            risk_priority(&c.risk_area),
            c.risk_area.as_str(),
            c.surface.as_str(),
            c.actor.as_str(),
        )
    });
    let limit = if top_n <= 0 {
        10
    } else {
        usize::try_from(top_n).unwrap_or(usize::MAX)
    };
    CoverageFrontierReport {
        task_mode: if mode.is_empty() {
            TASK_MODE_GOAL
        } else {
            mode
        }
        .into(),
        profile: profile.into(),
        risk_classes: risk_classes.to_vec(),
        counts_by_state,
        open_count,
        total_count,
        capped: total_count >= MAX_FRONTIER_CELLS_PER_TASK,
        top_uncovered: open.into_iter().take(limit).cloned().collect(),
    }
}

/// Only agent records close classes; absence of a finding never closes one.
pub fn build_coverage_ledger(
    entries: Vec<CoverageEntry>,
    mandatory: &[String],
    completeness: CoverageCompleteness,
) -> CoverageLedger {
    let mut examined = HashSet::new();
    let mut entry_gaps = Vec::new();
    for entry in &entries {
        examined.insert(normalize_risk_area(&entry.risk_area));
        let kind = match entry.outcome.as_str() {
            OUTCOME_NEEDS_FOLLOW_UP => GAP_NEEDS_FOLLOW_UP,
            OUTCOME_NO_ISSUE_FOUND if entry.evidence.trim().is_empty() => GAP_MISSING_EVIDENCE,
            OUTCOME_RULED_OUT | OUTCOME_NOT_APPLICABLE if entry.reason.trim().is_empty() => {
                GAP_MISSING_REASON
            }
            _ => continue,
        };
        entry_gaps.push(CoverageGap {
            kind: kind.into(),
            surface: entry.surface.clone(),
            risk_area: entry.risk_area.clone(),
        });
    }
    let unexamined: Vec<_> = mandatory
        .iter()
        .map(|s| normalize_risk_area(s))
        .filter(|s| !s.is_empty() && !examined.contains(s))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let gaps = unexamined
        .iter()
        .map(|risk| CoverageGap {
            kind: GAP_UNRECORDED_RISK_CLASS.into(),
            surface: String::new(),
            risk_area: risk.clone(),
        })
        .chain(entry_gaps)
        .collect();
    CoverageLedger {
        entries,
        gaps,
        unexamined,
        findings_by_class: HashMap::new(),
        completeness,
    }
}

/// A run is complete only when it ends normally, not on a budget or deadline.
pub fn coverage_completeness_for(
    status: &str,
    paused: bool,
    budget: bool,
    past_deadline: bool,
) -> CoverageCompleteness {
    let state = if budget {
        END_REASON_BUDGET
    } else if status == "timeout" || (status == "done" && past_deadline) {
        "timeout"
    } else if status == "failed" {
        "aborted"
    } else if paused || status == "paused" {
        "paused"
    } else if status != "done" {
        "in_progress"
    } else {
        "complete"
    };
    let complete = state == "complete";
    let caveat = if complete {
        "Run ended normally. Classes listed as unexamined were not tested and are not clean.".into()
    } else {
        format!("Incomplete scan ({state}): the absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered.")
    };
    CoverageCompleteness {
        complete,
        state: state.into(),
        caveat,
    }
}
