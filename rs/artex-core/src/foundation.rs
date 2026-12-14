//! Shared database foundation value types and constants.
//!
//! Ported from Go: `db/logs.go` (DBLog), `db/constants.go` (exploration node
//! kinds, states, edge relations, fact subtypes), `db/constraints.go`
//! (Constraint value type), `db/db.go` (pool sizing, schema advisory-lock key,
//! PostgreSQL deadlock SQLSTATE).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Persisted backend log row (`server_logs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbLog {
    pub id: i64,
    pub created_at: DateTime<Utc>,
    pub level: String,
    pub tag: String,
    pub text: String,
}

/// One operator-authored operation constraint for a task (`task_constraints`).
///
/// `kind` is `allow` or `deny`; `origin` is `goals`, `human` or `system`
/// (defaults to `system` on insert, mirroring Go).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constraint {
    pub id: i64,
    pub kind: String,
    pub text: String,
    pub origin: String,
    pub created_at: DateTime<Utc>,
}

// --- Exploration node kinds (exploration_nodes.kind), Go db/constants.go ---

/// DEPRECATED: legacy task root; new tasks seed an origin fact
/// (`KIND_FACT` + `STATE_ORIGIN`) instead.
pub const KIND_BEGIN: &str = "begin";
/// A task objective.
pub const KIND_GOAL: &str = "goal";
/// An exploration direction (planner-generated).
pub const KIND_INTENT: &str = "intent";
/// A worker's exploration result/conclusion (incl. negative results).
pub const KIND_FACT: &str = "fact";
/// A confirmed vulnerability (report_finding), distinct from a fact.
pub const KIND_FINDING: &str = "finding";
/// A hint node.
pub const KIND_HINT: &str = "hint";
/// A compressed fold of cold intents/facts (lossless; members kept).
pub const KIND_DIGEST: &str = "digest";

// --- Node states (Go db/constants.go) ---

/// A digest is active while it renders in graph_overview.
pub const STATE_DIGEST_ACTIVE: &str = "active";
/// Major compaction retires a merged-away digest segment to superseded.
pub const STATE_DIGEST_SUPERSEDED: &str = "superseded";
/// Marks the task root fact seeded at task creation.
pub const STATE_ORIGIN: &str = "origin";
/// Marks an intent soft-deleted by the user.
pub const STATE_INTENT_DELETED: &str = "deleted";

// --- Exploration edge relations (exploration_edges.rel) ---

pub const REL_SPAWNS: &str = "spawns";
pub const REL_DERIVED_FROM: &str = "derived_from";
pub const REL_YIELDS: &str = "yields";
pub const REL_PROVES: &str = "proves";
/// digest --covers--> member; source of truth for "which digest folds node X".
pub const REL_COVERS: &str = "covers";

// --- Fact subtypes (kind=fact nodes tagged without schema change) ---

pub const FACT_SUBTYPE_HYPOTHESIS: &str = "hypothesis";
pub const FACT_SUBTYPE_CAPABILITY: &str = "capability";
pub const FACT_SUBTYPE_GATE_CONSTANT: &str = "gate_constant";
pub const FACT_SUBTYPE_TARGET_FINGERPRINT: &str = "target_fingerprint";
pub const FACT_SUBTYPE_DISCOVERY_COVERAGE: &str = "discovery_coverage";

// --- Constraint vocabulary (Go db/constraints.go) ---

pub const KIND_ALLOW: &str = "allow";
pub const KIND_DENY: &str = "deny";
pub const ORIGIN_GOALS: &str = "goals";
pub const ORIGIN_HUMAN: &str = "human";
pub const ORIGIN_SYSTEM: &str = "system";
/// Origin substituted when the caller passes an empty origin.
pub const ORIGIN_DEFAULT: &str = "system";

// --- Connection pool / coordination constants (Go db/db.go) ---

/// Schema migration advisory-lock key shared with the Go service.
pub const SCHEMA_MIGRATION_LOCK_KEY: i64 = 7_337_741_001;
/// Maximum database connections used by the production pool.
pub const MAX_OPEN_CONNECTIONS: u32 = 32;
/// Idle connection timeout (Go: SetConnMaxIdleTime 5m).
pub const CONNECTION_MAX_IDLE_SECONDS: u64 = 300;
/// Connection max lifetime (Go: SetConnMaxLifetime 30m).
pub const CONNECTION_MAX_LIFETIME_SECONDS: u64 = 1800;
/// Retry backoffs (milliseconds) for PostgreSQL deadlock during schema apply
/// (Go: schemaDeadlockRetryDelays 100ms/250ms/500ms/1s).
pub const SCHEMA_DEADLOCK_RETRY_DELAYS_MS: [u64; 4] = [100, 250, 500, 1000];
/// PostgreSQL deadlock-detection SQLSTATE (Go: pgconn.PgError.Code check).
pub const POSTGRES_DEADLOCK_SQLSTATE: &str = "40P01";
