//! Persistent archive jobs and atomic task compaction/restoration.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::poll_fn;
use std::io::{BufReader, Read, Write};

use artex_core::foundation::SCHEMA_MIGRATION_LOCK_KEY;
pub use artex_core::task_archives::{
    is_task_archive_format_supported, merge_archived_skill_stats, FindingStats, ProfileDayUsage,
    ProfileUsage, SkillStat, TaskArchiveAggregate, ARCHIVE_FAILED, ARCHIVE_QUEUED, ARCHIVE_READY,
    ARCHIVING, DELETE_FAILED, DELETE_QUEUED, DELETING, RESTORE_FAILED, RESTORE_QUEUED, RESTORING,
    TASK_ARCHIVE_FORMAT_VERSION, TASK_ARCHIVE_LEGACY_FORMAT_VERSION, TASK_ARCHIVE_LLM_RECORDS_PATH,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sqlx::{any::AnyRow, Acquire, Any, AnyConnection, Row};
use thiserror::Error;

use crate::foundation::{detect_engine, parse_db_ts, DbError, DbPool};

pub type TaskArchive = artex_core::task_archives::TaskArchive<Value>;
pub type TaskArchivePage = artex_core::task_archives::TaskArchivePage<Value>;
pub type TaskArchiveSnapshot = artex_core::task_archives::TaskArchiveSnapshot<Value>;
type JsonRow = Map<String, Value>;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("task archive not found")]
    NotFound,
    #[error("task must be paused or terminal before archiving")]
    Ineligible,
    #[error("queued task must be paused before archiving")]
    Queued,
    #[error("task is inherited by a live task: task {0}")]
    Dependent(i64),
    #[error("task archive state does not allow this operation: {0}")]
    State(String),
    #[error("task archive is required by another archive: task {0}")]
    DeleteBlocked(i64),
    #[error("task archive format is not supported: {0}")]
    FormatMismatch(String),
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, ArchiveError>;

const BLOCKER_SCOPE: &str = "FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
LEFT JOIN task_archives pending ON pending.task_id=child.id
WHERE (pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving'))";

pub async fn task_archive_blockers(pool: &DbPool) -> Result<HashMap<i64, i64>> {
    sqlx::query(&format!("SELECT relation.source_task_id, MIN(child.id) {BLOCKER_SCOPE} GROUP BY relation.source_task_id"))
        .fetch_all(pool).await?.iter().map(|row| Ok((row.try_get(0)?, row.try_get(1)?))).collect()
}

pub async fn task_archive_blocker(pool: &DbPool, task_id: i64) -> Result<i64> {
    Ok(sqlx::query_scalar::<_, Option<i64>>(&format!(
        "SELECT MIN(child.id) {BLOCKER_SCOPE} AND relation.source_task_id=$1"
    ))
    .bind(task_id)
    .fetch_one(pool)
    .await?
    .unwrap_or(0))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Engine {
    Postgres,
    Sqlite,
}

impl Engine {
    async fn detect(pool: &DbPool) -> Result<Self> {
        Ok(if detect_engine(pool).await? == "postgres" {
            Self::Postgres
        } else {
            Self::Sqlite
        })
    }

    fn pg(self, pg: &'static str, sqlite: &'static str) -> &'static str {
        match self {
            Self::Postgres => pg,
            Self::Sqlite => sqlite,
        }
    }

    fn lock(self, clause: &'static str) -> &'static str {
        self.pg(clause, "")
    }

    fn json(self, index: usize, kind: &str) -> String {
        match self {
            Self::Postgres => format!("CAST(CAST(${index} AS TEXT) AS {kind})"),
            Self::Sqlite => format!("${index}"),
        }
    }

    fn membership(self, id: &str, field: &str) -> String {
        match self {
            Self::Postgres => format!("{id}=ANY({field})"),
            Self::Sqlite => format!("{id} IN (SELECT value FROM json_each({field}))"),
        }
    }
}

fn archive_cols(e: Engine) -> String {
    let sources = e.pg(
        "CAST(array_to_json(source_task_ids) AS TEXT)",
        "source_task_ids",
    );
    format!("id,task_id,state,phase,progress,COALESCE(error,''),CAST(warnings AS TEXT),
format_version,COALESCE(archive_path,''),COALESCE(sha256,''),original_size,compressed_size,
COALESCE(task_name,''),COALESCE(task_description,''),COALESCE(task_goal,''),COALESCE(original_status,''),
category_id_snapshot,COALESCE(category_name_snapshot,''),{sources},remaining_timeout_seconds,
CAST(data_counts AS TEXT),CAST(aggregate_stats AS TEXT),CAST(archived_at AS TEXT),
CAST(requested_at AS TEXT),CAST(created_at AS TEXT),CAST(updated_at AS TEXT)")
}

fn read_json(row: &AnyRow, col: usize, fallback: Value) -> Result<Value> {
    match row.try_get::<Option<String>, _>(col)? {
        Some(s) if !s.is_empty() => Ok(serde_json::from_str(&s)?),
        _ => Ok(fallback),
    }
}

fn timestamp(row: &AnyRow, col: usize) -> Result<DateTime<Utc>> {
    Ok(parse_db_ts(&row.try_get::<String, _>(col)?)?)
}

fn optional_timestamp(row: &AnyRow, col: usize) -> Result<Option<DateTime<Utc>>> {
    row.try_get::<Option<String>, _>(col)?
        .as_deref()
        .map(parse_db_ts)
        .transpose()
        .map_err(Into::into)
}

fn scan_archive(row: AnyRow) -> Result<TaskArchive> {
    let archive_path: String = row.try_get(8)?;
    let storage = if archive_path.is_empty() {
        ""
    } else if archive_path.starts_with("s3://") {
        "s3"
    } else {
        "local"
    };
    Ok(TaskArchive {
        id: row.try_get(0)?,
        task_id: row.try_get(1)?,
        state: row.try_get(2)?,
        phase: row.try_get(3)?,
        progress: row.try_get(4)?,
        error: row.try_get(5)?,
        warnings: read_json(&row, 6, json!([]))?,
        format_version: row.try_get(7)?,
        archive_path,
        storage: storage.into(),
        sha256: row.try_get(9)?,
        original_size: row.try_get(10)?,
        compressed_size: row.try_get(11)?,
        task_name: row.try_get(12)?,
        task_description: row.try_get(13)?,
        task_goal: row.try_get(14)?,
        original_status: row.try_get(15)?,
        category_id_snapshot: row.try_get(16)?,
        category_name_snapshot: row.try_get(17)?,
        source_task_ids: serde_json::from_value::<Option<Vec<_>>>(read_json(&row, 18, json!([]))?)?
            .unwrap_or_default(),
        remaining_timeout_seconds: row.try_get(19)?,
        data_counts: read_json(&row, 20, json!({}))?,
        aggregate_stats: read_json(&row, 21, json!({}))?,
        archived_at: optional_timestamp(&row, 22)?,
        requested_at: timestamp(&row, 23)?,
        created_at: timestamp(&row, 24)?,
        updated_at: timestamp(&row, 25)?,
    })
}

async fn get_archive(pool: &DbPool, key: &str, id: i64) -> Result<Option<TaskArchive>> {
    let cols = archive_cols(Engine::detect(pool).await?);
    sqlx::query(&format!("SELECT {cols} FROM task_archives WHERE {key}=$1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(scan_archive)
        .transpose()
}

pub async fn get_task_archive(pool: &DbPool, id: i64) -> Result<Option<TaskArchive>> {
    get_archive(pool, "id", id).await
}

pub async fn get_task_archive_by_task(pool: &DbPool, task_id: i64) -> Result<Option<TaskArchive>> {
    get_archive(pool, "task_id", task_id).await
}

pub async fn list_task_archives(
    pool: &DbPool,
    search: &str,
    state: &str,
    page: i64,
    size: i64,
) -> Result<TaskArchivePage> {
    let e = Engine::detect(pool).await?;
    let page = page.max(1);
    let size = if (1..=100).contains(&size) { size } else { 20 };
    let search = search.trim();
    let state = state.trim();
    let like = e.pg("ILIKE", "LIKE");
    let filter = format!("WHERE ($1='' OR CAST(task_id AS TEXT) {like} '%'||$1||'%' OR task_name {like} '%'||$1||'%' OR task_description {like} '%'||$1||'%') AND ($2='' OR state=$2)");
    let total = sqlx::query_scalar(&format!("SELECT count(*) FROM task_archives {filter}"))
        .bind(search)
        .bind(state)
        .fetch_one(pool)
        .await?;
    let cols = archive_cols(e);
    let items = sqlx::query(&format!(
        "SELECT {cols} FROM task_archives {filter}
ORDER BY COALESCE(archived_at,requested_at) DESC,id DESC LIMIT $3 OFFSET $4"
    ))
    .bind(search)
    .bind(state)
    .bind(size)
    .bind((page - 1).saturating_mul(size))
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(scan_archive)
    .collect::<Result<_>>()?;
    Ok(TaskArchivePage {
        items,
        total,
        page,
        size,
    })
}

async fn archive_sources(conn: &mut AnyConnection, task_id: i64) -> Result<Vec<i64>> {
    Ok(sqlx::query_scalar("SELECT source_task_id FROM task_relations WHERE task_id=$1 ORDER BY created_at,source_task_id")
        .bind(task_id).fetch_all(conn).await?)
}

pub async fn queue_task_archive(pool: &DbPool, task_id: i64) -> Result<TaskArchive> {
    let e = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let lock = e.lock(" FOR UPDATE OF t");
    let row = sqlx::query(&format!("SELECT COALESCE(t.name,''),t.description,t.goal,t.status,
t.category_id,COALESCE(c.name,''),CASE WHEN t.paused THEN 1 ELSE 0 END,CASE WHEN t.queued THEN 1 ELSE 0 END,CAST(t.deadline_at AS TEXT)
FROM tasks t LEFT JOIN task_categories c ON c.id=t.category_id WHERE t.id=$1 AND t.deleted_at IS NULL{lock}"))
        .bind(task_id).fetch_optional(&mut *tx).await?.ok_or(ArchiveError::NotFound)?;
    let status: String = row.try_get(3)?;
    let paused = row.try_get::<i64, _>(6)? != 0;
    if row.try_get::<i64, _>(7)? != 0 {
        return Err(ArchiveError::Queued);
    }
    if !paused && !matches!(status.as_str(), "done" | "failed" | "timeout") {
        return Err(ArchiveError::Ineligible);
    }
    if let Some(id) = sqlx::query_scalar(&format!(
        "SELECT child.id {BLOCKER_SCOPE} AND relation.source_task_id=$1 LIMIT 1"
    ))
    .bind(task_id)
    .fetch_optional(&mut *tx)
    .await?
    {
        return Err(ArchiveError::Dependent(id));
    }
    let sources = archive_sources(&mut tx, task_id).await?;
    let remaining = if paused {
        optional_timestamp(&row, 8)?
            .map_or(0, |deadline| (deadline - Utc::now()).num_seconds().max(0))
    } else {
        0
    };
    let src = e.json(10, "BIGINT[]");
    let sources = if e == Engine::Postgres {
        pg_array(&sources)
    } else {
        serde_json::to_string(&sources)?
    };
    sqlx::query(&format!("INSERT INTO task_archives(task_id,state,phase,progress,error,warnings,format_version,task_name,
 task_description,task_goal,original_status,category_id_snapshot,category_name_snapshot,source_task_ids,remaining_timeout_seconds,requested_at)
VALUES ($1,$2,'queued',0,'','[]',$3,$4,$5,$6,$7,$8,$9,{src},$11,CURRENT_TIMESTAMP)
ON CONFLICT (task_id) DO UPDATE SET
 state=EXCLUDED.state,phase='queued',progress=0,error='',format_version=EXCLUDED.format_version,requested_at=CURRENT_TIMESTAMP
WHERE task_archives.state='archive_failed'"))
        .bind(task_id).bind(ARCHIVE_QUEUED).bind(TASK_ARCHIVE_FORMAT_VERSION)
        .bind(row.try_get::<String,_>(0)?).bind(row.try_get::<String,_>(1)?).bind(row.try_get::<String,_>(2)?)
        .bind(status).bind(row.try_get::<Option<i64>,_>(4)?).bind(row.try_get::<String,_>(5)?)
        .bind(sources).bind(remaining).execute(&mut *tx).await?;
    let cols = archive_cols(e);
    let item = scan_archive(
        sqlx::query(&format!(
            "SELECT {cols} FROM task_archives WHERE task_id=$1"
        ))
        .bind(task_id)
        .fetch_one(&mut *tx)
        .await?,
    )?;
    if !matches!(item.state.as_str(), ARCHIVE_QUEUED | ARCHIVE_FAILED) {
        return Err(ArchiveError::State(format!("current state {}", item.state)));
    }
    tx.commit().await?;
    Ok(item)
}

pub async fn queue_task_archive_restore(pool: &DbPool, id: i64) -> Result<TaskArchive> {
    let cols = archive_cols(Engine::detect(pool).await?);
    scan_archive(sqlx::query(&format!("UPDATE task_archives SET state=$2,phase='queued',progress=0,error='',requested_at=CURRENT_TIMESTAMP
WHERE id=$1 AND state IN ('ready','restore_failed') RETURNING {cols}"))
        .bind(id).bind(RESTORE_QUEUED).fetch_optional(pool).await?
        .ok_or_else(|| ArchiveError::State("not ready or restore_failed".into()))?)
}

pub async fn queue_task_archive_delete(pool: &DbPool, id: i64) -> Result<TaskArchive> {
    let e = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let lock = e.lock(" FOR UPDATE");
    let task_id = sqlx::query_scalar::<_, i64>(&format!("SELECT task_id FROM task_archives WHERE id=$1 AND state IN ('ready','delete_failed'){lock}"))
        .bind(id).fetch_optional(&mut *tx).await?.ok_or_else(|| ArchiveError::State("not ready or delete_failed".into()))?;
    check_delete_dependencies(&mut tx, e, id, task_id, true).await?;
    let cols = archive_cols(e);
    let item = scan_archive(sqlx::query(&format!("UPDATE task_archives SET state=$2,phase='queued',progress=0,error='',requested_at=CURRENT_TIMESTAMP WHERE id=$1 RETURNING {cols}"))
        .bind(id).bind(DELETE_QUEUED).fetch_one(&mut *tx).await?)?;
    tx.commit().await?;
    Ok(item)
}

async fn check_delete_dependencies(
    conn: &mut AnyConnection,
    e: Engine,
    id: i64,
    task_id: i64,
    queue: bool,
) -> Result<()> {
    let membership = e.membership("$2", "source_task_ids");
    let scope = if queue {
        "AND state NOT IN ('delete_queued','deleting')"
    } else {
        ""
    };
    if let Some(other) = sqlx::query_scalar(&format!(
        "SELECT task_id FROM task_archives WHERE id<>$1 AND {membership} {scope} LIMIT 1"
    ))
    .bind(id)
    .bind(task_id)
    .fetch_optional(conn)
    .await?
    {
        return Err(ArchiveError::DeleteBlocked(other));
    }
    Ok(())
}

pub async fn recover_task_archive_jobs(pool: &DbPool) -> Result<()> {
    sqlx::query("UPDATE task_archives SET
state=CASE state WHEN 'archiving' THEN 'archive_failed' WHEN 'restoring' THEN 'restore_queued' WHEN 'deleting' THEN 'delete_queued' ELSE state END,
phase='interrupted',error=CASE WHEN state='archiving' THEN 'the previous archive process exited abnormally; please retry manually' ELSE '' END
WHERE state IN ('archiving','restoring','deleting')").execute(pool).await?;
    Ok(())
}

pub async fn claim_task_archive_job(pool: &DbPool) -> Result<Option<TaskArchive>> {
    let e = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let lock = e.lock(" FOR UPDATE SKIP LOCKED");
    let Some(row) = sqlx::query(&format!("SELECT id,state FROM task_archives WHERE state IN ('archive_queued','restore_queued','delete_queued') ORDER BY requested_at,id LIMIT 1{lock}"))
        .fetch_optional(&mut *tx).await? else { return Ok(None); };
    let state: String = row.try_get(1)?;
    let active = match state.as_str() {
        ARCHIVE_QUEUED => ARCHIVING,
        RESTORE_QUEUED => RESTORING,
        DELETE_QUEUED => DELETING,
        _ => return Err(ArchiveError::State(state)),
    };
    let cols = archive_cols(e);
    let item = scan_archive(sqlx::query(&format!("UPDATE task_archives SET state=$2,phase='starting',progress=1,error='' WHERE id=$1 RETURNING {cols}"))
        .bind(row.try_get::<i64,_>(0)?).bind(active).fetch_one(&mut *tx).await?)?;
    tx.commit().await?;
    Ok(Some(item))
}

pub async fn update_task_archive_progress(
    pool: &DbPool,
    id: i64,
    phase: &str,
    progress: i64,
) -> Result<()> {
    sqlx::query("UPDATE task_archives SET phase=$2,progress=$3 WHERE id=$1")
        .bind(id)
        .bind(phase)
        .bind(progress.clamp(0, 100))
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn append_task_archive_warning(pool: &DbPool, id: i64, warning: &str) -> Result<()> {
    if warning.trim().is_empty() {
        return Ok(());
    }
    let sql = Engine::detect(pool).await?.pg(
        "UPDATE task_archives SET warnings=warnings || jsonb_build_array(CAST($2 AS TEXT)) WHERE id=$1",
        "UPDATE task_archives SET warnings=json_insert(warnings,'$[#]',$2) WHERE id=$1",
    );
    sqlx::query(sql)
        .bind(id)
        .bind(warning)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn is_task_archive_restored(pool: &DbPool, id: i64) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, i64>(
        "SELECT CASE WHEN task.deleted_at IS NULL AND task.archived_at IS NULL THEN 1 ELSE 0 END
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id WHERE archive.id=$1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or(ArchiveError::NotFound)?
        != 0)
}

pub async fn fail_task_archive_job(
    pool: &DbPool,
    id: i64,
    active_state: &str,
    cause: Option<&str>,
) -> Result<()> {
    let failed = match active_state {
        ARCHIVING => ARCHIVE_FAILED,
        RESTORING => RESTORE_FAILED,
        DELETING => DELETE_FAILED,
        _ => {
            return Err(ArchiveError::Invalid(format!(
                "unknown active archive state {active_state:?}"
            )))
        }
    };
    sqlx::query(
        "UPDATE task_archives SET state=$2,phase='failed',error=$3 WHERE id=$1 AND state=$4",
    )
    .bind(id)
    .bind(failed)
    .bind(cause.unwrap_or("unknown archive failure"))
    .bind(active_state)
    .execute(pool)
    .await?;
    Ok(())
}

// PostgreSQL array values cross the Any boundary as their text representation.
fn pg_array(ids: &[i64]) -> String {
    format!(
        "{{{}}}",
        ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
    )
}

const DREAMER_TABLES: [&str; 3] = [
    "task_dreamer_state",
    "task_dreamer_activity",
    "task_dreamer_batches",
];
const DREAMER_STATE: &str = "SELECT task_id,enabled,revision,cursor_id,
'' AS lease_token,NULL AS lease_until,next_at,budget_day,passes_today,
input_tokens,output_tokens,last_error,last_run_at FROM task_dreamer_state WHERE task_id=$1";

const ASSET_SOURCES: &str =
    "UNION SELECT link.asset_id FROM task_asset_links link WHERE link.task_id=$1
UNION SELECT anchor.asset_id FROM exploration_anchors anchor
JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=$2";

fn asset_ids(e: Engine) -> String {
    let member = e.membership("$1", "task_ids");
    let findings = e.pg(
        "SELECT CAST(value AS BIGINT) FROM findings finding
CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(finding.asset_ids)='array' THEN finding.asset_ids ELSE '[]'::jsonb END) value
WHERE finding.task_id=$1 AND value ~ '^[0-9]+$'",
        "SELECT CAST(value AS INTEGER) FROM findings finding,json_each(CASE WHEN json_type(finding.asset_ids)='array' THEN finding.asset_ids ELSE '[]' END)
WHERE finding.task_id=$1 AND CAST(value AS TEXT)<>'' AND CAST(value AS TEXT) NOT GLOB '*[^0-9]*'",
    );
    format!("SELECT id FROM assets WHERE {member} {ASSET_SOURCES} UNION {findings}")
}

fn other_asset_owners(e: Engine) -> String {
    let member = e.membership("task.id", "asset.task_ids");
    format!("EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND {member})
OR EXISTS (SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
JOIN tasks task ON task.exploration_id=node.exploration_id
WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL)")
}

#[derive(Clone, Copy)]
enum Scope {
    Task,
    Exploration,
    TaskText,
    TaskAndExploration,
    TaskTextAndExploration,
}

const SNAPSHOT_QUERIES: &[(&str, &str, Scope)] = &[
    ("tasks", "SELECT * FROM tasks WHERE id=$1", Scope::Task),
    ("explorations", "SELECT * FROM explorations WHERE id=$1", Scope::Exploration),
    ("exploration_nodes", "SELECT * FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id", Scope::Exploration),
    ("exploration_edges", "SELECT * FROM exploration_edges WHERE exploration_id=$1 ORDER BY src_id,dst_id", Scope::Exploration),
    ("exploration_anchors", "SELECT anchor.* FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id WHERE node.exploration_id=$1 ORDER BY node_id,asset_id", Scope::Exploration),
    ("task_constraints", "SELECT * FROM task_constraints WHERE exploration_id=$1 ORDER BY id", Scope::Exploration),
    ("activity", "SELECT * FROM activity WHERE exploration_id=$1 ORDER BY id", Scope::Exploration),
    ("task_relations", "SELECT * FROM task_relations WHERE task_id=$1 ORDER BY created_at,source_task_id", Scope::Task),
    ("task_asset_links", "SELECT * FROM task_asset_links WHERE task_id=$1 ORDER BY asset_id", Scope::Task),
    ("task_llm_profiles", "SELECT * FROM task_llm_profiles WHERE task_id=$1 ORDER BY position", Scope::Task),
    ("task_dreamer_state", DREAMER_STATE, Scope::Task),
    ("task_dreamer_activity", "SELECT * FROM task_dreamer_activity WHERE task_id=$1 ORDER BY activity_id", Scope::Task),
    ("task_dreamer_batches", "SELECT * FROM task_dreamer_batches WHERE task_id=$1 ORDER BY id", Scope::Task),
    ("task_scope", "SELECT * FROM task_scope WHERE task_id=$1 ORDER BY id", Scope::Task),
    ("findings", "SELECT * FROM findings WHERE task_id=$1 ORDER BY id", Scope::Task),
    ("finding_traffic_bindings", "SELECT b.* FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE f.task_id=$1 ORDER BY b.finding_id,b.position,b.id", Scope::Task),
    ("traffic_evidence_snapshots", "SELECT s.* FROM traffic_evidence_snapshots s WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id WHERE b.snapshot_id=s.id AND f.task_id=$1) ORDER BY s.id", Scope::Task),
    ("llm_records", "SELECT * FROM llm_records WHERE COALESCE(task_id,'')=$1 ORDER BY id", Scope::TaskText),
    ("llm_usage", "SELECT * FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2 ORDER BY id", Scope::TaskTextAndExploration),
    ("skill_usage", "SELECT * FROM skill_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id", Scope::TaskAndExploration),
    ("tool_usage", "SELECT * FROM tool_usage WHERE task_id=$1 OR exploration_id=$2 ORDER BY id", Scope::TaskAndExploration),
    ("intercept_pending", "SELECT * FROM intercept_pending WHERE COALESCE(task_id,'')=$1 ORDER BY id", Scope::TaskText),
    ("side_question_sessions", "SELECT * FROM side_question_sessions WHERE task_id=$1 ORDER BY session_key", Scope::Task),
    ("side_question_requests", "SELECT r.* FROM side_question_requests r JOIN side_question_sessions s ON s.session_key=r.session_key WHERE s.task_id=$1 ORDER BY r.ordinal", Scope::Task),
];

fn scoped_query(
    sql: &str,
    scope: Scope,
    task_id: i64,
    exp_id: i64,
) -> sqlx::query::Query<'_, Any, sqlx::any::AnyArguments<'_>> {
    let query = sqlx::query(sql);
    match scope {
        Scope::Task => query.bind(task_id),
        Scope::Exploration => query.bind(exp_id),
        Scope::TaskText => query.bind(task_id.to_string()),
        Scope::TaskAndExploration => query.bind(task_id).bind(exp_id),
        Scope::TaskTextAndExploration => query.bind(task_id.to_string()).bind(exp_id),
    }
}

fn identifier(column: &str) -> String {
    format!("\"{}\"", column.replace('"', "\"\""))
}
fn literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

async fn sqlite_columns(conn: &mut AnyConnection, table: &str) -> Result<Vec<(String, String)>> {
    let cols = sqlx::query("SELECT name,type FROM pragma_table_info($1) ORDER BY cid")
        .bind(table)
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|r| Ok((r.try_get(0)?, r.try_get(1)?)))
        .collect::<Result<Vec<_>>>()?;
    if cols.is_empty() {
        return Err(ArchiveError::Invalid(format!(
            "missing archive table {table}"
        )));
    }
    Ok(cols)
}

struct SnapshotSelect<'a> {
    table: &'a str,
    inner: &'a str,
    scope: Scope,
}

// Fetch incrementally; a streamed table never gets collected in memory or in a PostgreSQL JSONB aggregate.
async fn snapshot_rows(
    conn: &mut AnyConnection,
    e: Engine,
    select: SnapshotSelect<'_>,
    task_id: i64,
    exp_id: i64,
    mut writer: Option<&mut (dyn Write + Send)>,
) -> Result<(Value, i64)> {
    let SnapshotSelect {
        table,
        inner,
        scope,
    } = select;
    let expr = if e == Engine::Postgres {
        "CAST(row_to_json(row_data) AS TEXT)".into()
    } else {
        let fields: Vec<_> = sqlite_columns(conn, table)
            .await?
            .into_iter()
            .map(|(name, kind)| {
                let col = identifier(&name);
                let kind = kind.to_ascii_uppercase();
                let value = match kind.as_str() {
                    "JSON" | "JSONB" => format!("json({col})"),
                    "BOOL" | "BOOLEAN" => {
                        format!("json(CASE {col} WHEN 1 THEN 'true' WHEN 0 THEN 'false' END)")
                    }
                    _ => col,
                };
                format!("{},{value}", literal(&name))
            })
            .collect();
        format!("json_object({})", fields.join(","))
    };
    let sql = format!("SELECT {expr} FROM ({inner}) row_data");
    let mut rows = scoped_query(&sql, scope, task_id, exp_id).fetch(conn);
    let mut values = Vec::new();
    let mut count = 0;
    while let Some(row) = poll_fn(|cx| rows.as_mut().poll_next(cx)).await {
        let text: String = row?.try_get(0)?;
        if let Some(out) = writer.as_deref_mut() {
            out.write_all(text.as_bytes())?;
            out.write_all(b"\n")?;
        } else {
            values.push(serde_json::from_str(&text)?);
        }
        count += 1;
    }
    Ok((Value::Array(values), count))
}

pub async fn snapshot_task_archive(pool: &DbPool, task_id: i64) -> Result<TaskArchiveSnapshot> {
    snapshot_archive(pool, task_id, None).await
}

pub async fn snapshot_task_archive_with_llm_records(
    pool: &DbPool,
    task_id: i64,
    writer: &mut (dyn Write + Send),
) -> Result<TaskArchiveSnapshot> {
    snapshot_archive(pool, task_id, Some(writer)).await
}

async fn snapshot_archive(
    pool: &DbPool,
    task_id: i64,
    mut writer: Option<&mut (dyn Write + Send)>,
) -> Result<TaskArchiveSnapshot> {
    let e = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    if e == Engine::Postgres {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
    }
    coordinate(&mut tx, e).await?;
    let exp_id =
        sqlx::query_scalar("SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL")
            .bind(task_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ArchiveError::NotFound)?;
    let mut tables = BTreeMap::new();
    let mut data_counts = BTreeMap::new();
    let mut streamed_tables = BTreeMap::new();
    let asset_sql = format!(
        "SELECT asset.* FROM assets asset WHERE asset.id IN ({}) ORDER BY asset.id",
        asset_ids(e)
    );
    for &(table, inner, scope) in SNAPSHOT_QUERIES.iter().chain(std::iter::once(&(
        "assets",
        asset_sql.as_str(),
        Scope::TaskAndExploration,
    ))) {
        let output = if table == "llm_records" {
            if writer.is_some() {
                streamed_tables.insert(table.into(), TASK_ARCHIVE_LLM_RECORDS_PATH.into());
            }
            writer.take()
        } else {
            None
        };
        let (value, count) = snapshot_rows(
            &mut tx,
            e,
            SnapshotSelect {
                table,
                inner,
                scope,
            },
            task_id,
            exp_id,
            output,
        )
        .await?;
        tables.insert(table.into(), value);
        data_counts.insert(table.into(), count);
    }
    let mut hosts = BTreeSet::new();
    if let Some(rows) = tables.get("assets").and_then(Value::as_array) {
        for row in rows {
            add_hosts(&mut hosts, &row["domain"], &row["ip"], &row["url"]);
        }
    }
    let exclusive_hosts = exclusive_hosts(&mut tx, e, task_id, exp_id).await?;
    let owners = other_asset_owners(e);
    let candidates = asset_ids(e);
    let exclusive_asset_ids = sqlx::query_scalar(&format!(
        "WITH candidate AS ({candidates})
SELECT asset.id FROM assets asset JOIN candidate ON candidate.id=asset.id
WHERE asset.company_id IS NULL AND NOT ({owners}) ORDER BY asset.id"
    ))
    .bind(task_id)
    .bind(exp_id)
    .fetch_all(&mut *tx)
    .await?;
    let source_task_ids = archive_sources(&mut tx, task_id).await?;
    let aggregate_stats = task_archive_aggregates(&mut tx, e, task_id, exp_id).await?;
    tx.commit().await?;
    Ok(TaskArchiveSnapshot {
        format_version: TASK_ARCHIVE_FORMAT_VERSION,
        created_at: Utc::now(),
        task_id,
        exploration_id: exp_id,
        source_task_ids,
        hosts: hosts.into_iter().collect(),
        exclusive_hosts,
        exclusive_asset_ids,
        tables,
        streamed_tables,
        data_counts,
        aggregate_stats,
    })
}

fn url_authority(raw: &str) -> Option<(&str, &str, &str)> {
    let (prefix, tail) = if let Some(tail) = raw.strip_prefix("//") {
        ("//", tail)
    } else {
        let (i, tail) = raw.split_once("://")?;
        (&raw[..i.len() + 3], tail)
    };
    let end = tail.find(['/', '?', '#']).unwrap_or(tail.len());
    let (authority, suffix) = tail.split_at(end);
    let host = authority.rsplit('@').next()?;
    Some((prefix, host, suffix))
}

fn normalize_url(raw: &str) -> String {
    let Some((prefix, host, suffix)) = url_authority(raw) else {
        return raw.to_owned();
    };
    // Match Go net/url's host case fold and HTTP root-slash normalization without
    // applying WHATWG URL transformations (e.g. default-port removal).
    let suffix = if suffix == "/" { "" } else { suffix };
    format!("{}{}{suffix}", prefix.to_lowercase(), host.to_lowercase())
}

fn url_hostname(raw: &str) -> &str {
    let Some((_, authority, _)) = url_authority(raw) else {
        return "";
    };
    if let Some(ipv6) = authority
        .strip_prefix('[')
        .and_then(|host| host.split_once(']'))
    {
        return ipv6.0;
    }
    authority.split(':').next().unwrap_or_default()
}

fn add_hosts(hosts: &mut BTreeSet<String>, domain: &Value, ip: &Value, url: &Value) {
    for raw in [
        domain.as_str().unwrap_or_default(),
        ip.as_str().unwrap_or_default(),
        url_hostname(url.as_str().unwrap_or_default()),
    ] {
        if !raw.trim().is_empty() {
            hosts.insert(raw.trim().to_lowercase());
        }
    }
}

async fn exclusive_hosts(
    conn: &mut AnyConnection,
    e: Engine,
    task_id: i64,
    exp_id: i64,
) -> Result<Vec<String>> {
    let member = e.membership("$1", "task_ids");
    let owners = other_asset_owners(e);
    let rows = sqlx::query(&format!("WITH current_assets AS (
SELECT id FROM assets WHERE {member}
UNION SELECT ea.asset_id FROM exploration_anchors ea JOIN exploration_nodes n ON n.id=ea.node_id WHERE n.exploration_id=$2)
SELECT COALESCE(asset.domain,''),COALESCE(asset.ip,''),COALESCE(asset.url,''),1
FROM assets asset JOIN current_assets c ON c.id=asset.id
UNION ALL SELECT COALESCE(asset.domain,''),COALESCE(asset.ip,''),COALESCE(asset.url,''),0
FROM assets asset WHERE {owners}"))
        .bind(task_id).bind(exp_id).fetch_all(conn).await?;
    let (mut candidates, mut protected) = (BTreeSet::new(), BTreeSet::new());
    for r in rows {
        let hosts = if r.try_get::<i64, _>(3)? == 1 {
            &mut candidates
        } else {
            &mut protected
        };
        add_hosts(
            hosts,
            &json!(r.try_get::<String, _>(0)?),
            &json!(r.try_get::<String, _>(1)?),
            &json!(r.try_get::<String, _>(2)?),
        );
    }
    Ok(candidates.difference(&protected).cloned().collect())
}

async fn task_archive_aggregates(
    conn: &mut AnyConnection,
    e: Engine,
    task_id: i64,
    exp_id: i64,
) -> Result<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    let totals = "CAST(COALESCE(sum(input_tokens),0) AS BIGINT),CAST(COALESCE(sum(output_tokens),0) AS BIGINT),CAST(COALESCE(sum(cache_read),0) AS BIGINT)";
    let write = "CAST(COALESCE(sum(cache_write),0) AS BIGINT)";
    let usage = "FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2";
    let row = sqlx::query(&format!("SELECT count(*),{totals},{write} {usage}"))
        .bind(task_id.to_string())
        .bind(exp_id)
        .fetch_one(&mut *conn)
        .await?;
    out.insert("tokens".into(), json!({"calls": row.try_get::<i64,_>(0)?, "input_tokens": row.try_get::<i64,_>(1)?,
        "output_tokens": row.try_get::<i64,_>(2)?, "cache_read_tokens": row.try_get::<i64,_>(3)?, "cache_write_tokens": row.try_get::<i64,_>(4)?}));
    let profiles = sqlx::query(&format!(
        "SELECT COALESCE(profile_name,''),count(*),{totals},{write} {usage}
GROUP BY profile_name ORDER BY sum(input_tokens)+sum(output_tokens) DESC"
    ))
    .bind(task_id.to_string())
    .bind(exp_id)
    .fetch_all(&mut *conn)
    .await?;
    let profiles = profiles
        .into_iter()
        .map(|r| {
            Ok(ProfileUsage {
                profile_name: r.try_get(0)?,
                calls: r.try_get(1)?,
                tasks: 1,
                input_tokens: r.try_get(2)?,
                output_tokens: r.try_get(3)?,
                cache_read_tokens: r.try_get(4)?,
                cache_write_tokens: r.try_get(5)?,
                cost_eur: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    out.insert("token_profiles".into(), serde_json::to_value(profiles)?);
    let utc_day = e.pg("to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD')", "date(ts)");
    let daily = sqlx::query(&format!("SELECT COALESCE(profile_name,''),{utc_day} AS day,{totals} {usage} GROUP BY profile_name,day ORDER BY day"))
        .bind(task_id.to_string()).bind(exp_id).fetch_all(&mut *conn).await?;
    let daily = daily
        .into_iter()
        .map(|r| {
            Ok(ProfileDayUsage {
                profile_name: r.try_get(0)?,
                date: r.try_get(1)?,
                input_tokens: r.try_get(2)?,
                output_tokens: r.try_get(3)?,
                cache_read_tokens: r.try_get(4)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    out.insert("token_daily".into(), serde_json::to_value(daily)?);
    let agents = e.pg("CAST(COALESCE(jsonb_agg(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL),'[]'::jsonb) AS TEXT)",
        "json_group_array(DISTINCT agent_key) FILTER (WHERE agent_key IS NOT NULL)");
    for (key, found) in [("skill_stats", true), ("missing_skill_stats", false)] {
        let predicate = if found { "found" } else { "NOT found" };
        let rows = sqlx::query(&format!(
            "SELECT skill,count(*),{agents},CAST(max(ts) AS TEXT) FROM skill_usage
WHERE (task_id=$1 OR exploration_id=$2) AND {predicate} GROUP BY skill"
        ))
        .bind(task_id)
        .bind(exp_id)
        .fetch_all(&mut *conn)
        .await?;
        let stats = rows
            .iter()
            .map(|r| {
                Ok(SkillStat {
                    skill: r.try_get(0)?,
                    calls: r.try_get(1)?,
                    tasks: i64::from(found),
                    agents: serde_json::from_str(&r.try_get::<String, _>(2)?)?,
                    last_used: optional_timestamp(r, 3)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if found {
            let counts: BTreeMap<_, _> = stats.iter().map(|s| (&s.skill, s.calls)).collect();
            out.insert("skills".into(), serde_json::to_value(counts)?);
        }
        out.insert(key.into(), serde_json::to_value(stats)?);
    }
    for (key, sql) in [
        ("tools", "SELECT tool_key,count(*) FROM tool_usage WHERE task_id=$1 OR exploration_id=$2 GROUP BY tool_key"),
        ("findings", "SELECT COALESCE(NULLIF(severity,''),'unknown'),count(*) FROM findings WHERE task_id=$1 GROUP BY severity"),
    ] {
        let scope = if key == "tools" { Scope::TaskAndExploration } else { Scope::Task };
        let counts = scoped_query(sql, scope, task_id, exp_id).fetch_all(&mut *conn).await?.into_iter()
            .map(|r| Ok((r.try_get::<String,_>(0)?,r.try_get::<i64,_>(1)?))).collect::<Result<BTreeMap<_,_>>>()?;
        out.insert(key.into(), serde_json::to_value(counts)?);
    }
    let classes = e.pg("CAST(COALESCE(jsonb_agg(DISTINCT vulnclass) FILTER (WHERE vulnclass<>''),'[]'::jsonb) AS TEXT)",
        "json_group_array(DISTINCT vulnclass) FILTER (WHERE vulnclass<>'')");
    let r = sqlx::query(&format!("SELECT count(*),count(*) FILTER (WHERE status='pending'),
count(*) FILTER (WHERE report_state='submitted'),count(*) FILTER (WHERE report_state='accepted'),
count(*) FILTER (WHERE severity='critical'),count(*) FILTER (WHERE severity='high'),
count(*) FILTER (WHERE severity='medium'),count(*) FILTER (WHERE severity='low'),{classes} FROM findings WHERE task_id=$1"))
        .bind(task_id).fetch_one(conn).await?;
    let finding_stats = FindingStats {
        total: r.try_get(0)?,
        pending: r.try_get(1)?,
        submitted: r.try_get(2)?,
        accepted: r.try_get(3)?,
        critical: r.try_get(4)?,
        high: r.try_get(5)?,
        medium: r.try_get(6)?,
        low: r.try_get(7)?,
        vulnclasses: serde_json::from_str(&r.try_get::<String, _>(8)?)?,
    };
    out.insert("finding_stats".into(), serde_json::to_value(finding_stats)?);
    Ok(out)
}

pub async fn archived_aggregate_stats(pool: &DbPool) -> Result<Vec<Value>> {
    sqlx::query_scalar::<_, String>(
        "SELECT CAST(archive.aggregate_stats AS TEXT) FROM task_archives archive
JOIN tasks task ON task.id=archive.task_id WHERE task.archived_at IS NOT NULL",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|s| serde_json::from_str(s).map_err(Into::into))
    .collect()
}

pub async fn archived_task_aggregates(pool: &DbPool) -> Result<Vec<TaskArchiveAggregate>> {
    archived_aggregate_stats(pool)
        .await?
        .into_iter()
        .map(|v| serde_json::from_value(v).map_err(Into::into))
        .collect()
}

async fn archive_identity(conn: &mut AnyConnection, e: Engine, id: i64) -> Result<AnyRow> {
    let lock = e.lock(" FOR UPDATE OF archive,task");
    let dreamer = e.pg(
        "archive.data_counts ? 'task_dreamer_state'",
        "json_type(archive.data_counts,'$.task_dreamer_state') IS NOT NULL",
    );
    Ok(sqlx::query(&format!("SELECT archive.task_id,task.exploration_id,archive.state,CASE WHEN {dreamer} THEN 1 ELSE 0 END
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id WHERE archive.id=$1{lock}"))
        .bind(id).fetch_one(conn).await?)
}

pub async fn record_late_dreamer_usage(
    pool: &DbPool,
    task_id: i64,
    input: i64,
    output: i64,
) -> Result<()> {
    let e = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let lock = e.lock(" FOR UPDATE OF a,t");
    let archived = sqlx::query_scalar::<_, i64>(&format!(
        "SELECT CASE WHEN t.archived_at IS NOT NULL THEN 1 ELSE 0 END
FROM task_archives a JOIN tasks t ON t.id=a.task_id WHERE a.task_id=$1{lock}"
    ))
    .bind(task_id)
    .fetch_optional(&mut *tx)
    .await?
        == Some(1);
    let sql = if archived {
        e.pg(
        "UPDATE task_archives SET aggregate_stats=aggregate_stats || jsonb_build_object(
'dreamer_late_input',COALESCE(CAST(aggregate_stats->>'dreamer_late_input' AS BIGINT),0)+CAST($2 AS BIGINT),
'dreamer_late_output',COALESCE(CAST(aggregate_stats->>'dreamer_late_output' AS BIGINT),0)+CAST($3 AS BIGINT))
WHERE task_id=$1 AND data_counts->>'task_dreamer_state'='1'",
        "UPDATE task_archives SET aggregate_stats=json_set(aggregate_stats,
'$.dreamer_late_input',COALESCE(json_extract(aggregate_stats,'$.dreamer_late_input'),0)+$2,
'$.dreamer_late_output',COALESCE(json_extract(aggregate_stats,'$.dreamer_late_output'),0)+$3)
WHERE task_id=$1 AND json_extract(data_counts,'$.task_dreamer_state')=1",
    )
    } else {
        "UPDATE task_dreamer_state SET input_tokens=input_tokens+$2,output_tokens=output_tokens+$3 WHERE task_id=$1"
    };
    sqlx::query(&format!("{sql} RETURNING task_id"))
        .bind(task_id)
        .bind(input)
        .bind(output)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn complete_task_archive(
    pool: &DbPool,
    archive_id: i64,
    snapshot: &TaskArchiveSnapshot,
    archive_path: &str,
    sha256: &str,
    original_size: i64,
    compressed_size: i64,
) -> Result<()> {
    if snapshot.format_version != TASK_ARCHIVE_FORMAT_VERSION {
        return Err(ArchiveError::FormatMismatch(
            "archive snapshot version".into(),
        ));
    }
    let counts = serde_json::to_string(&snapshot.data_counts)?;
    let stats = serde_json::to_string(&snapshot.aggregate_stats)?;
    let e = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    coordinate(&mut tx, e).await?;
    let row = archive_identity(&mut tx, e, archive_id).await?;
    let task_id = row.try_get(0)?;
    let exp_id = row.try_get(1)?;
    if row.try_get::<String, _>(2)? != ARCHIVING
        || task_id != snapshot.task_id
        || exp_id != snapshot.exploration_id
    {
        return Err(ArchiveError::State(
            "archive snapshot identity/state mismatch".into(),
        ));
    }
    let inner = format!("{DREAMER_STATE}{}", e.lock(" FOR UPDATE"));
    let (current, _) = snapshot_rows(
        &mut tx,
        e,
        SnapshotSelect {
            table: DREAMER_TABLES[0],
            inner: &inner,
            scope: Scope::Task,
        },
        task_id,
        exp_id,
        None,
    )
    .await?;
    if snapshot.tables.get(DREAMER_TABLES[0]) != Some(&current) {
        return Err(ArchiveError::State(
            "Dreamer settings changed during archive".into(),
        ));
    }
    for table in DREAMER_TABLES {
        if !snapshot.tables.contains_key(table) {
            return Err(ArchiveError::FormatMismatch(format!("missing {table}")));
        }
        let affected = sqlx::query(&format!("DELETE FROM {table} WHERE task_id=$1"))
            .bind(task_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if i64::try_from(affected).ok()
            != Some(snapshot.data_counts.get(table).copied().unwrap_or(0))
        {
            return Err(ArchiveError::State(format!(
                "{table} changed during archive"
            )));
        }
    }
    if let Some(id) = sqlx::query_scalar("SELECT child.id FROM task_relations relation JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL WHERE relation.source_task_id=$1 LIMIT 1")
        .bind(task_id).fetch_optional(&mut *tx).await? { return Err(ArchiveError::Dependent(id)); }
    if e == Engine::Postgres {
        sqlx::query("LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
    }
    for (sql, scope) in [
        (
            "DELETE FROM intercept_pending WHERE COALESCE(task_id,'')=$1",
            Scope::TaskText,
        ),
        (
            "DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1",
            Scope::TaskText,
        ),
        (
            "DELETE FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2",
            Scope::TaskTextAndExploration,
        ),
        (
            "DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2",
            Scope::TaskAndExploration,
        ),
        (
            "DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2",
            Scope::TaskAndExploration,
        ),
        (
            "DELETE FROM side_question_sessions WHERE task_id=$1",
            Scope::Task,
        ),
        ("DELETE FROM findings WHERE task_id=$1", Scope::Task),
        (
            "DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1",
            Scope::Task,
        ),
        ("DELETE FROM task_asset_links WHERE task_id=$1", Scope::Task),
        (
            "DELETE FROM task_llm_profiles WHERE task_id=$1",
            Scope::Task,
        ),
        ("DELETE FROM task_scope WHERE task_id=$1", Scope::Task),
        (
            "DELETE FROM planner_progress WHERE exploration_id=$1",
            Scope::Exploration,
        ),
        (
            "DELETE FROM task_constraints WHERE exploration_id=$1",
            Scope::Exploration,
        ),
        (
            "DELETE FROM activity WHERE exploration_id=$1",
            Scope::Exploration,
        ),
        (
            "DELETE FROM exploration_nodes WHERE exploration_id=$1",
            Scope::Exploration,
        ),
    ] {
        scoped_query(sql, scope, task_id, exp_id)
            .execute(&mut *tx)
            .await?;
    }
    let remove = e.pg("UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)",
        "UPDATE assets SET task_ids=(SELECT json_group_array(value) FROM json_each(task_ids) WHERE value<>$1) WHERE $1 IN (SELECT value FROM json_each(task_ids))");
    sqlx::query(remove).bind(task_id).execute(&mut *tx).await?;
    if !snapshot.exclusive_asset_ids.is_empty() {
        let array = e.json(2, "BIGINT[]");
        let member = e.membership("asset.id", &array);
        let owners = other_asset_owners(e);
        let ids = if e == Engine::Postgres {
            pg_array(&snapshot.exclusive_asset_ids)
        } else {
            serde_json::to_string(&snapshot.exclusive_asset_ids)?
        };
        sqlx::query(&format!("DELETE FROM assets AS asset WHERE {member} AND asset.company_id IS NULL AND NOT ({owners})"))
            .bind(task_id).bind(ids).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE explorations SET description='',goal='',status='open' WHERE id=$1")
        .bind(exp_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE tasks SET name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,company_id=NULL,parent_ref=NULL,
timeout_seconds=0,coverage_enabled=true,pinned_at=NULL,first_run_at=NULL,deadline_at=NULL,archived_at=CURRENT_TIMESTAMP,deleted_at=CURRENT_TIMESTAMP WHERE id=$1")
        .bind(task_id).execute(&mut *tx).await?;
    let count_bind = e.json(7, "JSONB");
    let stat_bind = e.json(8, "JSONB");
    sqlx::query(&format!("UPDATE task_archives SET state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
original_size=$5,compressed_size=$6,data_counts={count_bind},aggregate_stats={stat_bind},format_version=$9,archived_at=CURRENT_TIMESTAMP,warnings='[]' WHERE id=$1"))
        .bind(archive_id).bind(ARCHIVE_READY).bind(archive_path).bind(sha256).bind(original_size).bind(compressed_size)
        .bind(counts).bind(stats).bind(snapshot.format_version).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn complete_task_archive_restore(pool: &DbPool, archive_id: i64) -> Result<()> {
    let result = sqlx::query(
        "DELETE FROM task_archives WHERE id=$1 AND EXISTS(SELECT 1 FROM tasks task
WHERE task.id=task_archives.task_id AND task.deleted_at IS NULL AND task.archived_at IS NULL)",
    )
    .bind(archive_id)
    .execute(pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err(ArchiveError::State("task is not restored".into()));
    }
    Ok(())
}

pub async fn delete_task_archive_stub(pool: &DbPool, archive_id: i64) -> Result<()> {
    let e = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    coordinate(&mut tx, e).await?;
    let r = archive_identity(&mut tx, e, archive_id).await?;
    let task_id: i64 = r.try_get(0)?;
    let exp_id: i64 = r.try_get(1)?;
    if r.try_get::<String, _>(2)? != DELETING {
        return Err(ArchiveError::State("not deleting".into()));
    }
    check_delete_dependencies(&mut tx, e, archive_id, task_id, false).await?;
    sqlx::query("UPDATE target_pins SET status='revoked',revoked_at=CURRENT_TIMESTAMP,revoked_reason='task_deleted' WHERE task_id=$1 AND status='active'")
        .bind(task_id).execute(&mut *tx).await?;
    let audit = e.pg("audit || '{\"effective_action\":\"deny\",\"decision_reason\":\"task deleted\",\"execution_status\":\"not_executed\"}'::jsonb",
        "json_patch(audit,'{\"effective_action\":\"deny\",\"decision_reason\":\"task deleted\",\"execution_status\":\"not_executed\"}')");
    sqlx::query(&format!("UPDATE intercept_pending SET status='denied',decided_at=CURRENT_TIMESTAMP,decided_by='system',
 audit=CASE WHEN audit IS NULL THEN NULL ELSE {audit} END WHERE COALESCE(task_id,'')=$1 AND status='pending' AND target_key IS NOT NULL"))
        .bind(task_id.to_string()).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL")
        .bind(task_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM explorations WHERE id=$1")
        .bind(exp_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// At-rest traffic evidence protection, provided by the instance secret store.
/// The archive holds the stored heads; restoration authenticates the clear-text
/// content ID before sealing the heads for the destination database.
pub trait ArchiveEvidenceCodec: Sync {
    fn open(&self, column: &str, stored: &str) -> Result<String>;
    fn seal(&self, column: &str, clear: &str) -> Result<String>;
}

pub async fn restore_task_archive(
    pool: &DbPool,
    id: i64,
    snapshot: &TaskArchiveSnapshot,
    remaining: i64,
) -> Result<Vec<String>> {
    restore_archive(pool, id, snapshot, remaining, None, None).await
}

pub async fn restore_task_archive_with_llm_records(
    pool: &DbPool,
    id: i64,
    snapshot: &TaskArchiveSnapshot,
    remaining: i64,
    reader: &mut (dyn Read + Send),
) -> Result<Vec<String>> {
    restore_archive(pool, id, snapshot, remaining, Some(reader), None).await
}

pub async fn restore_task_archive_with_evidence_codec(
    pool: &DbPool,
    id: i64,
    snapshot: &TaskArchiveSnapshot,
    remaining: i64,
    reader: Option<&mut (dyn Read + Send)>,
    codec: &dyn ArchiveEvidenceCodec,
) -> Result<Vec<String>> {
    restore_archive(pool, id, snapshot, remaining, reader, Some(codec)).await
}

async fn restore_archive(
    pool: &DbPool,
    id: i64,
    snapshot: &TaskArchiveSnapshot,
    remaining: i64,
    reader: Option<&mut (dyn Read + Send)>,
    codec: Option<&dyn ArchiveEvidenceCodec>,
) -> Result<Vec<String>> {
    if !is_task_archive_format_supported(snapshot.format_version) {
        return Err(ArchiveError::FormatMismatch(
            "unsupported manifest version".into(),
        ));
    }
    let streamed = !snapshot.streamed_tables.is_empty();
    if streamed
        && (snapshot.format_version < 2
            || snapshot.streamed_tables.len() != 1
            || snapshot
                .streamed_tables
                .get("llm_records")
                .map(String::as_str)
                != Some(TASK_ARCHIVE_LLM_RECORDS_PATH))
    {
        return Err(ArchiveError::FormatMismatch(
            "unsupported streamed table metadata".into(),
        ));
    }
    if streamed && reader.is_none() {
        return Err(ArchiveError::FormatMismatch(
            "streamed LLM records are missing".into(),
        ));
    }

    let e = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    coordinate(&mut tx, e).await?;
    let r = archive_identity(&mut tx, e, id).await?;
    let task_id: i64 = r.try_get(0)?;
    let exp_id: i64 = r.try_get(1)?;
    let has_dreamer = r.try_get::<i64, _>(3)? == 1;
    if r.try_get::<String, _>(2)? != RESTORING
        || task_id != snapshot.task_id
        || exp_id != snapshot.exploration_id
    {
        return Err(ArchiveError::State(
            "restore snapshot identity/state mismatch".into(),
        ));
    }
    let (mapping, mut warnings) =
        restore_archive_assets(&mut tx, e, task_id, snapshot.tables.get("assets")).await?;
    let mut tasks = decode_rows(snapshot.tables.get("tasks"))?;
    if tasks.len() != 1 {
        return Err(ArchiveError::Invalid(
            "restore task row: expected one row".into(),
        ));
    }
    let mut task = tasks.remove(0);
    for (key, table) in [
        ("category_id", "task_categories"),
        ("company_id", "companies"),
        ("llm_profile_id", "llm_profiles"),
        ("active_llm_profile_id", "llm_profiles"),
    ] {
        if let Some(id) = task.get(key).and_then(json_int).filter(|id| *id > 0) {
            if !row_exists(&mut tx, table, id).await? {
                task.insert(key.into(), Value::Null);
                warnings.push(match key {
                    "category_id" => {
                        format!("task category {id} has been deleted; restored as uncategorized")
                    }
                    "company_id" => {
                        format!("task company {id} has been deleted; company association skipped")
                    }
                    _ => format!(
                        "LLM profile {id} has been deleted; removed from the task configuration"
                    ),
                });
            }
        }
    }
    restore_stubs(
        &mut tx,
        e,
        exp_id,
        task_id,
        snapshot.tables.get("explorations"),
        task,
        remaining,
    )
    .await?;
    let mut missing = 0;
    for table in DREAMER_TABLES {
        let (raw, count) = match (snapshot.tables.get(table), snapshot.data_counts.get(table)) {
            (None, None) => {
                missing += 1;
                continue;
            }
            (Some(raw), Some(count)) => (raw, *count),
            _ => return Err(ArchiveError::FormatMismatch(format!("incomplete {table}"))),
        };
        let rows = decode_rows(Some(raw))?;
        let inserted = insert_rows(&mut tx, e, table, &rows, false, Some(task_id)).await?;
        if i64::try_from(inserted).ok() != Some(count) {
            return Err(ArchiveError::FormatMismatch(format!(
                "invalid {table} rows"
            )));
        }
    }
    if missing != 0 && (has_dreamer || missing != DREAMER_TABLES.len()) {
        return Err(ArchiveError::FormatMismatch(
            "incomplete Dreamer archive".into(),
        ));
    }
    let late = e.pg("UPDATE task_dreamer_state s SET
input_tokens=s.input_tokens+CAST(a.aggregate_stats->>'dreamer_late_input' AS BIGINT),
output_tokens=s.output_tokens+CAST(a.aggregate_stats->>'dreamer_late_output' AS BIGINT)
FROM task_archives a WHERE a.id=$1 AND a.task_id=s.task_id AND a.aggregate_stats ? 'dreamer_late_input'",
        "UPDATE task_dreamer_state AS s SET
input_tokens=s.input_tokens+json_extract(a.aggregate_stats,'$.dreamer_late_input'),
output_tokens=s.output_tokens+json_extract(a.aggregate_stats,'$.dreamer_late_output')
FROM task_archives a WHERE a.id=$1 AND a.task_id=s.task_id AND json_type(a.aggregate_stats,'$.dreamer_late_input') IS NOT NULL");
    sqlx::query(late).bind(id).execute(&mut *tx).await?;
    for table in [
        "exploration_nodes",
        "exploration_edges",
        "exploration_anchors",
        "task_constraints",
        "activity",
    ] {
        restore_regular_rows(&mut tx, e, snapshot, table, &mapping).await?;
    }
    repair_fact_provenance(&mut tx, e, exp_id).await?;
    restore_task_relations(
        &mut tx,
        e,
        task_id,
        snapshot.tables.get("task_relations"),
        &mut warnings,
    )
    .await?;
    for table in ["side_question_sessions", "side_question_requests"] {
        restore_regular_rows(&mut tx, e, snapshot, table, &mapping).await?;
    }
    restore_task_scopes(&mut tx, e, snapshot.tables.get("task_scope"), &mut warnings).await?;
    restore_task_llm_profiles(
        &mut tx,
        e,
        snapshot.tables.get("task_llm_profiles"),
        &mut warnings,
    )
    .await?;
    for table in ["task_asset_links", "findings"] {
        restore_regular_rows(&mut tx, e, snapshot, table, &mapping).await?;
    }
    restore_finding_traffic(&mut tx, e, snapshot, codec).await?;
    if let Some(reader) = reader.filter(|_| streamed) {
        let count = insert_streamed_llm_rows(&mut tx, e, reader).await?;
        let expected = snapshot
            .data_counts
            .get("llm_records")
            .copied()
            .unwrap_or_default();
        if count != expected {
            return Err(ArchiveError::Invalid(format!(
                "restore llm_records: row count {count} does not match manifest {expected}"
            )));
        }
    } else {
        restore_regular_rows(&mut tx, e, snapshot, "llm_records", &mapping).await?;
    }
    for table in ["llm_usage", "skill_usage", "tool_usage"] {
        restore_regular_rows(&mut tx, e, snapshot, table, &mapping).await?;
    }
    restore_intercept_rows(&mut tx, e, snapshot.tables.get("intercept_pending")).await?;
    let bind = e.json(2, "JSONB");
    sqlx::query(&format!("UPDATE task_archives SET warnings={bind},phase='database_restored',progress=85,error='' WHERE id=$1"))
        .bind(id).bind(serde_json::to_string(&warnings)?).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(warnings)
}

fn json_int(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}
fn int_field(row: &JsonRow, key: &str) -> i64 {
    row.get(key).and_then(json_int).unwrap_or_default()
}
fn str_field<'a>(row: &'a JsonRow, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn decode_rows(value: Option<&Value>) -> Result<Vec<JsonRow>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(rows)) => rows
            .iter()
            .map(|row| {
                row.as_object().cloned().ok_or_else(|| {
                    ArchiveError::Invalid("archive row must be a JSON object".into())
                })
            })
            .collect(),
        _ => Err(ArchiveError::Invalid(
            "archive rows must be a JSON array".into(),
        )),
    }
}

async fn row_exists(conn: &mut AnyConnection, table: &str, id: i64) -> Result<bool> {
    debug_assert!(matches!(
        table,
        "task_categories" | "companies" | "llm_profiles" | "assets"
    ));
    Ok(sqlx::query_scalar::<_, i64>(&format!(
        "SELECT CASE WHEN EXISTS(SELECT 1 FROM {table} WHERE id=$1) THEN 1 ELSE 0 END"
    ))
    .bind(id)
    .fetch_one(conn)
    .await?
        == 1)
}

fn sqlite_field(row: &str, field: &str) -> String {
    format!("json_extract({row},{})", literal(&format!("$.{field}")))
}

// Only called with static allowlisted table names. PostgreSQL's composite type
// performs the same schema-aware conversions as the Go store.
async fn insert_rows(
    conn: &mut AnyConnection,
    e: Engine,
    table: &str,
    rows: &[JsonRow],
    ignore_conflict: bool,
    dreamer_task: Option<i64>,
) -> Result<u64> {
    if rows.is_empty() {
        return Ok(0);
    }
    let sql = insert_rows_sql(conn, e, table, ignore_conflict, dreamer_task.is_some()).await?;
    let mut query = sqlx::query(&sql).bind(serde_json::to_string(rows)?);
    if let Some(task_id) = dreamer_task {
        query = query.bind(task_id);
    }
    Ok(query.execute(conn).await?.rows_affected())
}

async fn insert_rows_sql(
    conn: &mut AnyConnection,
    e: Engine,
    table: &str,
    ignore_conflict: bool,
    dreamer: bool,
) -> Result<String> {
    let (target, select, from) = if e == Engine::Postgres {
        (
            table.to_owned(),
            "*".to_owned(),
            format!(
                "json_populate_recordset(NULL::{table},{}) AS r",
                e.json(1, "JSON")
            ),
        )
    } else {
        let cols = sqlite_columns(conn, table).await?;
        let names = cols
            .iter()
            .map(|(name, _)| identifier(name))
            .collect::<Vec<_>>()
            .join(",");
        let fields = cols
            .iter()
            .map(|(name, _)| sqlite_field("r.value", name))
            .collect::<Vec<_>>()
            .join(",");
        (
            format!("{table}({names})"),
            fields,
            "json_each($1) AS r".to_owned(),
        )
    };
    let mut predicate = "WHERE true".to_owned();
    if dreamer {
        let field = |key: &str| {
            if e == Engine::Postgres {
                format!("r.{key}")
            } else {
                sqlite_field("r.value", key)
            }
        };
        predicate = format!("WHERE {}=$2", field("task_id"));
        if table == "task_dreamer_state" {
            predicate.push_str(&format!(
                " AND {}='' AND {} IS NULL",
                field("lease_token"),
                field("lease_until")
            ));
        }
    }
    let conflict = if ignore_conflict {
        "ON CONFLICT DO NOTHING"
    } else {
        ""
    };
    Ok(format!(
        "INSERT INTO {target} SELECT {select} FROM {from} {predicate} {conflict}"
    ))
}

fn fill_archive_defaults(table: &str, rows: &mut [JsonRow]) {
    let defaults: &[(&str, Value)] = match table {
        "findings" => &[
            ("report_state", json!("none")),
            ("evidence_version", json!(0)),
            ("report_evidence_version", json!(0)),
        ],
        "side_question_sessions" => &[("memory", json!({}))],
        "side_question_requests" => &[("context_info", json!({}))],
        _ => &[],
    };
    for row in rows {
        for (key, value) in defaults {
            if row.get(*key).is_none_or(Value::is_null) {
                row.insert((*key).into(), value.clone());
            }
        }
    }
}

fn remap_asset_refs(table: &str, rows: &mut [JsonRow], mapping: &HashMap<i64, i64>) {
    for row in rows {
        let remap = |value: &mut Value| {
            if let Some(id) = json_int(value).and_then(|id| mapping.get(&id)) {
                *value = json!(id);
            }
        };
        match table {
            "exploration_anchors" | "task_asset_links" => {
                if let Some(value) = row.get_mut("asset_id") {
                    remap(value);
                }
            }
            "exploration_nodes" | "findings" => {
                let container = if table == "exploration_nodes" {
                    row.get_mut("payload").and_then(Value::as_object_mut)
                } else {
                    Some(row)
                };
                if let Some(values) = container
                    .and_then(|r| r.get_mut("asset_ids"))
                    .and_then(Value::as_array_mut)
                {
                    values.iter_mut().for_each(remap);
                }
            }
            _ => {}
        }
    }
}

async fn restore_regular_rows(
    conn: &mut AnyConnection,
    e: Engine,
    snapshot: &TaskArchiveSnapshot,
    table: &str,
    mapping: &HashMap<i64, i64>,
) -> Result<()> {
    let mut rows = decode_rows(snapshot.tables.get(table))?;
    fill_archive_defaults(table, &mut rows);
    remap_asset_refs(table, &mut rows, mapping);
    insert_rows(conn, e, table, &rows, false, None).await?;
    Ok(())
}

async fn insert_streamed_llm_rows(
    conn: &mut AnyConnection,
    e: Engine,
    reader: &mut (dyn Read + Send),
) -> Result<i64> {
    let sql = insert_rows_sql(conn, e, "llm_records", false, false).await?;
    let mut rows =
        serde_json::Deserializer::from_reader(BufReader::new(reader)).into_iter::<Value>();
    let mut count = 0;
    for row in &mut rows {
        let value = row?;
        if !value.is_object() {
            return Err(ArchiveError::Invalid(
                "streamed archive row must be a JSON object".into(),
            ));
        }
        sqlx::query(&sql)
            .bind(serde_json::to_string(&[value])?)
            .execute(&mut *conn)
            .await?;
        count += 1;
    }
    Ok(count)
}

async fn restore_archive_assets(
    conn: &mut AnyConnection,
    e: Engine,
    task_id: i64,
    raw: Option<&Value>,
) -> Result<(HashMap<i64, i64>, Vec<String>)> {
    let rows = decode_rows(raw)?;
    let mut mapping = HashMap::with_capacity(rows.len());
    let mut warnings = Vec::new();
    for mut row in rows {
        let old = int_field(&row, "id");
        if old <= 0 {
            return Err(ArchiveError::Invalid(
                "archived asset has invalid id".into(),
            ));
        }
        let company = int_field(&row, "company_id");
        if company > 0 && !row_exists(conn, "companies", company).await? {
            row.insert("company_id".into(), Value::Null);
            row.insert("company_source".into(), json!("explicit"));
            warnings.push(format!(
                "asset {old}'s company {company} has been deleted; restored as unaffiliated"
            ));
        }
        if matches!(str_field(&row, "type"), "service" | "endpoint") {
            if let Some(url) = row.get("url").and_then(Value::as_str) {
                row.insert("url".into(), json!(normalize_url(url)));
            }
        }
        if let Some(id) = find_asset(conn, &row).await? {
            attach_asset(conn, e, task_id, id).await?;
            mapping.insert(old, id);
            continue;
        }
        let mut candidate = old;
        if row_exists(conn, "assets", old).await? {
            candidate = sqlx::query_scalar(e.pg(
                "SELECT nextval(pg_get_serial_sequence('assets','id'))",
                "SELECT COALESCE(max(id),0)+1 FROM assets",
            ))
            .fetch_one(&mut *conn)
            .await?;
            row.insert("id".into(), json!(candidate));
            warnings.push(format!(
                "asset ID {old} is already taken; restored as {candidate}"
            ));
        }
        let mut seen = HashSet::new();
        let task_ids: Vec<_> = row
            .get("task_ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(json_int)
            .filter(|id| *id > 0)
            .chain(std::iter::once(task_id))
            .filter(|id| seen.insert(*id))
            .collect();
        row.insert("task_ids".into(), json!(task_ids));
        if insert_rows(conn, e, "assets", std::slice::from_ref(&row), true, None).await? == 0 {
            candidate = find_asset(conn, &row)
                .await?
                .ok_or_else(|| ArchiveError::Invalid(format!("could not restore asset {old}")))?;
            attach_asset(conn, e, task_id, candidate).await?;
        }
        mapping.insert(old, candidate);
    }
    Ok((mapping, warnings))
}

async fn find_asset(conn: &mut AnyConnection, row: &JsonRow) -> Result<Option<i64>> {
    let val = |key| str_field(row, key);
    let query = match val("type") {
        "root_domain" => sqlx::query_scalar("SELECT id FROM assets WHERE type='root_domain' AND domain=$1").bind(val("domain")),
        "ip" => sqlx::query_scalar("SELECT id FROM assets WHERE type='ip' AND ip=$1").bind(val("ip")),
        "subdomain" => sqlx::query_scalar("SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2").bind(val("domain")).bind(val("record_type")),
        "app" if !val("bundle_id").is_empty() => sqlx::query_scalar("SELECT id FROM assets WHERE type='app' AND bundle_id=$1").bind(val("bundle_id")),
        "app" => sqlx::query_scalar("SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1").bind(val("app_name")),
        "service" if val("service_type") == "http" => sqlx::query_scalar("SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1").bind(val("url")),
        "service" => sqlx::query_scalar("SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4")
            .bind(val("domain")).bind(val("ip")).bind(int_field(row,"port")).bind(val("service_name")),
        "endpoint" => sqlx::query_scalar("SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2").bind(val("url")).bind(val("method")),
        kind => return Err(ArchiveError::Invalid(format!("unsupported archived asset type {kind:?}"))),
    };
    Ok(query.fetch_optional(conn).await?)
}

async fn attach_asset(conn: &mut AnyConnection, e: Engine, task_id: i64, id: i64) -> Result<()> {
    let sql = e.pg("UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2",
        "UPDATE assets SET task_ids=CASE WHEN $1 IN (SELECT value FROM json_each(task_ids)) THEN task_ids ELSE json_insert(COALESCE(task_ids,'[]'),'$[#]',$1) END WHERE id=$2");
    sqlx::query(sql)
        .bind(task_id)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

async fn restore_stubs(
    conn: &mut AnyConnection,
    e: Engine,
    exp_id: i64,
    task_id: i64,
    raw_exp: Option<&Value>,
    task: JsonRow,
    remaining: i64,
) -> Result<()> {
    let exploration = raw_exp
        .and_then(Value::as_array)
        .and_then(|rows| rows.first())
        .filter(|r| r.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let common = |fields: &[&str]| {
        fields
            .iter()
            .map(|key| {
                let from = if e == Engine::Postgres {
                    format!("archived.{key}")
                } else {
                    sqlite_field("$2", key)
                };
                format!("{key}={from}")
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let exp_fields = common(&["description", "goal", "status", "created_at", "updated_at"]);
    let sql = if e == Engine::Postgres {
        format!("UPDATE explorations AS current SET {exp_fields} FROM json_populate_record(NULL::explorations,{}) archived WHERE current.id=$1 AND archived.id=$1", e.json(2,"JSON"))
    } else {
        format!("UPDATE explorations SET {exp_fields} WHERE id=$1 AND json_extract($2,'$.id')=$1")
    };
    sqlx::query(&sql)
        .bind(exp_id)
        .bind(exploration.to_string())
        .execute(&mut *conn)
        .await?;
    let changes = common(&[
        "name",
        "category_id",
        "description",
        "goal",
        "status",
        "paused",
        "llm_profile_id",
        "active_llm_profile_id",
        "llm_chain_revision",
        "company_id",
        "parent_ref",
        "timeout_seconds",
        "plan_heartbeat_seconds",
        "coverage_enabled",
        "pinned_at",
        "first_run_at",
        "completed_at",
        "created_at",
        "updated_at",
    ]);
    let deadline = e.pg("CASE WHEN archived.paused AND $3>0 THEN CURRENT_TIMESTAMP+make_interval(secs=>CAST($3 AS DOUBLE PRECISION)) ELSE archived.deadline_at END",
        "CASE WHEN json_extract($2,'$.paused') AND $3>0 THEN datetime('now','+'||$3||' seconds') ELSE json_extract($2,'$.deadline_at') END");
    let base = format!("UPDATE tasks AS current SET {changes},queued=false,queued_at=NULL,queue_mode='',deadline_at={deadline},deleted_at=NULL,archived_at=NULL");
    let sql = if e == Engine::Postgres {
        format!("{base} FROM json_populate_record(NULL::tasks,{}) archived WHERE current.id=$1 AND archived.id=$1", e.json(2,"JSON"))
    } else {
        format!("{base} WHERE current.id=$1 AND json_extract($2,'$.id')=$1")
    };
    sqlx::query(&sql)
        .bind(task_id)
        .bind(serde_json::to_string(&task)?)
        .bind(remaining)
        .execute(conn)
        .await?;
    Ok(())
}

async fn repair_fact_provenance(conn: &mut AnyConnection, e: Engine, exp_id: i64) -> Result<()> {
    if e == Engine::Postgres {
        sqlx::query("SELECT repair_legacy_fact_captures($1)")
            .bind(exp_id)
            .execute(conn)
            .await?;
        return Ok(());
    }
    let legacy = "kind='fact' AND json_type(payload)='object' AND (json_extract(payload,'$.provenance')='captured_traffic' OR json_type(payload,'$.provenance_traffic_id') IS NOT NULL)";
    let digests = sqlx::query_scalar::<_,i64>(&format!("SELECT DISTINCT d.id FROM exploration_nodes d JOIN exploration_edges e ON e.src_id=d.id AND e.exploration_id=d.exploration_id
WHERE d.exploration_id=$1 AND d.kind='digest' AND d.state='active' AND e.rel='covers' AND e.dst_id IN
(SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND {legacy})"))
        .bind(exp_id).fetch_all(&mut *conn).await?;
    sqlx::query(&format!("UPDATE exploration_nodes SET payload=json_patch(json_remove(payload,'$.provenance_traffic_id'),
json_patch('{{\"source\":\"inference\",\"provenance\":\"unverified\",\"provenance_note\":\"The original capture association did not establish task ownership.\"}}',
CASE WHEN lower(trim(json_extract(payload,'$.confidence'),char(9,10,11,12,13,32)))='observed' THEN '{{\"confidence\":\"inferred\"}}' ELSE '{{}}' END)),
content_version=content_version+1 WHERE exploration_id=$1 AND {legacy}"))
        .bind(exp_id).execute(&mut *conn).await?;
    if !digests.is_empty() {
        let ids = serde_json::to_string(&digests)?;
        sqlx::query("UPDATE exploration_nodes SET state='superseded' WHERE exploration_id=$1 AND id IN (SELECT value FROM json_each($2))")
            .bind(exp_id).bind(&ids).execute(&mut *conn).await?;
        sqlx::query("DELETE FROM exploration_edges WHERE exploration_id=$1 AND rel='covers' AND src_id IN (SELECT value FROM json_each($2))")
            .bind(exp_id).bind(ids).execute(conn).await?;
    }
    Ok(())
}

fn timestamp_bind(e: Engine, index: usize) -> String {
    e.json(index, "TIMESTAMPTZ")
}
fn nonempty(value: &str) -> Option<&str> {
    (!value.trim().is_empty()).then_some(value)
}

async fn restore_task_relations(
    conn: &mut AnyConnection,
    e: Engine,
    task_id: i64,
    raw: Option<&Value>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    for row in decode_rows(raw)? {
        let id = int_field(&row, "source_task_id");
        let exists = sqlx::query_scalar::<_,i64>("SELECT CASE WHEN EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL) THEN 1 ELSE 0 END")
            .bind(id).fetch_one(&mut *conn).await? == 1;
        if !exists || row.get("source_task_id").and_then(json_int).is_none() {
            warnings.push(format!(
                "source task {id} is unavailable; inheritance skipped"
            ));
            continue;
        }
        let ts = timestamp_bind(e, 3);
        sqlx::query(&format!("INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE({ts},CURRENT_TIMESTAMP)) ON CONFLICT DO NOTHING"))
            .bind(task_id).bind(id).bind(nonempty(str_field(&row,"created_at"))).execute(&mut *conn).await?;
    }
    Ok(())
}

async fn restore_task_scopes(
    conn: &mut AnyConnection,
    e: Engine,
    raw: Option<&Value>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let mut kept = Vec::new();
    for mut row in decode_rows(raw)? {
        let id = int_field(&row, "company_id");
        if id > 0 && !row_exists(conn, "companies", id).await? {
            warnings.push(format!(
                "company {id} has been deleted; associated scope skipped"
            ));
            continue;
        }
        row.entry("approved_by_operator")
            .or_insert(Value::Bool(false));
        kept.push(row);
    }
    insert_rows(conn, e, "task_scope", &kept, true, None).await?;
    Ok(())
}

async fn restore_task_llm_profiles(
    conn: &mut AnyConnection,
    e: Engine,
    raw: Option<&Value>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let (exhausted, created, updated) = (
        timestamp_bind(e, 6),
        timestamp_bind(e, 7),
        timestamp_bind(e, 8),
    );
    let sql = format!("INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
VALUES($1,$2,$3,$4,NULLIF($5,''),{exhausted},COALESCE({created},CURRENT_TIMESTAMP),COALESCE({updated},CURRENT_TIMESTAMP)) ON CONFLICT DO NOTHING");
    let mut position = 0_i64;
    for row in decode_rows(raw)? {
        let id = int_field(&row, "profile_id");
        if row.get("profile_id").and_then(json_int).is_none()
            || !row_exists(conn, "llm_profiles", id).await?
        {
            warnings.push(format!(
                "LLM profile {id} has been deleted; chain entry skipped"
            ));
            continue;
        }
        sqlx::query(&sql)
            .bind(int_field(&row, "task_id"))
            .bind(id)
            .bind(position)
            .bind(str_field(&row, "status"))
            .bind(str_field(&row, "last_error"))
            .bind(nonempty(str_field(&row, "exhausted_at")))
            .bind(nonempty(str_field(&row, "created_at")))
            .bind(nonempty(str_field(&row, "updated_at")))
            .execute(&mut *conn)
            .await?;
        position += 1;
    }
    Ok(())
}

async fn restore_intercept_rows(
    conn: &mut AnyConnection,
    e: Engine,
    raw: Option<&Value>,
) -> Result<()> {
    let mut rows = decode_rows(raw)?;
    for row in &mut rows {
        if str_field(row, "decision_source").is_empty() {
            let reason = str_field(row, "reason");
            let source = if row.get("rule_id").is_some_and(|v| !v.is_null()) {
                "rule"
            } else if reason.to_lowercase().starts_with("[model]") || reason.starts_with("[模型]")
            {
                "model"
            } else {
                "unknown"
            };
            row.insert("decision_source".into(), json!(source));
        }
        if row.get("decided_by").is_none_or(Value::is_null) {
            row.insert("decided_by".into(), json!(""));
        }
        if str_field(row, "status") == "pending" {
            const REASON: &str = "approval timed out while the task was archived";
            for (key, value) in [
                ("status", "timeout"),
                ("decided_by", "system"),
                ("reason", REASON),
            ] {
                row.insert(key.into(), json!(value));
            }
            row.insert("decided_at".into(), json!(Utc::now()));
            if let Some(audit) = row.get_mut("audit").and_then(Value::as_object_mut) {
                for (key, value) in [
                    ("effective_action", "deny"),
                    ("decision_reason", REASON),
                    ("execution_status", "not_executed"),
                ] {
                    audit.insert(key.into(), json!(value));
                }
            }
        } else if let Some(audit) = row.get_mut("audit").and_then(Value::as_object_mut) {
            if str_field(audit, "execution_status") == "awaiting_result" {
                audit.insert("execution_status".into(), json!("unknown"));
            }
        }
    }
    insert_rows(conn, e, "intercept_pending", &rows, false, None).await?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct EvidenceSnapshot {
    id: String,
    source_traffic_id: String,
    captured_at: i64,
    url: String,
    method: String,
    status: i64,
    content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    req_head: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    resp_head: String,
    req_hash: String,
    resp_hash: String,
    req_len: i64,
    resp_len: i64,
    created_at: String,
}

fn evidence_content_id(v: &EvidenceSnapshot) -> Result<String> {
    use sha2::{Digest, Sha256};
    // Field order above is part of Go's encoding/json hash contract. It also
    // escapes HTML-significant runes and the two JavaScript line separators.
    let raw = serde_json::to_string(v)?
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    Ok(format!("{:x}", Sha256::digest(raw)))
}

async fn restore_finding_traffic(
    conn: &mut AnyConnection,
    e: Engine,
    snapshot: &TaskArchiveSnapshot,
    codec: Option<&dyn ArchiveEvidenceCodec>,
) -> Result<()> {
    let traffic = decode_rows(snapshot.tables.get("traffic_evidence_snapshots"))?;
    let bindings = decode_rows(snapshot.tables.get("finding_traffic_bindings"))?;
    if (!traffic.is_empty() || !bindings.is_empty()) && snapshot.format_version < 3 {
        return Err(ArchiveError::FormatMismatch(
            "finding traffic requires archive format v3".into(),
        ));
    }
    let mut allowed = HashSet::new();
    for mut row in traffic {
        let mut data: EvidenceSnapshot = serde_json::from_value(Value::Object(row.clone()))?;
        let id = std::mem::take(&mut data.id);
        if !allowed.insert(id.clone()) {
            return Err(ArchiveError::Invalid(
                "duplicate archived evidence snapshot".into(),
            ));
        }
        let codec = codec.ok_or_else(|| {
            ArchiveError::Invalid(
                "traffic evidence restore requires the instance secret codec".into(),
            )
        })?;
        data.created_at = "0001-01-01T00:00:00Z".into();
        for (column, head) in [
            ("req_head", &mut data.req_head),
            ("resp_head", &mut data.resp_head),
        ] {
            if head.starts_with("enc:v1:") {
                *head = codec.open(column, head)?;
            }
        }
        for text in [
            &mut data.source_traffic_id,
            &mut data.url,
            &mut data.method,
            &mut data.content_type,
            &mut data.req_head,
            &mut data.resp_head,
        ] {
            text.retain(|c| c != '\0');
        }
        if evidence_content_id(&data)? != id {
            return Err(ArchiveError::Invalid(
                "evidence snapshot metadata hash mismatch".into(),
            ));
        }
        for (key, value) in [
            ("source_traffic_id", data.source_traffic_id),
            ("url", data.url),
            ("method", data.method),
            ("content_type", data.content_type),
            ("req_head", codec.seal("req_head", &data.req_head)?),
            ("resp_head", codec.seal("resp_head", &data.resp_head)?),
        ] {
            row.insert(key.into(), json!(value));
        }
        let rules: BTreeSet<_> = row
            .get("rewrite_rule_ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(json_int)
            .collect();
        row.insert("rewrite_rule_ids".into(), json!(rules));
        row.insert("unreferenced_at".into(), Value::Null);
        insert_rows(conn, e, "traffic_evidence_snapshots", &[row], true, None).await?;
    }
    for row in &bindings {
        let id = row
            .get("finding_id")
            .and_then(json_int)
            .ok_or_else(|| ArchiveError::Invalid("invalid archived evidence finding id".into()))?;
        if !allowed.contains(str_field(row, "snapshot_id"))
            || !matches!(
                str_field(row, "role"),
                "baseline" | "proof" | "verification" | "supporting"
            )
        {
            return Err(ArchiveError::Invalid(
                "invalid archived evidence binding".into(),
            ));
        }
        let owned = sqlx::query_scalar::<_,i64>("SELECT CASE WHEN EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2) THEN 1 ELSE 0 END")
            .bind(id).bind(snapshot.task_id).fetch_one(&mut *conn).await?;
        if owned != 1 {
            return Err(ArchiveError::Invalid(format!(
                "evidence references finding outside archived task: {id}"
            )));
        }
    }
    if !bindings.is_empty() {
        insert_rows(conn, e, "finding_traffic_bindings", &bindings, false, None).await?;
        sqlx::query("UPDATE traffic_evidence_snapshots AS s SET unreferenced_at=NULL WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)")
            .execute(conn).await?;
    }
    Ok(())
}

// Use Go's startup-DDL lock on the same transaction as the archive operation.
async fn coordinate(conn: &mut AnyConnection, e: Engine) -> Result<()> {
    if e == Engine::Postgres {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SCHEMA_MIGRATION_LOCK_KEY)
            .execute(conn)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::{apply_schema, ensure_database, migrate, open_postgres, open_sqlite};

    const SQLITE_SCHEMA: &str = r#"
    CREATE TABLE explorations (id INTEGER PRIMARY KEY, description TEXT, goal TEXT, status TEXT DEFAULT 'open',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE task_categories (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE companies (id INTEGER PRIMARY KEY, name TEXT, nkey TEXT);
    CREATE TABLE llm_profiles (id INTEGER PRIMARY KEY, name TEXT, format TEXT, model TEXT);
    CREATE TABLE tasks (id INTEGER PRIMARY KEY, name TEXT, description TEXT, goal TEXT, status TEXT DEFAULT 'created',
        exploration_id INTEGER REFERENCES explorations(id), category_id INTEGER, paused BOOLEAN, queued BOOLEAN DEFAULT false,
        llm_profile_id INTEGER, active_llm_profile_id INTEGER, company_id INTEGER, parent_ref TEXT,
        llm_chain_revision INTEGER DEFAULT 0, timeout_seconds INTEGER DEFAULT 0, plan_heartbeat_seconds INTEGER DEFAULT 300,
        coverage_enabled BOOLEAN DEFAULT true, queued_at TEXT, queue_mode TEXT DEFAULT '', pinned_at TEXT, first_run_at TEXT,
        deadline_at TEXT, deleted_at TEXT, archived_at TEXT, completed_at TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE task_archives (id INTEGER PRIMARY KEY, task_id INTEGER UNIQUE REFERENCES tasks(id) ON DELETE CASCADE,
        state TEXT, phase TEXT, progress INTEGER, error TEXT, warnings JSON,
        format_version INTEGER, archive_path TEXT, sha256 TEXT, original_size INTEGER DEFAULT 0,
        compressed_size INTEGER DEFAULT 0, task_name TEXT, task_description TEXT, task_goal TEXT, original_status TEXT,
        category_id_snapshot INTEGER, category_name_snapshot TEXT, source_task_ids JSON,
        remaining_timeout_seconds INTEGER, data_counts JSON DEFAULT '{}', aggregate_stats JSON DEFAULT '{}',
        archived_at TEXT, requested_at TEXT DEFAULT CURRENT_TIMESTAMP, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE assets (id INTEGER PRIMARY KEY, type TEXT, company_id INTEGER, company_source TEXT DEFAULT 'explicit',
        task_ids JSON NOT NULL DEFAULT '[]', domain TEXT, ip TEXT, url TEXT, method TEXT, record_type TEXT,
        bundle_id TEXT, app_name TEXT, port INTEGER, service_type TEXT, service_name TEXT);
    CREATE UNIQUE INDEX domain_uniq ON assets(domain) WHERE type='root_domain';
    CREATE UNIQUE INDEX service_uniq ON assets(url) WHERE type='service' AND service_type='http';
    CREATE UNIQUE INDEX endpoint_uniq ON assets(url,method) WHERE type='endpoint';
    CREATE TABLE exploration_nodes (id INTEGER PRIMARY KEY, exploration_id INTEGER, kind TEXT, state TEXT,
        payload JSON, content_version INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE exploration_edges (exploration_id INTEGER, src_id INTEGER REFERENCES exploration_nodes(id) ON DELETE CASCADE,
        dst_id INTEGER REFERENCES exploration_nodes(id) ON DELETE CASCADE, rel TEXT);
    CREATE TABLE exploration_anchors (node_id INTEGER REFERENCES exploration_nodes(id) ON DELETE CASCADE, asset_id INTEGER REFERENCES assets(id));
    CREATE TABLE task_constraints (id INTEGER PRIMARY KEY, exploration_id INTEGER);
    CREATE TABLE activity (id INTEGER PRIMARY KEY, exploration_id INTEGER);
    CREATE TABLE task_relations (task_id INTEGER, source_task_id INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(task_id,source_task_id));
    CREATE TABLE task_asset_links (task_id INTEGER, asset_id INTEGER);
    CREATE TABLE task_llm_profiles (task_id INTEGER, profile_id INTEGER, position INTEGER, status TEXT, last_error TEXT,
        exhausted_at TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE task_dreamer_state (task_id INTEGER PRIMARY KEY, enabled BOOLEAN DEFAULT false, revision INTEGER DEFAULT 1,
        cursor_id INTEGER DEFAULT 0, lease_token TEXT DEFAULT '', lease_until TEXT, next_at TEXT DEFAULT CURRENT_TIMESTAMP,
        budget_day TEXT DEFAULT CURRENT_DATE, passes_today INTEGER DEFAULT 0, input_tokens INTEGER DEFAULT 0,
        output_tokens INTEGER DEFAULT 0, last_error TEXT DEFAULT '', last_run_at TEXT);
    CREATE TABLE task_dreamer_activity (task_id INTEGER, activity_id INTEGER, PRIMARY KEY(task_id,activity_id));
    CREATE TABLE task_dreamer_batches (id INTEGER PRIMARY KEY, task_id INTEGER, input_hash TEXT, payload JSON, record_ids JSON);
    CREATE TABLE task_scope (id INTEGER PRIMARY KEY, task_id INTEGER, company_id INTEGER, approved_by_operator BOOLEAN);
    CREATE TABLE findings (id INTEGER PRIMARY KEY, task_id INTEGER, node_id INTEGER, vulnclass TEXT, severity TEXT,
        status TEXT DEFAULT 'pending', report_state TEXT DEFAULT 'none', asset_ids JSON NOT NULL DEFAULT '[]',
        evidence_version INTEGER DEFAULT 0, report_evidence_version INTEGER DEFAULT 0);
    CREATE TABLE finding_traffic_bindings (id INTEGER PRIMARY KEY, finding_id INTEGER REFERENCES findings(id) ON DELETE CASCADE,
        snapshot_id TEXT, role TEXT, position INTEGER);
    CREATE TABLE traffic_evidence_snapshots (id TEXT PRIMARY KEY, unreferenced_at TEXT);
    CREATE TABLE llm_records (id INTEGER PRIMARY KEY, task_id TEXT, raw_request TEXT, raw_response TEXT);
    CREATE TABLE llm_usage (id INTEGER PRIMARY KEY, task_id TEXT, exploration_id INTEGER, profile_name TEXT,
        input_tokens INTEGER, output_tokens INTEGER, cache_read INTEGER DEFAULT 0, cache_write INTEGER DEFAULT 0,
        ts TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE skill_usage (id INTEGER PRIMARY KEY, task_id INTEGER, exploration_id INTEGER, skill TEXT, agent_key TEXT,
        found BOOLEAN, ts TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE tool_usage (id INTEGER PRIMARY KEY, task_id INTEGER, exploration_id INTEGER, tool_key TEXT, agent_key TEXT);
    CREATE TABLE intercept_pending (id INTEGER PRIMARY KEY, task_id TEXT, target_key TEXT, status TEXT, decided_at TEXT,
        decided_by TEXT, audit JSON);
    CREATE TABLE side_question_sessions (session_key TEXT PRIMARY KEY, task_id INTEGER, memory JSON);
    CREATE TABLE side_question_requests (session_key TEXT REFERENCES side_question_sessions(session_key) ON DELETE CASCADE,
        ordinal INTEGER, context_info JSON);
    CREATE TABLE planner_progress (id INTEGER PRIMARY KEY, exploration_id INTEGER);
    CREATE TABLE target_pins (task_id INTEGER, status TEXT, revoked_at TEXT, revoked_reason TEXT);
    "#;

    async fn sqlite() -> DbPool {
        // One in-memory database shared across pool connections by URI name.
        let url = format!("sqlite://file:artex-{}?mode=memory&cache=shared", uuid::Uuid::new_v4().simple());
        let pool = open_sqlite(&url).await.unwrap();
        sqlx::raw_sql(SQLITE_SCHEMA).execute(&pool).await.unwrap();
        pool
    }

    async fn add_task(pool: &DbPool, name: &str, paused: bool) -> (i64,i64) {
        let exp: i64 = sqlx::query_scalar("INSERT INTO explorations(description,goal) VALUES('original exploration','goal') RETURNING id")
            .fetch_one(pool).await.unwrap();
        let pause = if paused { "true" } else { "false" };
        let task = sqlx::query_scalar(&format!("INSERT INTO tasks(name,description,goal,exploration_id,paused) VALUES($1,'old description','goal',$2,{pause}) RETURNING id"))
            .bind(name).bind(exp).fetch_one(pool).await.unwrap();
        (task,exp)
    }

    async fn scalar(pool: &DbPool, sql: &str, id: i64) -> i64 {
        sqlx::query_scalar(sql).bind(id).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn queue_blockers_recovery_and_committed_state() {
        let pool = sqlite().await;
        let (source,_) = add_task(&pool,"source",true).await;
        let (child,_) = add_task(&pool,"child",false).await;
        sqlx::query("INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)").bind(child).bind(source).execute(&pool).await.unwrap();
        assert_eq!(task_archive_blocker(&pool, source).await.unwrap(),child);
        assert_eq!(task_archive_blockers(&pool).await.unwrap(),HashMap::from([(source,child)]));
        assert_eq!(task_archive_blocker(&pool, child).await.unwrap(),0);
        assert!(matches!(queue_task_archive(&pool,source).await,Err(ArchiveError::Dependent(id)) if id==child));
        assert!(matches!(queue_task_archive(&pool,child).await,Err(ArchiveError::Ineligible)));
        sqlx::query("UPDATE tasks SET paused=true,queued=true WHERE id=$1").bind(child).execute(&pool).await.unwrap();
        assert!(matches!(queue_task_archive(&pool,child).await,Err(ArchiveError::Queued)));
        sqlx::query("UPDATE tasks SET queued=false WHERE id=$1").bind(child).execute(&pool).await.unwrap();
        let child_archive = queue_task_archive(&pool,child).await.unwrap();
        assert_eq!(child_archive.source_task_ids,vec![source]);
        assert_eq!(task_archive_blocker(&pool,source).await.unwrap(),0);
        assert!(task_archive_blockers(&pool).await.unwrap().is_empty());
        assert_eq!(claim_task_archive_job(&pool).await.unwrap().unwrap().id,child_archive.id);
        recover_task_archive_jobs(&pool).await.unwrap();
        let recovered = get_task_archive(&pool,child_archive.id).await.unwrap().unwrap();
        assert_eq!(recovered.state,ARCHIVE_FAILED);
        assert_eq!(recovered.phase,"interrupted");
        assert!(recovered.error.contains("retry manually"));
        assert!(claim_task_archive_job(&pool).await.unwrap().is_none());
        queue_task_archive(&pool,child).await.unwrap();
        claim_task_archive_job(&pool).await.unwrap().unwrap();
        fail_task_archive_job(&pool,child_archive.id,ARCHIVING,Some("late failure")).await.unwrap();
        let failed = get_task_archive_by_task(&pool,child).await.unwrap().unwrap();
        assert_eq!((failed.state.as_str(),failed.error.as_str()),(ARCHIVE_FAILED,"late failure"));
        sqlx::query("UPDATE task_archives SET state='ready',error='' WHERE id=$1").bind(child_archive.id).execute(&pool).await.unwrap();
        fail_task_archive_job(&pool,child_archive.id,ARCHIVING,Some("late failure")).await.unwrap();
        append_task_archive_warning(&pool,child_archive.id,"  ").await.unwrap();
        append_task_archive_warning(&pool,child_archive.id,"checked").await.unwrap();
        update_task_archive_progress(&pool,child_archive.id,"phase",108).await.unwrap();
        let paged = list_task_archives(&pool," CHIL "," ready ",0,101).await.unwrap();
        assert_eq!((paged.total,paged.page,paged.size),(1,1,20));
        assert_eq!(paged.items[0].state,ARCHIVE_READY);
        assert!(paged.items[0].error.is_empty());
        assert_eq!(paged.items[0].warnings,json!(["checked"]));
        assert_eq!(paged.items[0].progress,100);
    }

    #[tokio::test]
    async fn legacy_defaults_formats_and_skill_merge() {
        let mut findings = decode_rows(Some(&json!([{"id":1},{"id":2,"report_state":null},{"id":3,"report_state":"submitted"}]))).unwrap();
        fill_archive_defaults("findings",&mut findings);
        assert_eq!(findings.iter().map(|r| str_field(r,"report_state")).collect::<Vec<_>>(),vec!["none","none","submitted"]);
        let mut session = decode_rows(Some(&json!([{"id":1}]))).unwrap();
        fill_archive_defaults("side_question_sessions",&mut session);
        assert_eq!(session[0]["memory"],json!({}));
        let mut activity = decode_rows(Some(&json!([{"id":1}]))).unwrap();
        fill_archive_defaults("activity",&mut activity);
        assert_eq!(activity[0].len(),1);
        assert!((1..=3).all(is_task_archive_format_supported));
        assert!(!is_task_archive_format_supported(0));
        assert!(!is_task_archive_format_supported(4));
        let old: TaskArchiveAggregate = serde_json::from_value(json!({"skills":{"read":2}})).unwrap();
        let new: TaskArchiveAggregate = serde_json::from_value(json!({"skill_stats":[{"skill":"read","calls":3,"tasks":1,"agents":["a","b",""],"last_used":"2026-12-14T00:00:00Z"}]})).unwrap();
        let merged = merge_archived_skill_stats(vec![SkillStat {skill:"read".into(),calls:1,tasks:1,agents:vec!["a".into()],last_used:None}],&[old,new],false);
        assert_eq!((merged[0].calls,merged[0].tasks),(6,3));
        assert_eq!(merged[0].agents,vec!["a","b"]);
        assert!(merged[0].last_used.is_some());
    }

    #[tokio::test]
    async fn asset_url_restore_removes_credentials_and_reuses_clean_rows() {
        let pool = sqlite().await;
        let mut conn = pool.acquire().await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        sqlx::raw_sql("INSERT INTO assets(id,type,service_type,url) VALUES(100,'service','http','http://example.test');")
            .execute(&mut *tx).await.unwrap();
        let rows = json!([
            {"id":1,"type":"service","service_type":"http","url":"HTTP://first:secret@EXAMPLE.test/","task_ids":[]},
            {"id":2,"type":"service","service_type":"http","url":"http://second:pass@example.test","task_ids":[42]},
            {"id":3,"type":"endpoint","url":"https://me:secret@[::1]:8443/v1?q=1#f","method":"GET","task_ids":[]},
            {"id":4,"type":"ip","ip":"127.0.0.1","url":"http://keep:credentials@ip.test/"},
            {"id":5,"type":"root_domain","domain":"domain.test","url":"http://keep:credentials@domain.test/"}
        ]);
        let (mapping,warnings) = restore_archive_assets(&mut tx,Engine::Sqlite,42,Some(&rows)).await.unwrap();
        assert!(warnings.is_empty());
        assert_eq!(mapping,HashMap::from([(1,100),(2,100),(3,3),(4,4),(5,5)]));
        let stored = sqlx::query("SELECT id,url,CAST(task_ids AS TEXT) FROM assets ORDER BY id").fetch_all(&mut *tx).await.unwrap();
        assert_eq!(stored[0].get::<String,_>(1),"https://[::1]:8443/v1?q=1#f");
        assert!(stored[1].get::<String,_>(1).contains("keep:credentials@"));
        assert!(stored[2].get::<String,_>(1).contains("keep:credentials@"));
        assert_eq!(stored[3].get::<String,_>(2),"[42]");
        tx.commit().await.unwrap();
    }
}
