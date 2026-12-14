//! Database foundation: connection, schema application, versioned migrations,
//! shared row helpers, server logs and task constraints.
//!
//! Ported from Go: `db/db.go` (Open pool sizing, deadlock retry, advisory
//! lock, ensureDatabase), `db/migrate.go` (migration engine), `db/rows.go`
//! (query helpers), `db/logs.go` (server logs), `db/constraints.go` (task
//! constraints).
//!
//! Dual-engine notes (mirrors Go intent; Go production is PostgreSQL):
//! - Multi-statement scripts run via `sqlx::raw_sql` (simple protocol), the
//!   sqlx equivalent of pgx's no-args simple-protocol Exec.
//! - `schema_migrations.applied_at` uses `TIMESTAMPTZ DEFAULT now()` on
//!   PostgreSQL (Go's exact DDL) and a `TEXT`/`strftime` equivalent on
//!   SQLite, which has no `now()`.
//! - The startup advisory lock is PostgreSQL-only, as in Go.
//! - sqlx's `Any` layer does not encode/decode `chrono` types, so timestamps
//!   cross the boundary as TEXT (`CAST(created_at AS TEXT)` + a strict parser
//!   that assumes UTC for offset-less values).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use artex_core::foundation::{
    Constraint, DbLog, CONNECTION_MAX_IDLE_SECONDS, CONNECTION_MAX_LIFETIME_SECONDS,
    MAX_OPEN_CONNECTIONS, POSTGRES_DEADLOCK_SQLSTATE, SCHEMA_DEADLOCK_RETRY_DELAYS_MS,
    SCHEMA_MIGRATION_LOCK_KEY,
};
use chrono::{DateTime, NaiveDateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::any::{Any, AnyConnectOptions, AnyPoolOptions, AnyRow};
use sqlx::{Acquire, Pool, Row};
use thiserror::Error;

/// Shared pool type for domain modules.
pub type DbPool = Pool<Any>;

/// Errors returned by database foundation operations.
#[derive(Debug, Error)]
pub enum DbError {
    /// SQLx database error.
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
    /// Migration loading, validation or execution error.
    #[error("migration error: {0}")]
    Migration(String),
    /// Caller input rejected before touching the database.
    #[error("validation error: {0}")]
    Validation(String),
    /// A row targeted by an update/delete does not exist.
    #[error("not found: {0}")]
    NotFound(String),
}

/// One versioned migration file (`NNNN_slug.sql`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Migration {
    pub version: u32,
    pub name: String,
    pub sql: String,
    /// Hex SHA-256 of the file content (Go parity).
    pub checksum: String,
}

// ---------------------------------------------------------------------------
// Connection (Go: db.go Open)
// ---------------------------------------------------------------------------

async fn open_any(url: &str) -> Result<DbPool, DbError> {
    sqlx::any::install_default_drivers();
    let opts = AnyConnectOptions::from_str(url)?;
    Ok(AnyPoolOptions::new()
        .max_connections(MAX_OPEN_CONNECTIONS)
        .idle_timeout(Duration::from_secs(CONNECTION_MAX_IDLE_SECONDS))
        .max_lifetime(Duration::from_secs(CONNECTION_MAX_LIFETIME_SECONDS))
        .connect_with(opts)
        .await?)
}

/// Connect to an SQLite database URL (e.g. `sqlite://path?mode=rwc`).
pub async fn open_sqlite(url: &str) -> Result<DbPool, DbError> {
    open_any(url).await
}

/// Connect to a PostgreSQL URL (Go production engine).
pub async fn open_postgres(url: &str) -> Result<DbPool, DbError> {
    open_any(url).await
}

/// Detect the pooled engine by probing the PostgreSQL-only `pg_database`
/// catalog (sqlx's `Any` layer exposes no engine accessor on the pool).
/// Returns `"postgres"` or `"sqlite"`.
pub async fn detect_engine(pool: &DbPool) -> Result<&'static str, DbError> {
    match sqlx::query("SELECT true FROM pg_database WHERE false")
        .fetch_optional(pool)
        .await
    {
        Ok(_) => Ok("postgres"),
        Err(_) => Ok("sqlite"),
    }
}

/// Split `postgres://user:***@host:port/dbname[?query]` into the maintenance
/// URL (same server, `postgres` database) and the target database name.
fn split_pg_maintenance(dsn: &str) -> Option<(String, String)> {
    if !dsn.starts_with("postgres://") && !dsn.starts_with("postgresql://") {
        return None;
    }
    let (base, query) = match dsn.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (dsn, None),
    };
    let idx = base.rfind('/')?;
    let dbname = base[idx + 1..].to_string();
    let prefix = base[..idx].to_string();
    let admin = match query {
        Some(q) => format!("{prefix}/postgres?{q}"),
        None => format!("{prefix}/postgres"),
    };
    Some((admin, dbname))
}

/// Connect to the `postgres` maintenance database and create the target
/// database if absent (Go: `ensureDatabase`). Best-effort like Go: any
/// parse/ping failure returns `Ok(())` so the normal `Open` surfaces the
/// real error.
pub async fn ensure_database(dsn: &str) -> Result<(), DbError> {
    let Some((admin_dsn, dbname)) = split_pg_maintenance(dsn) else {
        return Ok(()); // non-pg / unparseable DSN: let the normal Open fail clearly
    };
    if dbname.is_empty() || dbname == "postgres" {
        return Ok(());
    }
    let Ok(admin) = open_any(&admin_dsn).await else {
        return Ok(()); // best-effort; let Open surface the real error
    };
    let exists: bool = sqlx::query("SELECT true FROM pg_database WHERE datname=$1")
        .bind(dbname.clone())
        .fetch_optional(&admin)
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<bool, _>(0).ok())
        .unwrap_or(false);
    if !exists {
        // pgx.Identifier::Sanitize parity: double any embedded quote.
        let quoted = dbname.replace('"', "\"\"");
        sqlx::query(&format!("CREATE DATABASE \"{quoted}\""))
            .execute(&admin)
            .await
            .map_err(|e| DbError::Migration(format!("create database {dbname:?}: {e}")))?;
    }
    admin.close().await;
    Ok(())
}

/// PostgreSQL deadlock-detection error predicate (Go: `isPostgresDeadlock`).
pub fn is_postgres_deadlock(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(e) if e.code().as_deref() == Some(POSTGRES_DEADLOCK_SQLSTATE)
    )
}

/// Apply the idempotent base schema (Go: `applySchemaWithRetry` + schema.sql),
/// retrying PostgreSQL deadlocks with the Go backoff schedule. `schema_sql`
/// is the full multi-statement script (the caller reads `db/schema.sql`).
pub async fn apply_schema(pool: &DbPool, schema_sql: &str) -> Result<(), DbError> {
    let mut retries = SCHEMA_DEADLOCK_RETRY_DELAYS_MS.iter();
    loop {
        match sqlx::raw_sql(schema_sql).execute(pool).await {
            Ok(_) => return Ok(()),
            Err(e) => {
                if !is_postgres_deadlock(&e) {
                    return Err(e.into());
                }
                match retries.next() {
                    Some(delay) => {
                        tokio::time::sleep(Duration::from_millis(*delay)).await;
                    }
                    None => return Err(e.into()),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Timestamp bridge (sqlx Any has no chrono support)
// ---------------------------------------------------------------------------

/// Parse a database timestamp rendered as TEXT. Accepted shapes:
/// `YYYY-MM-DD HH:MM:SS[.fraction]` (assumed UTC), and the same with a
/// trailing `+HH`/`+HH:MM`/`-HH:MM` offset (PostgreSQL `::text` output).
pub fn parse_db_ts(s: &str) -> Result<DateTime<Utc>, DbError> {
    let t = s.trim().replace('T', " ");
    if let Ok(dt) = NaiveDateTime::parse_from_str(&t, "%Y-%m-%d %H:%M:%S%.f") {
        return Ok(dt.and_utc());
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f%:z", "%Y-%m-%d %H:%M:%S%.f%#z"] {
        if let Ok(dt) = DateTime::parse_from_str(&t, fmt) {
            return Ok(dt.with_timezone(&Utc));
        }
    }
    Err(DbError::Migration(format!("cannot parse timestamp {s:?}")))
}

/// Render a UTC timestamp for comparison against the TEXT/UTC storage
/// conventions used above (offset-less, so both engines compare correctly).
fn bind_ts(dt: &DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S%.f").to_string()
}

// ---------------------------------------------------------------------------
// Migration engine (Go: db/migrate.go)
// ---------------------------------------------------------------------------

const SCHEMA_MIGRATIONS_TABLE_PG: &str = "\nCREATE TABLE IF NOT EXISTS schema_migrations (\n    version    INTEGER PRIMARY KEY,\n    name       TEXT,\n    checksum   TEXT,\n    applied_at TIMESTAMPTZ DEFAULT now()\n);\n";

/// SQLite has no `now()`/`TIMESTAMPTZ`; same column set, TEXT timestamps in
/// the `YYYY-MM-DD HH:MM:SS` (UTC) form `parse_db_ts` accepts.
const SCHEMA_MIGRATIONS_TABLE_SQLITE: &str = "\nCREATE TABLE IF NOT EXISTS schema_migrations (\n    version    INTEGER PRIMARY KEY,\n    name       TEXT,\n    checksum   TEXT,\n    applied_at TEXT DEFAULT (strftime('%Y-%m-%d %H:%M:%S','now'))\n);\n";

/// The repo's numbered-migrations directory (`db/migrations`), overridable
/// with `ARTEX_MIGRATIONS_DIR` (tests use the override against a temp copy).
pub fn default_migrations_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("ARTEX_MIGRATIONS_DIR") {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate must sit inside rs/")
        .parent()
        .expect("rs must sit at the repo root")
        .join("db")
        .join("migrations")
}

/// Validate `NNNN_slug.sql` and return its version (Go: migrationNameRE +
/// version > 0 check). `None` means the name is malformed.
fn parse_migration_name(name: &str) -> Option<u32> {
    let b = name.as_bytes();
    if b.len() < 10 || b[4] != b'_' || &b[b.len() - 4..] != b".sql" {
        return None;
    }
    if !b[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let slug = &name[5..b.len() - 4];
    if slug.is_empty()
        || !slug
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    {
        return None;
    }
    name[..4].parse::<u32>().ok()
}

/// Read every `*.sql` at the root of `dir`, sorted by version (Go:
/// `loadMigrations`). A `.sql` file not named `NNNN_slug.sql`, a zero version
/// or a duplicated version is an error so a typo cannot silently skip a
/// migration. Non-`.sql` files and directories are ignored, as in Go.
pub fn load_migrations(dir: &Path) -> Result<Vec<Migration>, DbError> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| DbError::Migration(format!("read migrations: {e}")))?;
    let mut out: Vec<Migration> = Vec::new();
    let mut seen: HashMap<u32, String> = HashMap::new();
    for entry in entries {
        let entry = entry.map_err(|e| DbError::Migration(format!("read migrations: {e}")))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path().is_dir() {
            continue;
        }
        if Path::new(&name).extension().and_then(|s| s.to_str()) != Some("sql") {
            continue;
        }
        let Some(version) = parse_migration_name(&name) else {
            return Err(DbError::Migration(format!(
                "migration file {name}: name must be NNNN_slug.sql"
            )));
        };
        if version == 0 {
            return Err(DbError::Migration(format!(
                "migration file {name}: version must be > 0"
            )));
        }
        if let Some(prev) = seen.insert(version, name.clone()) {
            return Err(DbError::Migration(format!(
                "migration version {version:04} is used by both {prev} and {name}"
            )));
        }
        let content = std::fs::read(entry.path())
            .map_err(|e| DbError::Migration(format!("read migration {name}: {e}")))?;
        let sql = String::from_utf8(content.clone())
            .map_err(|e| DbError::Migration(format!("migration {name}: not UTF-8: {e}")))?;
        let checksum = Sha256::digest(&content)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        out.push(Migration {
            version,
            name,
            sql,
            checksum,
        });
    }
    out.sort_by_key(|m| m.version);
    Ok(out)
}

/// Apply the repo's numbered migrations to `pool` (Go: `applyMigrations`
/// under the startup advisory lock).
///
/// Fails closed before writing anything when the database records a version
/// this binary does not ship, an applied migration whose name or checksum
/// differs from the file, or a pending migration older than the newest
/// applied one. Each pending migration then runs in its own transaction
/// together with its `schema_migrations` row; a failure rolls that one back
/// and stops, leaving earlier migrations applied. Idempotent on re-run.
pub async fn migrate(pool: &DbPool) -> Result<(), DbError> {
    migrate_dir(pool, &default_migrations_dir()).await
}

/// `migrate` with an explicit migrations directory (tests point this at a
/// temp copy; `ARTEX_MIGRATIONS_DIR` overrides the default instead).
pub async fn migrate_dir(pool: &DbPool, dir: &Path) -> Result<(), DbError> {
    let migrations = load_migrations(dir)?;
    let is_pg = detect_engine(pool).await? == "postgres";

    // Go: withSchemaMigrationLock pins a dedicated session for the advisory
    // lock; it must stay checked out for the whole run. SQLite (single
    // writer) has no advisory locks, matching Go's pg-only branch.
    let mut lock_conn = pool.acquire().await?;
    if is_pg {
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(SCHEMA_MIGRATION_LOCK_KEY)
            .execute(&mut *lock_conn)
            .await
            .map_err(|e| DbError::Migration(format!("advisory lock: {e}")))?;
    }

    let result = apply_migrations(pool, &migrations, is_pg).await;

    if is_pg {
        if let Err(e) = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(SCHEMA_MIGRATION_LOCK_KEY)
            .execute(&mut *lock_conn)
            .await
        {
            if result.is_ok() {
                return Err(DbError::Migration(format!("advisory unlock: {e}")));
            }
        }
    }
    drop(lock_conn);
    result
}

async fn apply_migrations(
    pool: &DbPool,
    migrations: &[Migration],
    is_pg: bool,
) -> Result<(), DbError> {
    let ddl = if is_pg {
        SCHEMA_MIGRATIONS_TABLE_PG
    } else {
        SCHEMA_MIGRATIONS_TABLE_SQLITE
    };
    sqlx::raw_sql(ddl)
        .execute(pool)
        .await
        .map_err(|e| DbError::Migration(format!("create schema_migrations: {e}")))?;

    let rows = sqlx::query(
        "SELECT CAST(version AS BIGINT) AS version, COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| DbError::Migration(format!("read schema_migrations: {e}")))?;

    let mut applied: HashMap<i64, (String, String)> = HashMap::new();
    let mut applied_versions: Vec<i64> = Vec::new();
    for r in &rows {
        let v: i64 = r
            .try_get(0)
            .map_err(|e| DbError::Migration(format!("read schema_migrations: {e}")))?;
        let name: String = r
            .try_get(1)
            .map_err(|e| DbError::Migration(format!("read schema_migrations: {e}")))?;
        let checksum: String = r
            .try_get(2)
            .map_err(|e| DbError::Migration(format!("read schema_migrations: {e}")))?;
        applied.insert(v, (name, checksum));
        applied_versions.push(v);
    }

    let by_version: HashMap<i64, &Migration> =
        migrations.iter().map(|m| (m.version as i64, m)).collect();

    // Fail closed: applied-but-missing, name mismatch, checksum mismatch.
    for &v in &applied_versions {
        let (name, checksum) = applied.get(&v).expect("version was just inserted").clone();
        let Some(m) = by_version.get(&v) else {
            return Err(DbError::Migration(format!(
                "migration {v:04} ({name}) is applied in the database but missing from this binary"
            )));
        };
        if name != m.name {
            return Err(DbError::Migration(format!(
                "migration {v:04}: database records file {name} but this binary has {}",
                m.name
            )));
        }
        if checksum != m.checksum {
            return Err(DbError::Migration(format!(
                "migration {v:04} ({}): checksum changed since it was applied (database {checksum}, file {}); published migrations must not be edited",
                m.name, m.checksum
            )));
        }
    }

    // Fail closed: a pending version below the newest applied one would run
    // out of order on this database.
    if let Some(&max_version) = applied_versions.last() {
        let max_name = &applied[&max_version].0;
        for m in migrations {
            let mv = m.version as i64;
            if !applied.contains_key(&mv) && mv < max_version {
                return Err(DbError::Migration(format!(
                    "migration {} ({mv:04}) is older than the applied migration {max_name} ({max_version:04}); migrations must be appended, never inserted",
                    m.name
                )));
            }
        }
    }

    for m in migrations {
        if applied.contains_key(&(m.version as i64)) {
            continue;
        }
        apply_migration(pool, m)
            .await
            .map_err(|e| {
                DbError::Migration(format!("migration {:04} ({}): {e}", m.version, m.name))
            })?;
    }
    Ok(())
}

async fn apply_migration(pool: &DbPool, m: &Migration) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    // No args: simple protocol, which allows several statements (Go parity).
    sqlx::raw_sql(&m.sql).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO schema_migrations(version, name, checksum) VALUES ($1, $2, $3)")
        .bind(i64::from(m.version))
        .bind(&m.name)
        .bind(&m.checksum)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// Re-run one migration file (must be idempotent) in its own transaction
/// under the schema xact lock (Go: `execEmbeddedMigration`). Does not touch
/// `schema_migrations`.
pub async fn exec_embedded_migration(pool: &DbPool, name: &str) -> Result<(), DbError> {
    if parse_migration_name(name).is_none() {
        return Err(DbError::Validation(format!(
            "migration file {name}: name must be NNNN_slug.sql"
        )));
    }
    let path = default_migrations_dir().join(name);
    let content = std::fs::read_to_string(&path)
        .map_err(|e| DbError::Migration(format!("read migration {name}: {e}")))?;
    let is_pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    if is_pg {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SCHEMA_MIGRATION_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| DbError::Migration(format!("coordinate with schema migration: {e}")))?;
    }
    sqlx::raw_sql(&content).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Row helpers (Go: db/rows.go)
// ---------------------------------------------------------------------------

/// Build `$2,$3,...` for `IN (...)` following one leading bound argument
/// (Go: `inListArgs`; the caller binds `first` then the ids in order).
pub fn in_list_args(count: usize) -> String {
    (0..count)
        .map(|i| format!("${}", i + 2))
        .collect::<Vec<_>>()
        .join(",")
}

fn row_pair_i64(r: &AnyRow) -> Result<(i64, i64), DbError> {
    Ok((r.try_get::<i64, _>(0)?, r.try_get::<i64, _>(1)?))
}

/// Run a two-i64-column query into a map (Go: `queryIDMap`).
pub async fn query_id_map(pool: &DbPool, query: &str) -> Result<HashMap<i64, i64>, DbError> {
    let rows = sqlx::query(query).fetch_all(pool).await?;
    let mut out = HashMap::with_capacity(rows.len());
    for r in &rows {
        let (k, v) = row_pair_i64(r)?;
        out.insert(k, v);
    }
    Ok(out)
}

/// Scoped variant: one leading `i64` bind (Go usage passes the exploration id).
pub async fn query_id_map_scoped(
    pool: &DbPool,
    query: &str,
    first: i64,
) -> Result<HashMap<i64, i64>, DbError> {
    let rows = sqlx::query(query).bind(first).fetch_all(pool).await?;
    let mut out = HashMap::with_capacity(rows.len());
    for r in &rows {
        let (k, v) = row_pair_i64(r)?;
        out.insert(k, v);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Server logs (Go: db/logs.go)
// ---------------------------------------------------------------------------

const LOG_SELECT: &str =
    "SELECT id, CAST(created_at AS TEXT) AS created_at, level, tag, text FROM server_logs";

fn row_to_log(r: &AnyRow) -> Result<DbLog, DbError> {
    let created_at = parse_db_ts(&r.try_get::<String, _>("created_at")?)?;
    Ok(DbLog {
        id: r.try_get("id")?,
        created_at,
        level: r.try_get("level")?,
        tag: r.try_get("tag")?,
        text: r.try_get("text")?,
    })
}

/// Insert one `server_logs` row and return its id (Go: `InsertLog`).
pub async fn insert_log(
    pool: &DbPool,
    level: &str,
    tag: &str,
    text: &str,
) -> Result<i64, DbError> {
    let row = sqlx::query(
        "INSERT INTO server_logs(level, tag, text) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(level)
    .bind(tag)
    .bind(text)
    .fetch_one(pool)
    .await?;
    Ok(row.try_get::<i64, _>(0)?)
}

/// Most recent logs, newest first (Go: `RecentLogs` — ORDER BY id DESC).
pub async fn recent_logs(pool: &DbPool, limit: i64) -> Result<Vec<DbLog>, DbError> {
    let rows = sqlx::query(&format!("{LOG_SELECT} ORDER BY id DESC LIMIT $1"))
        .bind(limit)
        .fetch_all(pool)
        .await?;
    rows.iter().map(row_to_log).collect()
}

/// Logs older than `before`, returned oldest-first (Go: `ListLogsBefore` —
/// DESC + reverse).
pub async fn list_logs_before(
    pool: &DbPool,
    before: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<DbLog>, DbError> {
    let is_pg = detect_engine(pool).await? == "postgres";
    let where_ts = if is_pg {
        "created_at < CAST($1 AS TIMESTAMPTZ)"
    } else {
        "created_at < $1"
    };
    let sql = format!("{LOG_SELECT} WHERE {where_ts} ORDER BY id DESC LIMIT $2");
    let rows = sqlx::query(&sql)
        .bind(bind_ts(&before))
        .bind(limit)
        .fetch_all(pool)
        .await?;
    let mut out: Vec<DbLog> = rows.iter().map(row_to_log).collect::<Result<Vec<_>, _>>()?;
    out.reverse();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Task constraints (Go: db/constraints.go)
// ---------------------------------------------------------------------------

const CONST_SELECT: &str = "SELECT id, kind, text, COALESCE(origin,'') AS origin, CAST(created_at AS TEXT) AS created_at FROM task_constraints WHERE exploration_id=$1 ORDER BY (kind='deny'), id";

/// This exploration's constraints, allow before deny, oldest first within each
/// group (Go: `ListConstraints`).
pub async fn list_constraints(
    pool: &DbPool,
    exploration_id: i64,
) -> Result<Vec<Constraint>, DbError> {
    let rows = sqlx::query(CONST_SELECT)
        .bind(exploration_id)
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|r| {
            Ok(Constraint {
                id: r.try_get("id")?,
                kind: r.try_get("kind")?,
                text: r.try_get("text")?,
                origin: r.try_get("origin")?,
                created_at: parse_db_ts(&r.try_get::<String, _>(4)?)?,
            })
        })
        .collect()
}

/// Insert one constraint (`kind` must be allow|deny; empty origin becomes
/// `system`), return its id (Go: `AddConstraint`).
pub async fn add_constraint(
    pool: &DbPool,
    exploration_id: i64,
    kind: &str,
    text: &str,
    origin: &str,
) -> Result<i64, DbError> {
    if kind != artex_core::foundation::KIND_ALLOW && kind != artex_core::foundation::KIND_DENY {
        return Err(DbError::Validation("kind must be allow or deny".into()));
    }
    let origin = if origin.is_empty() {
        artex_core::foundation::ORIGIN_DEFAULT
    } else {
        origin
    };
    let row = sqlx::query(
        "INSERT INTO task_constraints(exploration_id, kind, text, origin) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(exploration_id)
    .bind(kind)
    .bind(text)
    .bind(origin)
    .fetch_one(pool)
    .await?;
    Ok(row.try_get::<i64, _>(0)?)
}

/// Rewrite a constraint's kind + text, scoped to its exploration (Go:
/// `UpdateConstraint`). Errors `NotFound` when no such constraint exists.
pub async fn update_constraint(
    pool: &DbPool,
    exploration_id: i64,
    id: i64,
    kind: &str,
    text: &str,
) -> Result<(), DbError> {
    if kind != artex_core::foundation::KIND_ALLOW && kind != artex_core::foundation::KIND_DENY {
        return Err(DbError::Validation("kind must be allow or deny".into()));
    }
    let is_pg = detect_engine(pool).await? == "postgres";
    let now_expr = if is_pg { "now()" } else { "CURRENT_TIMESTAMP" };
    let sql = format!(
        "UPDATE task_constraints SET kind=$1, text=$2, updated_at={now_expr} WHERE id=$3 AND exploration_id=$4"
    );
    let res = sqlx::query(&sql)
        .bind(kind)
        .bind(text)
        .bind(id)
        .bind(exploration_id)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound("constraint does not exist".into()));
    }
    Ok(())
}

/// Remove a constraint scoped to its exploration (Go: `DeleteConstraint`).
/// Errors `NotFound` when no such constraint exists.
pub async fn delete_constraint(pool: &DbPool, exploration_id: i64, id: i64) -> Result<(), DbError> {
    let res = sqlx::query("DELETE FROM task_constraints WHERE id=$1 AND exploration_id=$2")
        .bind(id)
        .bind(exploration_id)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound("constraint does not exist".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_tag() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    fn migrations_dir() -> PathBuf {
        default_migrations_dir()
    }

    fn sqlite_url() -> String {
        let path = std::env::temp_dir().join(format!("artex-db-{}.sqlite", tmp_tag()));
        format!("sqlite://{}?mode=rwc", path.display())
    }

    async fn fresh_sqlite() -> DbPool {
        let pool = open_sqlite(&sqlite_url()).await.unwrap();
        // Fixtures: server_logs / task_constraints live in db/schema.sql
        // (not in migrations); mirror their shape with SQLite-compatible DDL.
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS server_logs (\
                id INTEGER PRIMARY KEY AUTOINCREMENT,\
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S','now')),\
                level TEXT NOT NULL DEFAULT 'info',\
                tag TEXT NOT NULL DEFAULT '',\
                text TEXT NOT NULL DEFAULT '')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS task_constraints (\
                id INTEGER PRIMARY KEY AUTOINCREMENT,\
                exploration_id INTEGER NOT NULL,\
                kind TEXT NOT NULL CHECK (kind IN ('allow','deny')),\
                text TEXT NOT NULL,\
                origin TEXT,\
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S','now')),\
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S','now')))",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn manifest_tables() -> Vec<String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("contracts")
            .join("schema-manifest.json");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        v["all_tables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn load_migrations_real_dir_is_sorted_and_hashed() {
        let ms = load_migrations(&migrations_dir()).unwrap();
        assert_eq!(ms.len(), 35, "Go embeds exactly 35 migrations");
        assert_eq!(ms[0].version, 1);
        assert_eq!(ms[0].name, "0001_llm_records.sql");
        assert!(ms.windows(2).all(|w| w[0].version < w[1].version));
        assert!(ms.iter().all(|m| m.checksum.len() == 64));
    }

    #[test]
    fn parse_migration_name_rejects_bad_names() {
        assert!(parse_migration_name("0001_llm_records.sql").is_some());
        assert_eq!(parse_migration_name("0007_x.sql"), Some(7));
        assert!(parse_migration_name("001_short.sql").is_none()); // NNNN required
        assert!(parse_migration_name("0001-Bad_Name.sql").is_none()); // no caps/hyphen
        assert!(parse_migration_name("1234_slug.txt").is_none());
        assert!(parse_migration_name("abcd_slug.sql").is_none());
    }

    #[test]
    fn load_migrations_rejects_bad_name_and_duplicates() {
        let root = std::env::temp_dir().join(format!("artex-mig-{}", tmp_tag()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("0001_ok.sql"), "CREATE TABLE t (x INT);").unwrap();
        std::fs::write(root.join("README.md"), "ignored").unwrap();
        let ms = load_migrations(&root).unwrap();
        assert_eq!(ms.len(), 1);
        std::fs::write(root.join("bad name.sql"), "SELECT 1;").unwrap();
        assert!(load_migrations(&root)
            .unwrap_err()
            .to_string()
            .contains("NNNN_slug.sql"));
        std::fs::remove_file(root.join("bad name.sql")).unwrap();
        std::fs::write(root.join("0001_dup.sql"), "SELECT 1;").unwrap();
        assert!(load_migrations(&root)
            .unwrap_err()
            .to_string()
            .contains("used by both"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn parse_db_ts_accepts_engine_text_shapes() {
        // SQLite strftime output (UTC assumed).
        let dt = parse_db_ts("2026-12-14 05:30:00").unwrap();
        assert_eq!(dt.to_rfc3339(), "2026-12-14T05:30:00+00:00");
        // PostgreSQL ::text output with +HH offset.
        let dt = parse_db_ts("2026-12-14 05:30:00+00").unwrap();
        assert_eq!(dt.to_rfc3339(), "2026-12-14T05:30:00+00:00");
        // Fractional + full offset.
        let dt = parse_db_ts("2026-12-14T05:30:00.250+02:00").unwrap();
        assert_eq!(dt.to_rfc3339(), "2026-12-14T03:30:00.250+00:00");
        assert!(parse_db_ts("not a timestamp").is_err());
    }

    /// Portable synthetic migrations for exercising the engine on SQLite.
    /// The real 35 files target PostgreSQL DDL (Go runs them on Postgres
    /// only, via embed+pgx); the real-directory round-trip is asserted in
    /// the PostgreSQL parity test below.
    fn synthetic_migrations(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("0001_alpha.sql"),
            "CREATE TABLE alpha (id INTEGER PRIMARY KEY, name TEXT);\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("0002_beta.sql"),
            "CREATE TABLE beta (x INT);\nINSERT INTO beta VALUES (1);\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("0003_gamma.sql"),
            "CREATE TABLE gamma (y TEXT DEFAULT 'ok');\n",
        )
        .unwrap();
    }

    #[tokio::test]
    async fn migrate_roundtrip_sqlite_creates_all_tables() {
        let dir = std::env::temp_dir().join(format!("artex-mig-{}", tmp_tag()));
        synthetic_migrations(&dir);
        let pool = open_sqlite(&sqlite_url()).await.unwrap();
        migrate_dir(&pool, &dir).await.unwrap();
        let rows = sqlx::query(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let mut got: Vec<String> = Vec::new();
        for r in &rows {
            got.push(r.try_get::<String, _>(0).unwrap());
        }
        assert_eq!(
            got,
            vec!["alpha", "beta", "gamma", "schema_migrations"],
            "migration round-trip must create every table + the tracking table"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn migrate_is_idempotent_and_records_all() {
        let dir = std::env::temp_dir().join(format!("artex-mig-{}", tmp_tag()));
        synthetic_migrations(&dir);
        let pool = open_sqlite(&sqlite_url()).await.unwrap();
        migrate_dir(&pool, &dir).await.unwrap();
        migrate_dir(&pool, &dir).await.unwrap(); // re-run must be a no-op
        let n: i64 = sqlx::query("SELECT COUNT(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
        assert_eq!(n, 3);
        let beta: i64 = sqlx::query("SELECT COUNT(*) FROM beta")
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
        assert_eq!(beta, 1, "0002 must not re-run");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn tampered_checksum_fails_closed() {
        let dir = std::env::temp_dir().join(format!("artex-mig-{}", tmp_tag()));
        synthetic_migrations(&dir);
        let pool = open_sqlite(&sqlite_url()).await.unwrap();
        migrate_dir(&pool, &dir).await.unwrap();
        std::fs::write(dir.join("0002_beta.sql"), "-- tampered\n").unwrap();
        let err = migrate_dir(&pool, &dir).await.unwrap_err().to_string();
        assert!(err.contains("checksum changed"), "got: {err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn missing_applied_version_fails_closed() {
        let dir = std::env::temp_dir().join(format!("artex-mig-{}", tmp_tag()));
        synthetic_migrations(&dir);
        let pool = open_sqlite(&sqlite_url()).await.unwrap();
        migrate_dir(&pool, &dir).await.unwrap();
        std::fs::remove_file(dir.join("0003_gamma.sql")).unwrap();
        let err = migrate_dir(&pool, &dir).await.unwrap_err().to_string();
        assert!(err.contains("missing from this binary"), "got: {err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn inserted_older_pending_fails_closed() {
        let dir = std::env::temp_dir().join(format!("artex-mig-{}", tmp_tag()));
        synthetic_migrations(&dir);
        std::fs::remove_file(dir.join("0002_beta.sql")).unwrap();
        let pool = open_sqlite(&sqlite_url()).await.unwrap();
        migrate_dir(&pool, &dir).await.unwrap(); // applies 1 + 3, max stays 3
        std::fs::write(
            dir.join("0002_late_insert.sql"),
            "CREATE TABLE late_insert (x INT);",
        )
        .unwrap();
        let err = migrate_dir(&pool, &dir).await.unwrap_err().to_string();
        assert!(err.contains("never inserted"), "got: {err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn failing_migration_rolls_back_its_record() {
        let dir = std::env::temp_dir().join(format!("artex-mig-{}", tmp_tag()));
        synthetic_migrations(&dir);
        std::fs::write(
            dir.join("0004_broken.sql"),
            "CREATE TABLE good_table (x INT); INSERT INTO no_such_table VALUES (1);",
        )
        .unwrap();
        let pool = open_sqlite(&sqlite_url()).await.unwrap();
        let err = migrate_dir(&pool, &dir).await.unwrap_err().to_string();
        assert!(err.contains("0004 (0004_broken.sql)"), "got: {err}");
        let n: i64 = sqlx::query("SELECT COUNT(*) FROM schema_migrations WHERE version=4")
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
        assert_eq!(n, 0, "tx-per-migration must roll back the record");
        let t: i64 = sqlx::query(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='good_table'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
        assert_eq!(t, 0, "tx-per-migration must roll back the DDL");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn logs_roundtrip() {
        let pool = fresh_sqlite().await;
        let id1 = insert_log(&pool, "info", "boot", "one").await.unwrap();
        let id2 = insert_log(&pool, "warn", "agent", "two").await.unwrap();
        assert!(id2 > id1);
        let recent = recent_logs(&pool, 10).await.unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].text, "two", "newest first (Go parity)");
        assert_eq!(recent[0].level, "warn");
        let limited = recent_logs(&pool, 1).await.unwrap();
        assert_eq!(limited.len(), 1);
        let future = Utc::now() + chrono::Duration::seconds(60);
        let before = list_logs_before(&pool, future, 10).await.unwrap();
        assert_eq!(before[0].text, "one", "reversed to oldest-first (Go parity)");
    }

    #[tokio::test]
    async fn constraints_crud_and_errors() {
        let pool = fresh_sqlite().await;
        let id = add_constraint(&pool, 7, "allow", "scan /api", "")
            .await
            .unwrap();
        add_constraint(&pool, 7, "deny", "no sqlmap", "human")
            .await
            .unwrap();
        let list = list_constraints(&pool, 7).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].kind, "allow", "allow before deny (Go parity)");
        assert_eq!(list[0].origin, "system", "empty origin defaults to system");
        assert_eq!(list[1].origin, "human");
        update_constraint(&pool, 7, id, "deny", "scan /admin only")
            .await
            .unwrap();
        let list = list_constraints(&pool, 7).await.unwrap();
        assert!(
            list.iter()
                .any(|c| c.text == "scan /admin only" && c.kind == "deny" && c.id == id),
            "updated row must carry new kind+text (got {list:?})"
        );
        assert!(matches!(
            add_constraint(&pool, 7, "maybe", "x", "").await,
            Err(DbError::Validation(_))
        ));
        assert!(matches!(
            update_constraint(&pool, 7, 9999, "allow", "x").await,
            Err(DbError::NotFound(_))
        ));
        assert!(matches!(
            delete_constraint(&pool, 7, 9999).await,
            Err(DbError::NotFound(_))
        ));
        delete_constraint(&pool, 7, id).await.unwrap();
        assert_eq!(list_constraints(&pool, 7).await.unwrap().len(), 1);
    }

    #[test]
    fn in_list_args_matches_go() {
        assert_eq!(in_list_args(0), "");
        assert_eq!(in_list_args(1), "$2");
        assert_eq!(in_list_args(3), "$2,$3,$4");
    }

    #[tokio::test]
    async fn query_id_map_scoped_roundtrip() {
        let pool = fresh_sqlite().await;
        sqlx::query("INSERT INTO task_constraints(exploration_id, kind, text) VALUES ($1,$2,$3)")
            .bind(5)
            .bind("allow")
            .bind("a")
            .execute(&pool)
            .await
            .unwrap();
        let m = query_id_map_scoped(
            &pool,
            "SELECT CAST(exploration_id AS BIGINT), CAST(id AS BIGINT) FROM task_constraints WHERE exploration_id=$1",
            5,
        )
        .await
        .unwrap();
        assert_eq!(m.len(), 1);
        assert!(m.contains_key(&5));
    }

    #[tokio::test]
    async fn detect_engine_reports_sqlite_for_sqlite_pool() {
        let pool = open_sqlite(&sqlite_url()).await.unwrap();
        assert_eq!(detect_engine(&pool).await.unwrap(), "sqlite");
    }

    /// Real-PostgreSQL parity run (Go's production engine). Uses the local
    /// test container when reachable; skips honestly otherwise (PG-BLOCKED).
    #[tokio::test]
    async fn postgres_schema_and_migrations_parity() {
        let dsn = std::env::var("ARTEX_PG_TEST_DSN")
            .unwrap_or_else(|_| "postgres://postgres:***@127.0.0.1:5433/artex_rs_test".into());
        if ensure_database(&dsn).await.is_err() {
            eprintln!("PG-SKIP: ensure_database failed for {dsn}");
            return;
        }
        let pool = match open_postgres(&dsn).await {
            Ok(p) => p,
            Err(e) => {
                eprintln!("PG-SKIP: unreachable at {dsn}: {e}");
                return;
            }
        };
        assert_eq!(detect_engine(&pool).await.unwrap(), "postgres");
        let schema_sql = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("db")
                .join("schema.sql"),
        )
        .unwrap();
        apply_schema(&pool, &schema_sql).await.unwrap();
        migrate(&pool).await.unwrap();
        migrate(&pool).await.unwrap();
        let rows = sqlx::query(
            "SELECT CAST(table_name AS TEXT) FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let mut got: Vec<String> = Vec::new();
        for r in &rows {
            got.push(r.try_get::<String, _>(0).unwrap());
        }
        for want in manifest_tables() {
            assert!(got.contains(&want), "postgres missing {want}");
        }
        let n: i64 = sqlx::query("SELECT COUNT(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
        assert_eq!(n, 35, "all 35 real migrations must be recorded on Postgres");
        let id = insert_log(&pool, "info", "pgtest", "hello").await.unwrap();
        assert!(id > 0);
        let recent = recent_logs(&pool, 5).await.unwrap();
        assert_eq!(recent[0].text, "hello");
        pool.close().await;
    }
}
