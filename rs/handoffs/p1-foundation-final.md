# P1 foundation — FINAL API (parent-executed, 2026-12-14)

Status: DONE. `cargo build --workspace` green, `cargo test -p artex-core -p artex-db` 16/16,
`cargo clippy --workspace --all-targets -- -D warnings` exit 0. Verified against a real
PostgreSQL 16 (docker `artex-pg-test`, 127.0.0.1:5433, postgres/postgres) AND sqlite.
The Go production engine is PostgreSQL; sqlite support is dual-engine insurance.

Canonical sources — READ THEM, they are the truth:
- `rs/artex-core/src/foundation.rs`
- `rs/artex-db/src/foundation.rs`

## Public API (verbatim signatures)

### artex-core::foundation
```rust
pub struct DbLog { pub id: i64, pub created_at: DateTime<Utc>, pub level: String, pub tag: String, pub text: String }
pub struct Constraint { pub id: i64, pub kind: String, pub text: String, pub origin: String, pub created_at: DateTime<Utc> }
// kinds: KIND_BEGIN KIND_GOAL KIND_INTENT KIND_FACT KIND_FINDING KIND_HINT KIND_DIGEST
// states: STATE_DIGEST_ACTIVE STATE_DIGEST_SUPERSEDED STATE_ORIGIN STATE_INTENT_DELETED
// rels:   REL_SPAWNS REL_DERIVED_FROM REL_YIELDS REL_PROVES REL_COVERS
// fact subtypes: FACT_SUBTYPE_HYPOTHESIS CAPABILITY GATE_CONSTANT TARGET_FINGERPRINT DISCOVERY_COVERAGE
// constraints: KIND_ALLOW KIND_DENY ORIGIN_GOALS ORIGIN_HUMAN ORIGIN_SYSTEM ORIGIN_DEFAULT
// pool/lock: SCHEMA_MIGRATION_LOCK_KEY (7337741001) MAX_OPEN_CONNECTIONS (32)
//            CONNECTION_MAX_IDLE_SECONDS CONNECTION_MAX_LIFETIME_SECONDS
//            SCHEMA_DEADLOCK_RETRY_DELAYS_MS ([100,250,500,1000]) POSTGRES_DEADLOCK_SQLSTATE ("40P01")
```

### artex-db::foundation
```rust
pub type DbPool = Pool<Any>;
pub enum DbError { Sql(sqlx::Error), Migration(String), Validation(String), NotFound(String) }
pub struct Migration { pub version: u32, pub name: String, pub sql: String, pub checksum: String }

pub async fn open_sqlite(url: &str) -> Result<DbPool, DbError>;      // "sqlite://path?mode=rwc"
pub async fn open_postgres(url: &str) -> Result<DbPool, DbError>;    // "postgres://..."
pub async fn ensure_database(dsn: &str) -> Result<(), DbError>;      // pg-only, best-effort like Go
pub async fn detect_engine(pool: &DbPool) -> Result<&'static str, DbError>; // "postgres" | "sqlite"
pub fn is_postgres_deadlock(err: &sqlx::Error) -> bool;
pub async fn apply_schema(pool: &DbPool, schema_sql: &str) -> Result<(), DbError>; // deadlock retry
pub fn default_migrations_dir() -> PathBuf;                          // repo/db/migrations, env ARTEX_MIGRATIONS_DIR
pub fn load_migrations(dir: &Path) -> Result<Vec<Migration>, DbError>;
pub async fn migrate(pool: &DbPool) -> Result<(), DbError>;
pub async fn migrate_dir(pool: &DbPool, dir: &Path) -> Result<(), DbError>;
pub async fn exec_embedded_migration(pool: &DbPool, name: &str) -> Result<(), DbError>;
pub fn in_list_args(count: usize) -> String;                         // "$2,$3,..." after one leading bind
pub async fn query_id_map(pool: &DbPool, query: &str) -> Result<HashMap<i64, i64>, DbError>;
pub async fn query_id_map_scoped(pool: &DbPool, query: &str, first: i64) -> Result<HashMap<i64, i64>, DbError>;
pub async fn insert_log(pool: &DbPool, level: &str, tag: &str, text: &str) -> Result<i64, DbError>;
pub async fn recent_logs(pool: &DbPool, limit: i64) -> Result<Vec<DbLog>, DbError>;            // newest first
pub async fn list_logs_before(pool: &DbPool, before: DateTime<Utc>, limit: i64) -> Result<Vec<DbLog>, DbError>; // oldest first
pub async fn list_constraints(pool: &DbPool, exploration_id: i64) -> Result<Vec<Constraint>, DbError>;
pub async fn add_constraint(pool: &DbPool, exploration_id: i64, kind: &str, text: &str, origin: &str) -> Result<i64, DbError>;
pub async fn update_constraint(pool: &DbPool, exploration_id: i64, id: i64, kind: &str, text: &str) -> Result<(), DbError>;
pub async fn delete_constraint(pool: &DbPool, exploration_id: i64, id: i64) -> Result<(), DbError>;
pub fn parse_db_ts(s: &str) -> Result<DateTime<Utc>, DbError>;       // TEXT-ts bridge, see rules
```

## Sibling-module rules (learned the hard way — follow these)

1. sqlx `Any` canonical types only: bind/decode integers as `i64` (never `i32`/`i`-specific),
   text as `String`, bytes as `Vec<u8>`, bool as `bool`.
2. `DateTime<Utc>` is NOT encodable/decodable at the Any layer. Timestamps cross as TEXT:
   select `CAST(col AS TEXT) AS col` + `parse_db_ts`; compare against `bind_ts`-style strings
   (pg: `CAST($1 AS TIMESTAMPTZ)` when binding a timestamp).
3. Multi-statement scripts: `sqlx::raw_sql(script).execute(executor)` (simple protocol).
   Single statements with binds: `sqlx::query(...).bind(...).fetch_*/execute(...)`.
4. Transactions: `let mut conn = pool.acquire().await?; let mut tx = conn.begin().await?;`
   — `begin` needs `use sqlx::Acquire;`. `tx.commit().await?`.
5. Never call `conn.engine()`/`raw_execute()` on `PoolConnection` (not exposed at Any layer) —
   use `detect_engine(pool)` and `raw_sql` instead.
6. Tests: in-file `#[cfg(test)] mod tests` with `#[tokio::test]`. sqlite fixtures via temp files
   (`sqlite:///tmp/<uuid>.sqlite?mode=rwc`) + `sqlx::raw_sql` CREATE TABLE fixtures.
   PG integration tests: dsn from `ARTEX_PG_TEST_DSN` env, default
   `postgres://postgres:***@127.0.0.1:5433/<your db>`; on connect failure
   `eprintln!("PG-SKIP: {e}")` and return — never fake it.
   The real 35 migrations are PostgreSQL DDL; on sqlite exercise engine behaviour only with
   portable synthetic SQL (see foundation tests for the pattern).
7. Crate deps already available in artex-db: sqlx(any,sqlite,postgres,runtime-tokio-rustls,
   macros,chrono,uuid,json), tokio, serde, serde_json, thiserror, sha2, chrono, uuid, tracing,
   artex-core. Missing dep -> `DEPS:` line in your handoff, do not edit Cargo.toml.

## Deferred out of foundation scope (port in the owning nodes / server phase)
- `db/db.go` seeding: `seedBuiltins`, `seedDefaultAssetInterceptRules`, `seedDefaultInterceptRules`
  V1–V6, `pipeIntoShellRegex` (bulk data blobs).
- `SuffixTestDatabase` / `testSchemaReady` (Go test-harness helpers, Rust equivalent TBD in tests).
- `DSN()` env/config precedence (belongs to artex-config, P1 config cluster).
