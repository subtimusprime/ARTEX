# P1 foundation handoff

BLOCKER: requested foundation task is incomplete.

Changed only:
- rs/artex-core/src/foundation.rs: added DbLog and shared constants.
- rs/artex-db/src/foundation.rs: added DbPool alias, DbError, open_sqlite/open_postgres, and explicit failing migrate placeholder (not a completed migration engine).

Verification: cargo build --workspace stopped in artex-db with unresolved sqlx::Any/AnyPool and sqlx::any because crate Cargo.toml lacks SQLx feature `any`. Per scope rules, crate manifests cannot be changed. cargo test and clippy were not reached. No PostgreSQL test executed.

Go db behavior, row helpers, logs, migration engine, constraints/constants, 35-migration SQLite round-trip, and ported tests remain unimplemented. Tests ported/skipped: none.

DEPS: sqlx feature `any` needed for a unified Pool<Any>; cannot enable it within this node scope. A follow-up may instead use distinct Pool<Sqlite>/Pool<Postgres> types, but broader migration implementation and tests are still required.

Public signatures currently present:
pub type DbPool = Pool<Any>;
pub enum DbError { Sql(sqlx::Error), Migration(String) }
pub async fn open_sqlite(url: &str) -> Result<DbPool, DbError>
pub async fn open_postgres(url: &str) -> Result<DbPool, DbError>
pub async fn migrate(_pool: &DbPool) -> Result<(), DbError>
