//! Database foundation surface. Full Go-compatible migration implementation remains open.

use sqlx::{Any, AnyPool, Pool};
use thiserror::Error;

/// Shared pool type for domain modules.
pub type DbPool = Pool<Any>;

/// Errors returned by database foundation operations.
#[derive(Debug, Error)]
pub enum DbError {
    /// SQLx database error.
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
    /// Migration validation or execution error.
    #[error("migration error: {0}")]
    Migration(String),
}

/// Connect to an SQLite database URL.
pub async fn open_sqlite(url: &str) -> Result<DbPool, DbError> {
    sqlx::any::install_default_drivers();
    Ok(AnyPool::connect(url).await?)
}

/// Connect to a PostgreSQL URL.
pub async fn open_postgres(url: &str) -> Result<DbPool, DbError> {
    sqlx::any::install_default_drivers();
    Ok(AnyPool::connect(url).await?)
}

/// Apply the schema's numbered migrations.
///
/// BLOCKED: Go's migration engine and dual-engine SQL translation have not yet
/// been ported; this function fails explicitly rather than silently skipping DDL.
pub async fn migrate(_pool: &DbPool) -> Result<(), DbError> {
    Err(DbError::Migration("not implemented: migration engine port pending".into()))
}
