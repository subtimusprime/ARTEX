//! User, identity, session, and task credential stores and natural key helpers.

use artex_core::users_auth::{
    NewUser, TaskCredential, TaskCredentialInput, User, UserSession, SESSION_CLIENT_IP_MAX,
    SESSION_USER_AGENT_MAX, USERNAME_MAX_CHARS, USER_SOURCE_LOCAL,
};
use chrono::{DateTime, Utc};
use sqlx::any::AnyRow;
use sqlx::{Acquire, Row};

use crate::foundation::{detect_engine, parse_db_ts, DbError, DbPool};

pub const ERR_USERNAME_TAKEN: &str = "a user with this username already exists";
pub const ERR_IDENTITY_LINKED: &str = "this identity is already linked to a user";
pub const ERR_USER_INVALID: &str = "invalid user";
pub const ERR_SESSION_ID_NEEDED: &str = "session id is required";
pub const ERR_USER_DISABLED: &str = "user is disabled or does not exist";
pub const ERR_LAST_BREAK_GLASS: &str = "the last enabled break-glass user cannot be disabled";
pub const ERR_TASK_CREDENTIAL_INVALID: &str = "credential domain and username are required";

const USER_COLS: &str =
    "id, username, display_name, email, COALESCE(password_hash, '') AS password_hash,
    source, CASE WHEN is_break_glass THEN 1 ELSE 0 END AS is_break_glass,
    CAST(disabled_at AS TEXT) AS disabled_at, CAST(created_at AS TEXT) AS created_at,
    CAST(updated_at AS TEXT) AS updated_at, CAST(last_login_at AS TEXT) AS last_login_at";

fn validation(message: &str) -> DbError {
    DbError::Validation(message.into())
}

fn user_invalid(reason: &str) -> DbError {
    DbError::Validation(format!("{ERR_USER_INVALID}: {reason}"))
}

fn ts(row: &AnyRow, column: &str) -> Result<DateTime<Utc>, DbError> {
    parse_db_ts(&row.try_get::<String, _>(column)?)
}

fn optional_ts(row: &AnyRow, column: &str) -> Result<Option<DateTime<Utc>>, DbError> {
    row.try_get::<Option<String>, _>(column)?
        .as_deref()
        .map(parse_db_ts)
        .transpose()
}

fn user(row: AnyRow) -> Result<User, DbError> {
    Ok(User {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        display_name: row.try_get("display_name")?,
        email: row.try_get("email")?,
        password_hash: row.try_get("password_hash")?,
        source: row.try_get("source")?,
        is_break_glass: row.try_get::<i64, _>("is_break_glass")? != 0,
        disabled_at: optional_ts(&row, "disabled_at")?,
        created_at: ts(&row, "created_at")?,
        updated_at: ts(&row, "updated_at")?,
        last_login_at: optional_ts(&row, "last_login_at")?,
    })
}

fn is_constraint(
    err: &sqlx::Error,
    pg_code: &str,
    constraint: &str,
    sqlite_code: &str,
    sqlite_message: &str,
) -> bool {
    err.as_database_error().is_some_and(|err| {
        let code = err.code();
        (code.as_deref() == Some(pg_code) && err.constraint() == Some(constraint))
            || (code.as_deref() == Some(sqlite_code) && err.message() == sqlite_message)
    })
}

/// Insert an account, enforcing local-only passwords and case-insensitive username uniqueness.
pub async fn create_user(pool: &DbPool, input: NewUser) -> Result<User, DbError> {
    let username = input.username.trim();
    if username.is_empty() {
        return Err(user_invalid("username is required"));
    }
    if username.chars().count() > USERNAME_MAX_CHARS {
        return Err(user_invalid(&format!(
            "username is longer than {USERNAME_MAX_CHARS} characters"
        )));
    }
    if username.chars().any(char::is_control) {
        return Err(user_invalid("username contains a control character"));
    }
    let source = if input.source.is_empty() {
        USER_SOURCE_LOCAL
    } else {
        &input.source
    };
    if !input.password_hash.is_empty() && source != USER_SOURCE_LOCAL {
        return Err(user_invalid("only a local user can have a password"));
    }
    let result = sqlx::query(&format!(
        "INSERT INTO users(username,display_name,email,password_hash,source)
        VALUES ($1,$2,$3,NULLIF($4,''),$5) RETURNING {USER_COLS}"
    ))
    .bind(username)
    .bind(&input.display_name)
    .bind(input.email.as_deref())
    .bind(&input.password_hash)
    .bind(source)
    .fetch_one(pool)
    .await;
    match result {
        Err(e)
            if is_constraint(
                &e,
                "23505",
                "uq_users_username_lower",
                "2067",
                "UNIQUE constraint failed: index 'uq_users_username_lower'",
            ) =>
        {
            Err(validation(ERR_USERNAME_TAKEN))
        }
        result => user(result?),
    }
}

pub async fn get_user_by_id(pool: &DbPool, id: i64) -> Result<Option<User>, DbError> {
    sqlx::query(&format!("SELECT {USER_COLS} FROM users WHERE id=$1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(user)
        .transpose()
}

/// Case-insensitive, trimmed lookup; includes disabled users.
pub async fn get_user_by_username(pool: &DbPool, username: &str) -> Result<Option<User>, DbError> {
    sqlx::query(&format!(
        "SELECT {USER_COLS} FROM users WHERE lower(username)=lower($1)"
    ))
    .bind(username.trim())
    .fetch_optional(pool)
    .await?
    .map(user)
    .transpose()
}

/// An empty hash clears the password. Does not revoke sessions.
pub async fn set_user_password(pool: &DbPool, id: i64, hash: &str) -> Result<bool, DbError> {
    // Put $1 first in the SQL for SQLite's numbered parameter ordering.
    let result = sqlx::query(
        "UPDATE users SET password_hash=NULLIF($1,''), updated_at=CURRENT_TIMESTAMP WHERE id=$2",
    )
    .bind(hash)
    .bind(id)
    .execute(pool)
    .await;
    match result {
        Err(e)
            if is_constraint(
                &e,
                "23514",
                "users_password_local_only",
                "275",
                "CHECK constraint failed: users_password_local_only",
            ) =>
        {
            Err(user_invalid("only a local user can have a password"))
        }
        result => Ok(result?.rows_affected() != 0),
    }
}

/// Disable the account and revoke its sessions atomically. Keep the original disabled time.
pub async fn disable_user(pool: &DbPool, id: i64) -> Result<bool, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    if !pg {
        // Acquire SQLite's writer reservation before reading; avoid a deferred
        // read-to-write lock upgrade while a competing disable is running.
        sqlx::query("UPDATE users SET id=id WHERE 0")
            .execute(&mut *tx)
            .await?;
    }
    let lock = if pg { " FOR UPDATE" } else { "" };
    let rows = sqlx::query(&format!(
        "SELECT id FROM users WHERE is_break_glass AND disabled_at IS NULL ORDER BY id{lock}"
    ))
    .fetch_all(&mut *tx)
    .await?;
    if let [only] = rows.as_slice() {
        if only.try_get::<i64, _>(0)? == id {
            return Err(validation(ERR_LAST_BREAK_GLASS));
        }
    }
    let changed = sqlx::query(
        "UPDATE users SET disabled_at=COALESCE(disabled_at,CURRENT_TIMESTAMP),
        updated_at=CURRENT_TIMESTAMP WHERE id=$1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if changed {
        sqlx::query("UPDATE user_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=$1 AND revoked_at IS NULL")
            .bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(changed)
}

pub async fn link_identity(
    pool: &DbPool,
    user_id: i64,
    provider_id: &str,
    subject: &str,
) -> Result<(), DbError> {
    if provider_id.is_empty() || subject.is_empty() {
        return Err(user_invalid("provider and subject are required"));
    }
    let result =
        sqlx::query("INSERT INTO user_identities(user_id,provider_id,subject) VALUES ($1,$2,$3)")
            .bind(user_id)
            .bind(provider_id)
            .bind(subject)
            .execute(pool)
            .await;
    match result {
        Err(e)
            if is_constraint(
                &e,
                "23505",
                "uq_user_identities_provider_subject",
                "2067",
                "UNIQUE constraint failed: user_identities.provider_id, user_identities.subject",
            ) =>
        {
            Err(validation(ERR_IDENTITY_LINKED))
        }
        result => {
            result?;
            Ok(())
        }
    }
}

/// Identity subjects are opaque and matched exactly.
pub async fn get_user_by_identity(
    pool: &DbPool,
    provider_id: &str,
    subject: &str,
) -> Result<Option<User>, DbError> {
    sqlx::query(&format!(
        "SELECT {USER_COLS} FROM users WHERE id=(
        SELECT user_id FROM user_identities WHERE provider_id=$1 AND subject=$2)"
    ))
    .bind(provider_id)
    .bind(subject)
    .fetch_optional(pool)
    .await?
    .map(user)
    .transpose()
}

const SESSION_COLS: &str = "id, user_id, CAST(created_at AS TEXT) AS created_at,
    CAST(expires_at AS TEXT) AS expires_at, CAST(last_seen_at AS TEXT) AS last_seen_at,
    CAST(revoked_at AS TEXT) AS revoked_at, user_agent, client_ip";

fn session(row: &AnyRow, username: String, user_disabled: bool) -> Result<UserSession, DbError> {
    Ok(UserSession {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        created_at: ts(row, "created_at")?,
        expires_at: ts(row, "expires_at")?,
        last_seen_at: ts(row, "last_seen_at")?,
        revoked_at: optional_ts(row, "revoked_at")?,
        user_agent: row.try_get("user_agent")?,
        client_ip: row.try_get("client_ip")?,
        username,
        user_disabled,
    })
}

fn cut_utf8(value: &str, max: usize) -> &str {
    let mut end = value.len().min(max);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Create a session only for an enabled user. The caller supplies the random token ID.
pub async fn create_session(
    pool: &DbPool,
    id: &str,
    user_id: i64,
    expires_at: DateTime<Utc>,
    user_agent: &str,
    client_ip: &str,
) -> Result<UserSession, DbError> {
    if id.is_empty() {
        return Err(validation(ERR_SESSION_ID_NEEDED));
    }
    let pg = detect_engine(pool).await? == "postgres";
    // A PostgreSQL row lock serializes issuance with disable even though the
    // FK by itself only locks keys (not non-key disabled_at updates).
    let (expiry, lock) = if pg {
        ("CAST($2 AS TIMESTAMPTZ)", " FOR UPDATE")
    } else {
        ("$2", "")
    };
    let expiry_text = if pg {
        expires_at.to_rfc3339()
    } else {
        expires_at.format("%Y-%m-%d %H:%M:%S%.f").to_string()
    };
    let row = sqlx::query(&format!(
        "INSERT INTO user_sessions(id,user_id,expires_at,user_agent,client_ip)
        SELECT $1,id,{expiry},$3,$4 FROM users WHERE id=$5 AND disabled_at IS NULL{lock}
        RETURNING {SESSION_COLS}"
    ))
    .bind(id)
    .bind(expiry_text)
    .bind(cut_utf8(user_agent, SESSION_USER_AGENT_MAX))
    .bind(cut_utf8(client_ip, SESSION_CLIENT_IP_MAX))
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| validation(ERR_USER_DISABLED))?;
    session(&row, String::new(), false)
}

/// Get a session, including inactive ones. Call `UserSession::active` to check validity.
pub async fn get_session(pool: &DbPool, id: &str) -> Result<Option<UserSession>, DbError> {
    sqlx::query(
        "SELECT s.id, s.user_id, CAST(s.created_at AS TEXT) AS created_at,
        CAST(s.expires_at AS TEXT) AS expires_at, CAST(s.last_seen_at AS TEXT) AS last_seen_at,
        CAST(s.revoked_at AS TEXT) AS revoked_at, s.user_agent, s.client_ip, u.username,
        CASE WHEN u.disabled_at IS NOT NULL THEN 1 ELSE 0 END AS user_disabled
        FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?
    .map(|row| {
        session(
            &row,
            row.try_get("username")?,
            row.try_get::<i64, _>("user_disabled")? != 0,
        )
    })
    .transpose()
}

/// Touch only an active session, using the database clock.
pub async fn touch_session(pool: &DbPool, id: &str) -> Result<bool, DbError> {
    let expiry = if detect_engine(pool).await? == "postgres" {
        "expires_at > CURRENT_TIMESTAMP"
    } else {
        "julianday(expires_at) > julianday('now')"
    };
    Ok(sqlx::query(&format!("UPDATE user_sessions SET last_seen_at=CURRENT_TIMESTAMP
        WHERE id=$1 AND revoked_at IS NULL AND {expiry}
        AND EXISTS (SELECT 1 FROM users WHERE users.id=user_sessions.user_id AND disabled_at IS NULL)"))
        .bind(id).execute(pool).await?.rows_affected() != 0)
}

pub async fn revoke_session(pool: &DbPool, id: &str) -> Result<bool, DbError> {
    Ok(sqlx::query(
        "UPDATE user_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE id=$1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected()
        != 0)
}

fn affected(count: u64) -> Result<i64, DbError> {
    i64::try_from(count).map_err(|_| validation("affected row count exceeds i64"))
}

pub async fn revoke_user_sessions(pool: &DbPool, user_id: i64) -> Result<i64, DbError> {
    affected(sqlx::query("UPDATE user_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=$1 AND revoked_at IS NULL")
        .bind(user_id).execute(pool).await?.rows_affected())
}

/// Remove expired sessions, but keep revoked sessions until their expiration.
pub async fn delete_expired_sessions(pool: &DbPool) -> Result<i64, DbError> {
    let expiry = if detect_engine(pool).await? == "postgres" {
        "expires_at <= CURRENT_TIMESTAMP"
    } else {
        "julianday(expires_at) <= julianday('now')"
    };
    affected(
        sqlx::query(&format!("DELETE FROM user_sessions WHERE {expiry}"))
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

pub fn domain_key(fqdn: &str) -> String {
    // Go lowercases each rune independently (not the contextual final sigma rule).
    let mut normalized: String = fqdn
        .trim()
        .chars()
        .filter_map(|c| c.to_lowercase().next())
        .collect();
    if normalized.ends_with('.') {
        normalized.pop();
    }
    normalized
}

pub fn template_path(path: &str) -> String {
    if path.is_empty() {
        return "/".into();
    }
    path.split('/')
        .map(|segment| {
            let bytes = segment.as_bytes();
            if bytes.is_empty() {
                segment
            } else if bytes.iter().all(u8::is_ascii_digit) {
                "{id}"
            } else if bytes.len() == 36
                && bytes.iter().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        *b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
            {
                "{uuid}"
            } else if bytes.len() >= 16 && bytes.iter().all(u8::is_ascii_hexdigit) {
                "{hex}"
            } else if bytes.len() >= 24
                && bytes.iter().any(u8::is_ascii_digit)
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                "{token}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn default_port(scheme: &str, port: &str) -> i64 {
    port.parse().unwrap_or(match scheme {
        "https" => 443,
        "http" => 80,
        _ => 0,
    })
}

/// Credential encryption boundary. The embedding server must supply a Go-compatible
/// AES-256-GCM codec; no plaintext-write or ciphertext-read fallback is provided.
pub trait CredentialSecrets: Sync {
    fn seal_password(&self, plaintext: &str) -> Result<String, DbError>;
    fn open_password(&self, ciphertext: &str) -> Result<String, DbError>;
}

const CREDENTIAL_COLS: &str = "id,task_id,domain,username,password,source,note,
    CAST(created_at AS TEXT) AS created_at, CAST(updated_at AS TEXT) AS updated_at";
const SECRET_PREFIX: &str = "enc:v1:";

fn credential(row: &AnyRow, password: String) -> Result<TaskCredential, DbError> {
    Ok(TaskCredential {
        id: row.try_get("id")?,
        task_id: row.try_get("task_id")?,
        domain: row.try_get("domain")?,
        username: row.try_get("username")?,
        password,
        source: row.try_get("source")?,
        note: row.try_get("note")?,
        created_at: ts(row, "created_at")?,
        updated_at: ts(row, "updated_at")?,
    })
}

/// Insert or update a dedicated test account, preserving its note if none is supplied.
pub async fn upsert_task_credential(
    pool: &DbPool,
    secrets: &impl CredentialSecrets,
    task_id: i64,
    input: TaskCredentialInput,
) -> Result<TaskCredential, DbError> {
    let (domain, username, password, note) = (
        input.domain.trim(),
        input.username.trim(),
        input.password.trim(),
        input.note.trim(),
    );
    let source = if input.source == "agent" {
        "agent"
    } else {
        "user"
    };
    if domain.is_empty() || username.is_empty() {
        return Err(validation(ERR_TASK_CREDENTIAL_INVALID));
    }
    if password.is_empty() && source == "agent" {
        return Err(validation(
            "agent-recorded credentials need the password that was set",
        ));
    }
    let sealed = secrets.seal_password(password)?;
    if (password.is_empty() && !sealed.is_empty())
        || (!password.is_empty() && !sealed.starts_with(SECRET_PREFIX))
    {
        return Err(validation(
            "credential codec returned an invalid sealed password",
        ));
    }
    let row = sqlx::query(&format!(
        "INSERT INTO task_credentials(task_id,domain,username,password,source,note)
        VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (task_id,domain,username) DO UPDATE SET
        password=EXCLUDED.password, source=EXCLUDED.source,
        note=CASE WHEN EXCLUDED.note='' THEN task_credentials.note ELSE EXCLUDED.note END,
        updated_at=CURRENT_TIMESTAMP RETURNING {CREDENTIAL_COLS}"
    ))
    .bind(task_id)
    .bind(domain)
    .bind(username)
    .bind(sealed)
    .bind(source)
    .bind(note)
    .fetch_one(pool)
    .await?;
    credential(&row, password.into())
}

/// List credentials in insertion order; a failed decryption fails the entire read.
pub async fn task_credentials(
    pool: &DbPool,
    secrets: &impl CredentialSecrets,
    task_id: i64,
) -> Result<Vec<TaskCredential>, DbError> {
    task_credentials_context(pool, secrets, task_id).await
}

/// The async operation is cancelled by dropping the future; no separate Go context is needed.
pub async fn task_credentials_context(
    pool: &DbPool,
    secrets: &impl CredentialSecrets,
    task_id: i64,
) -> Result<Vec<TaskCredential>, DbError> {
    sqlx::query(&format!(
        "SELECT {CREDENTIAL_COLS} FROM task_credentials WHERE task_id=$1 ORDER BY id"
    ))
    .bind(task_id)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|row| {
        let raw: String = row.try_get("password")?;
        let password = if raw.starts_with(SECRET_PREFIX) {
            secrets.open_password(&raw)?
        } else {
            raw
        };
        credential(row, password)
    })
    .collect()
}

pub async fn delete_task_credential(pool: &DbPool, task_id: i64, id: i64) -> Result<(), DbError> {
    if sqlx::query("DELETE FROM task_credentials WHERE id=$1 AND task_id=$2")
        .bind(id)
        .bind(task_id)
        .execute(pool)
        .await?
        .rows_affected()
        == 0
    {
        return Err(DbError::NotFound("credential not found".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use artex_core::users_auth::USER_SOURCE_OIDC;
    use chrono::Duration;
    use std::path::PathBuf;

    use crate::foundation::{ensure_database, open_postgres, open_sqlite};

    const SQLITE_DDL: &str = r#"
        CREATE TABLE users (
            id INTEGER PRIMARY KEY, username TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '',
            email TEXT, password_hash TEXT, is_break_glass INTEGER NOT NULL DEFAULT 0,
            source TEXT NOT NULL DEFAULT 'local' CHECK (source IN ('local','oidc','saml','ldap','scim')),
            disabled_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_login_at TEXT,
            CONSTRAINT users_password_local_only CHECK (password_hash IS NULL OR source='local'),
            CHECK (NOT is_break_glass OR source='local'));
        CREATE UNIQUE INDEX uq_users_username_lower ON users(lower(username));
        CREATE TABLE user_identities (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            provider_id TEXT NOT NULL, subject TEXT NOT NULL, UNIQUE(provider_id,subject));
        CREATE TABLE user_sessions (
            id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, revoked_at TEXT,
            user_agent TEXT NOT NULL, client_ip TEXT NOT NULL);
        CREATE TABLE task_credentials (
            id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL, domain TEXT NOT NULL,
            username TEXT NOT NULL, password TEXT NOT NULL, source TEXT NOT NULL, note TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(task_id,domain,username));
        INSERT INTO users(username, is_break_glass) VALUES ('ARTEX', 1);
    "#;

    async fn sqlite_fixture() -> (DbPool, PathBuf) {
        let path =
            std::env::temp_dir().join(format!("artex-users-{}.sqlite", uuid::Uuid::new_v4()));
        let pool = open_sqlite(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        sqlx::raw_sql(SQLITE_DDL).execute(&pool).await.unwrap();
        (pool, path)
    }

    fn assert_validation<T>(result: Result<T, DbError>, expected: &str) {
        assert!(
            matches!(result, Err(DbError::Validation(ref message)) if message.starts_with(expected)),
            "expected validation error {expected:?}, got {:?}",
            result.err()
        );
    }

    async fn accounts_and_sessions(pool: &DbPool) {
        let prefix = uuid::Uuid::new_v4().simple().to_string();
        let alice = create_user(
            pool,
            NewUser {
                username: format!(" {prefix}Alice "),
                display_name: "Alice".into(),
                email: Some("alice@example.com".into()),
                password_hash: "h1".into(),
                ..NewUser::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(alice.username, format!("{prefix}Alice"));
        assert_eq!(alice.source, USER_SOURCE_LOCAL);
        assert_eq!(alice.email.as_deref(), Some("alice@example.com"));
        assert!(!alice.is_break_glass);
        for username in [
            alice.username.to_ascii_lowercase(),
            alice.username.to_ascii_uppercase(),
            "artex".into(),
        ] {
            assert_validation(
                create_user(
                    pool,
                    NewUser {
                        username,
                        ..NewUser::default()
                    },
                )
                .await,
                ERR_USERNAME_TAKEN,
            );
        }
        assert_eq!(
            get_user_by_username(pool, &alice.username.to_ascii_lowercase())
                .await
                .unwrap()
                .unwrap()
                .id,
            alice.id
        );
        assert!(get_user_by_username(pool, "nobody")
            .await
            .unwrap()
            .is_none());
        for username in [
            "  ".into(),
            "a".repeat(USERNAME_MAX_CHARS + 1),
            "tab\tuser".into(),
            "nul\0user".into(),
            "del\u{7f}user".into(),
            "c1\u{85}user".into(),
        ] {
            assert_validation(
                create_user(
                    pool,
                    NewUser {
                        username,
                        ..NewUser::default()
                    },
                )
                .await,
                ERR_USER_INVALID,
            );
        }
        let long = create_user(
            pool,
            NewUser {
                username: format!("{prefix}{}", "é".repeat(USERNAME_MAX_CHARS - prefix.len())),
                ..NewUser::default()
            },
        )
        .await
        .unwrap();
        let sso = create_user(
            pool,
            NewUser {
                username: format!("{prefix}-sso"),
                source: USER_SOURCE_OIDC.into(),
                ..NewUser::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(sso.password_hash, "");
        assert!(sso.email.is_none());
        assert!(
            sqlx::query("UPDATE users SET is_break_glass=TRUE WHERE id=$1")
                .bind(sso.id)
                .execute(pool)
                .await
                .is_err()
        );
        assert!(create_user(
            pool,
            NewUser {
                username: format!("{prefix}-bad-source"),
                source: "kerberos".into(),
                ..NewUser::default()
            }
        )
        .await
        .is_err());
        assert_validation(
            create_user(
                pool,
                NewUser {
                    username: format!("{prefix}-sso-pw"),
                    source: USER_SOURCE_OIDC.into(),
                    password_hash: "h".into(),
                    ..NewUser::default()
                },
            )
            .await,
            ERR_USER_INVALID,
        );
        assert_validation(set_user_password(pool, sso.id, "h").await, ERR_USER_INVALID);
        assert!(set_user_password(pool, sso.id, "").await.unwrap());
        assert!(set_user_password(pool, alice.id, "h2").await.unwrap());
        assert_eq!(
            get_user_by_id(pool, alice.id)
                .await
                .unwrap()
                .unwrap()
                .password_hash,
            "h2"
        );
        assert!(!set_user_password(pool, -1, "h").await.unwrap());

        link_identity(pool, alice.id, &prefix, "00u1")
            .await
            .unwrap();
        for id in [alice.id, sso.id] {
            assert_validation(
                link_identity(pool, id, &prefix, "00u1").await,
                ERR_IDENTITY_LINKED,
            );
        }
        let provider2 = format!("{prefix}-entra");
        link_identity(pool, sso.id, &provider2, "00u1")
            .await
            .unwrap();
        assert_eq!(
            get_user_by_identity(pool, &prefix, "00u1")
                .await
                .unwrap()
                .unwrap()
                .id,
            alice.id
        );
        assert_eq!(
            get_user_by_identity(pool, &provider2, "00u1")
                .await
                .unwrap()
                .unwrap()
                .id,
            sso.id
        );
        assert!(get_user_by_identity(pool, &prefix, "00U1")
            .await
            .unwrap()
            .is_none());

        let now = Utc::now();
        let later = now + Duration::hours(1);
        let jti = format!("{prefix}-1");
        let session = create_session(pool, &jti, alice.id, later, "ua", "192.0.2.1")
            .await
            .unwrap();
        assert!(session.active(now));
        assert!(!session.active(session.expires_at));
        assert_eq!(session.client_ip, "192.0.2.1");
        assert_validation(
            create_session(pool, "", alice.id, later, "", "").await,
            ERR_SESSION_ID_NEEDED,
        );
        assert!(touch_session(pool, &jti).await.unwrap());
        assert!(revoke_session(pool, &jti).await.unwrap());
        let revoked = get_session(pool, &jti).await.unwrap().unwrap();
        assert!(!revoke_session(pool, &jti).await.unwrap());
        assert!(!touch_session(pool, &jti).await.unwrap());
        assert!(!revoked.active(now));
        assert_eq!(
            get_session(pool, &jti).await.unwrap().unwrap().revoked_at,
            revoked.revoked_at
        );

        let expired = format!("{prefix}-expired");
        create_session(pool, &expired, alice.id, now - Duration::minutes(1), "", "")
            .await
            .unwrap();
        assert!(!touch_session(pool, &expired).await.unwrap());
        assert_eq!(delete_expired_sessions(pool).await.unwrap(), 1);
        assert!(get_session(pool, &expired).await.unwrap().is_none());
        assert!(get_session(pool, &jti).await.unwrap().is_some());

        let ua = format!("{}é", "x".repeat(SESSION_USER_AGENT_MAX - 1));
        let long_ua = create_session(
            pool,
            &format!("{prefix}-long"),
            alice.id,
            later,
            &ua,
            &"1".repeat(100),
        )
        .await
        .unwrap();
        assert_eq!(long_ua.user_agent.len(), SESSION_USER_AGENT_MAX - 1);
        assert_eq!(long_ua.client_ip.len(), SESSION_CLIENT_IP_MAX);
        let stored = get_session(pool, &long_ua.id).await.unwrap().unwrap();
        assert_eq!(stored.user_agent, long_ua.user_agent);
        assert_eq!(stored.client_ip, long_ua.client_ip);
        create_session(pool, &format!("{prefix}-2"), alice.id, later, "", "")
            .await
            .unwrap();
        assert_eq!(revoke_user_sessions(pool, alice.id).await.unwrap(), 2);

        let sso_jti = format!("{prefix}-sso");
        create_session(pool, &sso_jti, sso.id, later, "", "")
            .await
            .unwrap();
        sqlx::query("UPDATE users SET disabled_at=CURRENT_TIMESTAMP WHERE id=$1")
            .bind(sso.id)
            .execute(pool)
            .await
            .unwrap();
        let disabled = get_session(pool, &sso_jti).await.unwrap().unwrap();
        assert!(disabled.user_disabled && disabled.revoked_at.is_none() && !disabled.active(now));
        assert!(!touch_session(pool, &sso_jti).await.unwrap());
        assert_validation(
            create_session(pool, "new", sso.id, later, "", "").await,
            ERR_USER_DISABLED,
        );
        assert_validation(
            create_session(pool, "new", -1, later, "", "").await,
            ERR_USER_DISABLED,
        );
        assert!(disable_user(pool, sso.id).await.unwrap());
        assert!(get_session(pool, &sso_jti)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some());
        assert!(!disable_user(pool, -1).await.unwrap());

        let artex = get_user_by_username(pool, "ARTEX").await.unwrap().unwrap();
        assert!(artex.is_break_glass && artex.disabled_at.is_none());
        assert_validation(disable_user(pool, artex.id).await, ERR_LAST_BREAK_GLASS);
        sqlx::query("UPDATE users SET is_break_glass=TRUE WHERE id=$1")
            .bind(alice.id)
            .execute(pool)
            .await
            .unwrap();
        assert!(disable_user(pool, alice.id).await.unwrap());
        let disabled_at = get_user_by_id(pool, alice.id)
            .await
            .unwrap()
            .unwrap()
            .disabled_at;
        assert!(disabled_at.is_some());
        assert!(disable_user(pool, alice.id).await.unwrap());
        assert_eq!(
            get_user_by_id(pool, alice.id)
                .await
                .unwrap()
                .unwrap()
                .disabled_at,
            disabled_at
        );
        assert_validation(disable_user(pool, artex.id).await, ERR_LAST_BREAK_GLASS);
        sqlx::query("DELETE FROM users WHERE id IN ($1,$2,$3)")
            .bind(alice.id)
            .bind(sso.id)
            .bind(long.id)
            .execute(pool)
            .await
            .unwrap();
        let remaining = sqlx::query(
            "SELECT (SELECT count(*) FROM user_identities WHERE user_id=$1) +
            (SELECT count(*) FROM user_sessions WHERE user_id=$1)",
        )
        .bind(alice.id)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(remaining.try_get::<i64, _>(0).unwrap(), 0);
    }

    #[tokio::test]
    async fn users_store_sqlite() {
        let (pool, path) = sqlite_fixture().await;
        accounts_and_sessions(&pool).await;
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn users_migration_and_store_postgres() {
        let configured = std::env::var("ARTEX_PG_TEST_DSN").unwrap_or_else(|_| {
            let test_user = "postgres";
            format!("postgres://{test_user}:{test_user}@127.0.0.1:5433/postgres")
        });
        let (base, query) = configured.split_once('?').unwrap_or((&configured, ""));
        let prefix = base.rsplit_once('/').unwrap().0;
        let dsn = if query.is_empty() {
            format!("{prefix}/artex_p1_users_auth")
        } else {
            format!("{prefix}/artex_p1_users_auth?{query}")
        };
        if let Err(e) = ensure_database(&dsn).await {
            eprintln!("PG-SKIP: cannot provision users_auth test database: {e}");
            return;
        }
        let pool = match open_postgres(&dsn).await {
            Ok(pool) => pool,
            Err(e) => {
                eprintln!("PG-SKIP: users_auth test database unreachable: {e}");
                return;
            }
        };
        let migration = include_str!("../../../db/migrations/0029_users.sql");
        sqlx::raw_sql(migration).execute(&pool).await.unwrap();
        let artex = get_user_by_username(&pool, "ARTEX").await.unwrap().unwrap();
        assert!(artex.is_break_glass && artex.password_hash.is_empty());
        sqlx::raw_sql(migration).execute(&pool).await.unwrap();
        assert_eq!(
            get_user_by_username(&pool, "ARTEX")
                .await
                .unwrap()
                .unwrap()
                .id,
            artex.id
        );
        accounts_and_sessions(&pool).await;

        // Exercise upgrade and the named CHECKs in an isolated schema; roll it back.
        let mut conn = pool.acquire().await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        sqlx::raw_sql(
            "CREATE SCHEMA users_upgrade; SET LOCAL search_path TO users_upgrade;
            CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO settings VALUES ('auth.password_hash', 'legacy-hash');",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::raw_sql(migration).execute(&mut *tx).await.unwrap();
        let row = sqlx::query("SELECT username, COALESCE(password_hash,'') AS hash FROM users")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(row.try_get::<String, _>("username").unwrap(), "ARTEX");
        assert_eq!(row.try_get::<String, _>("hash").unwrap(), "");
        let value = sqlx::query("SELECT value FROM settings WHERE key='auth.password_hash'")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(value.try_get::<String, _>(0).unwrap(), "legacy-hash");
        sqlx::query("UPDATE users SET username='artex',password_hash='kept'")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::raw_sql(migration).execute(&mut *tx).await.unwrap();
        let users = sqlx::query("SELECT username, password_hash FROM users")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].try_get::<String, _>(0).unwrap(), "artex");
        assert_eq!(users[0].try_get::<String, _>(1).unwrap(), "kept");
        let checks: Vec<String> = sqlx::query("SELECT CAST(conname AS TEXT) FROM pg_constraint WHERE contype='c'
            AND conrelid IN ('users'::regclass,'user_identities'::regclass,'user_sessions'::regclass) ORDER BY conname")
            .fetch_all(&mut *tx).await.unwrap().iter().map(|row| row.try_get(0).unwrap()).collect();
        assert_eq!(
            checks,
            [
                "user_identities_provider_nonblank",
                "user_identities_subject_nonblank",
                "user_sessions_client_ip_len",
                "user_sessions_id_nonblank",
                "user_sessions_user_agent_len",
                "users_break_glass_local",
                "users_password_local_only",
                "users_source_valid",
                "users_username_limits",
                "users_username_nonblank"
            ]
        );
        tx.rollback().await.unwrap();
    }

    // Only tests the storage boundary for an empty password and verifies failures
    // for non-empty/uninitialized secrets without pretending to implement encryption.
    struct NoCrypto;

    impl CredentialSecrets for NoCrypto {
        fn seal_password(&self, plaintext: &str) -> Result<String, DbError> {
            if plaintext.is_empty() {
                Ok(String::new())
            } else {
                Err(validation("test codec unavailable"))
            }
        }
        fn open_password(&self, _: &str) -> Result<String, DbError> {
            Err(validation("test codec unavailable"))
        }
    }

    #[tokio::test]
    async fn credential_validation_scoping_and_upsert_empty() {
        let (pool, path) = sqlite_fixture().await;
        let first = upsert_task_credential(
            &pool,
            &NoCrypto,
            10,
            TaskCredentialInput {
                domain: " example.test ".into(),
                username: " alice ".into(),
                note: " memo ".into(),
                ..TaskCredentialInput::default()
            },
        )
        .await
        .unwrap();
        let second = upsert_task_credential(
            &pool,
            &NoCrypto,
            10,
            TaskCredentialInput {
                domain: "example.test".into(),
                username: "alice".into(),
                source: "unknown".into(),
                ..TaskCredentialInput::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(second.note, "memo");
        assert_eq!(second.source, "user");
        let input = TaskCredentialInput {
            domain: second.domain,
            username: second.username,
            source: "agent".into(),
            ..TaskCredentialInput::default()
        };
        assert_validation(
            upsert_task_credential(&pool, &NoCrypto, 10, TaskCredentialInput::default()).await,
            ERR_TASK_CREDENTIAL_INVALID,
        );
        assert_validation(
            upsert_task_credential(&pool, &NoCrypto, 10, input.clone()).await,
            "agent-recorded credentials",
        );
        assert_validation(
            upsert_task_credential(
                &pool,
                &NoCrypto,
                10,
                TaskCredentialInput {
                    password: "not-stored".into(),
                    ..input
                },
            )
            .await,
            "test codec unavailable",
        );
        let rows = task_credentials(&pool, &NoCrypto, 10).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].password.is_empty());
        assert!(matches!(
            delete_task_credential(&pool, 11, first.id).await,
            Err(DbError::NotFound(_))
        ));
        sqlx::query("UPDATE task_credentials SET password='enc:v1:malformed' WHERE id=$1")
            .bind(first.id)
            .execute(&pool)
            .await
            .unwrap();
        assert_validation(
            task_credentials(&pool, &NoCrypto, 10).await,
            "test codec unavailable",
        );
        delete_task_credential(&pool, 10, first.id).await.unwrap();
        assert!(task_credentials(&pool, &NoCrypto, 10)
            .await
            .unwrap()
            .is_empty());
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn path_template_go_cases() {
        for (input, expected) in [
            ("", "/"),
            ("/user/123", "/user/{id}"),
            ("/doc/0f8fad5b-d9cb-469f-a165-70867728950e", "/doc/{uuid}"),
            ("/blob/deadbeefcafebabe0123", "/blob/{hex}"),
            ("/reset/Ab3dEfGh1jKlMnOpQrStUvWx", "/reset/{token}"),
            (
                "/api/notification_preferences_settings",
                "/api/notification_preferences_settings",
            ),
            (
                "/oauth/authorization-code-callback-handler",
                "/oauth/authorization-code-callback-handler",
            ),
        ] {
            assert_eq!(template_path(input), expected, "{input}");
        }
    }
}
