//! Configuration stores and PostgreSQL DSN resolution.

use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

pub use artex_core::config_settings::{
    Agent, AgentBindingCounts, Database, LlmPolicyOptions, LlmProfile, McpTool, PromptVar,
    PromptVersion, RetryOverride, RetryRule, ERR_ACTIVE_LLM_PROFILE_DELETE,
    ERR_LLM_PROFILE_NOT_FOUND, ERR_LLM_PROFILE_REFERENCES_CHANGED, ERR_USER_INVALID,
    SECRET_SETTING_KEYS,
};
use serde_json::{json, Value};
use sqlx::any::{AnyArguments, AnyRow};
use sqlx::query::Query;
use sqlx::{Acquire, Any, AnyConnection, Row};

use crate::foundation::{detect_engine, parse_db_ts, DbError, DbPool};

pub type McpServer = artex_core::config_settings::McpServer<Value>;

const SECRET_PREFIX: &str = "enc:v1:";
const SECRET_JSON_KEY: &str = "__artex_enc";
const LLM_KEY: &str = "llm_profiles.api_key";
const LLM_PROXY: &str = "llm_profiles.proxy";
const LLM_HEADERS: &str = "llm_profiles.custom_headers";
const MCP_ENV: &str = "mcp_servers.env";

/// Encryption boundary for an initialized application secret box. Implementations
/// must use Go-compatible AES-256-GCM with a fresh 12-byte nonce, authenticate
/// `aad`, and encode nonce || ciphertext || tag with standard padded base64.
/// Methods take/return just the base64 payload, without the storage envelope.
pub trait ConfigSecretCodec: Send + Sync {
    fn seal(&self, aad: &str, plaintext: &str) -> Result<String, DbError>;
    fn open(&self, aad: &str, payload: &str) -> Result<String, DbError>;
}

static SECRET_CODEC: OnceLock<Box<dyn ConfigSecretCodec>> = OnceLock::new();

/// Install the application secret box once at startup. Without a codec,
/// non-empty secret writes and encrypted reads fail closed; legacy plaintext
/// reads remain supported. The codec must never return plaintext as ciphertext.
pub fn install_config_secret_codec(codec: Box<dyn ConfigSecretCodec>) -> Result<(), DbError> {
    SECRET_CODEC
        .set(codec)
        .map_err(|_| DbError::Validation("config secret codec already initialized".into()))
}

fn secret_codec() -> Result<&'static dyn ConfigSecretCodec, DbError> {
    SECRET_CODEC
        .get()
        .map(Box::as_ref)
        .ok_or_else(|| DbError::Validation("secrets at rest: key not initialized".into()))
}

fn seal_secret(aad: &str, value: &str) -> Result<String, DbError> {
    if value.is_empty() {
        return Ok(String::new());
    }
    Ok(format!(
        "{SECRET_PREFIX}{}",
        secret_codec()?.seal(aad, value)?
    ))
}

fn open_secret(aad: &str, value: String) -> Result<String, DbError> {
    match value.strip_prefix(SECRET_PREFIX) {
        Some(payload) => secret_codec()?.open(aad, payload),
        None => Ok(value),
    }
}

fn seal_mcp_env(value: &Value) -> Result<String, DbError> {
    if let Some(map) = value.as_object() {
        if map.contains_key(SECRET_JSON_KEY) {
            return Err(DbError::Validation(
                "mcp_servers.env: __artex_enc key is reserved".into(),
            ));
        }
        if map.is_empty() {
            return Ok(value.to_string());
        }
    }
    if value.is_null() {
        return Ok(value.to_string());
    }
    Ok(json!({SECRET_JSON_KEY: seal_secret(MCP_ENV, &value.to_string())?}).to_string())
}

fn decode_json(raw: &str, column: &str) -> Result<Value, DbError> {
    serde_json::from_str(raw).map_err(|_| DbError::Validation(format!("{column}: invalid JSON")))
}

fn open_mcp_env(raw: &str) -> Result<Value, DbError> {
    let value = decode_json(raw, MCP_ENV)?;
    if let Some(map) = value.as_object() {
        if map.len() == 1 {
            if let Some(sealed) = map
                .get(SECRET_JSON_KEY)
                .and_then(Value::as_str)
                .filter(|v| v.starts_with(SECRET_PREFIX))
            {
                return decode_json(&open_secret(MCP_ENV, sealed.into())?, MCP_ENV);
            }
        }
    }
    Ok(value)
}

fn setting_aad(key: &str) -> Option<String> {
    SECRET_SETTING_KEYS
        .contains(&key)
        .then(|| format!("settings.{key}"))
}

pub async fn get_setting(pool: &DbPool, key: &str) -> Result<Option<String>, DbError> {
    let value = sqlx::query_scalar("SELECT value FROM settings WHERE key=$1")
        .bind(key)
        .fetch_optional(pool)
        .await?;
    match (setting_aad(key), value) {
        (Some(aad), Some(value)) => open_secret(&aad, value).map(Some),
        (_, value) => Ok(value),
    }
}

fn seal_setting(key: &str, value: &str) -> Result<String, DbError> {
    match setting_aad(key) {
        Some(aad) => seal_secret(&aad, value),
        None => Ok(value.into()),
    }
}

const INSERT_SETTINGS: &str = "INSERT INTO settings(key, value) VALUES ";
const UPSERT_SETTINGS: &str =
    " ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=CURRENT_TIMESTAMP";

pub async fn set_setting(pool: &DbPool, key: &str, value: &str) -> Result<(), DbError> {
    sqlx::query(&format!("{INSERT_SETTINGS}($1,$2){UPSERT_SETTINGS}"))
        .bind(key)
        .bind(seal_setting(key, value)?)
        .execute(pool)
        .await?;
    Ok(())
}

/// Sorted keys preserve a consistent row lock order. One statement is atomic.
pub async fn set_settings_atomic(
    pool: &DbPool,
    values: &HashMap<String, String>,
) -> Result<(), DbError> {
    if values.is_empty() {
        return Ok(());
    }
    let mut entries: Vec<_> = values.iter().collect();
    entries.sort_unstable_by_key(|(key, _)| *key);
    let mut sql = String::from(INSERT_SETTINGS);
    for i in 0..entries.len() {
        if i != 0 {
            sql.push(',');
        }
        let _ = write!(sql, "(${},${})", i * 2 + 1, i * 2 + 2);
    }
    sql.push_str(UPSERT_SETTINGS);
    let mut query = sqlx::query(&sql);
    for (key, value) in entries {
        query = query.bind(key).bind(seal_setting(key, value)?);
    }
    query.execute(pool).await?;
    Ok(())
}

pub async fn insert_setting_if_absent(
    pool: &DbPool,
    key: &str,
    value: &str,
) -> Result<bool, DbError> {
    Ok(
        sqlx::query("INSERT INTO settings(key,value) VALUES ($1,$2) ON CONFLICT (key) DO NOTHING")
            .bind(key)
            .bind(seal_setting(key, value)?)
            .execute(pool)
            .await?
            .rows_affected()
            > 0,
    )
}

pub async fn get_bool(pool: &DbPool, key: &str, default: bool) -> bool {
    match get_setting(pool, key).await {
        Ok(Some(v)) => matches!(v.as_str(), "true" | "1"),
        _ => default,
    }
}

pub async fn set_bool(pool: &DbPool, key: &str, value: bool) -> Result<(), DbError> {
    set_setting(pool, key, if value { "true" } else { "false" }).await
}

fn invalid_user(name: impl std::fmt::Display) -> DbError {
    DbError::Validation(format!("{ERR_USER_INVALID}: no local user {name}"))
}

async fn bump_password_version(
    conn: &mut AnyConnection,
    key: &str,
    pg: bool,
) -> Result<i64, DbError> {
    if pg {
        let raw: String = sqlx::query_scalar("INSERT INTO settings(key,value) VALUES ($1,'1')
            ON CONFLICT (key) DO UPDATE SET value=CAST(CAST(settings.value AS BIGINT)+1 AS TEXT), updated_at=CURRENT_TIMESTAMP RETURNING value")
            .bind(key).fetch_one(conn).await?;
        return raw
            .parse()
            .map_err(|_| DbError::Validation("invalid password version".into()));
    }
    // The caller has already written, holding SQLite's writer lock. SQLite casts
    // malformed text to 0 and promotes on overflow, so validate in Rust instead.
    let prior: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key=$1")
        .bind(key)
        .fetch_optional(&mut *conn)
        .await?;
    let next = match prior {
        None => 1,
        Some(prior) => prior
            .trim()
            .parse::<i64>()
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| DbError::Validation("invalid or overflowing password version".into()))?,
    };
    sqlx::query(&format!("{INSERT_SETTINGS}($1,$2){UPSERT_SETTINGS}"))
        .bind(key)
        .bind(next.to_string())
        .execute(conn)
        .await?;
    Ok(next)
}

async fn revoke_sessions(conn: &mut AnyConnection, user_id: i64) -> Result<(), DbError> {
    sqlx::query("UPDATE user_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=$1 AND revoked_at IS NULL")
        .bind(user_id).execute(conn).await?;
    Ok(())
}

pub async fn rotate_password(
    pool: &DbPool,
    user_id: i64,
    hash: &str,
    version_key: &str,
) -> Result<i64, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let changed = sqlx::query("UPDATE users SET password_hash=$2, updated_at=CURRENT_TIMESTAMP WHERE id=$1 AND source='local'")
        .bind(user_id).bind(hash).execute(&mut *tx).await?.rows_affected();
    if changed == 0 {
        return Err(invalid_user(user_id));
    }
    let version = bump_password_version(&mut tx, version_key, pg).await?;
    revoke_sessions(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(version)
}

/// Returns (0, false) if a password was already set. The guarded UPDATE takes
/// the write lock and rechecks its predicate on both engines.
pub async fn insert_password(
    pool: &DbPool,
    username: &str,
    hash: &str,
    version_key: &str,
) -> Result<(i64, bool), DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let id = sqlx::query_scalar("UPDATE users SET password_hash=$2, updated_at=CURRENT_TIMESTAMP
        WHERE lower(username)=lower($1) AND source='local' AND COALESCE(password_hash,'')='' RETURNING id")
        .bind(username).bind(hash).fetch_optional(&mut *tx).await?;
    let Some(id) = id else {
        let exists: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM users WHERE lower(username)=lower($1) AND source='local'",
        )
        .bind(username)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            return Err(invalid_user(format_args!("{username:?}")));
        }
        tx.commit().await?;
        return Ok((0, false));
    };
    let version = bump_password_version(&mut tx, version_key, pg).await?;
    revoke_sessions(&mut tx, id).await?;
    tx.commit().await?;
    Ok((version, true))
}

pub async fn move_password_setting(
    pool: &DbPool,
    hash_key: &str,
    version_key: &str,
    legacy_key: &str,
    username: &str,
) -> Result<bool, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let hash: Option<String> =
        sqlx::query_scalar("DELETE FROM settings WHERE key=$1 RETURNING value")
            .bind(hash_key)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(hash) = hash.filter(|v| !v.is_empty()) else {
        tx.commit().await?;
        return Ok(false);
    };
    let lock = if pg { " FOR UPDATE" } else { "" };
    let row = sqlx::query(&format!(
        "SELECT id, COALESCE(password_hash,'') FROM users
        WHERE lower(username)=lower($1) AND source='local'{lock}"
    ))
    .bind(username)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| invalid_user(format_args!("{username:?}")))?;
    let id: i64 = row.try_get(0)?;
    let old: String = row.try_get(1)?;
    sqlx::query("UPDATE users SET password_hash=$2, updated_at=CURRENT_TIMESTAMP WHERE id=$1")
        .bind(id)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
    if !old.is_empty() && old != hash {
        bump_password_version(&mut tx, version_key, pg).await?;
        revoke_sessions(&mut tx, id).await?;
        sqlx::query(&format!("{INSERT_SETTINGS}($1,'1'){UPSERT_SETTINGS}"))
            .bind(legacy_key)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(true)
}

// Common profile projection. Scale-constrained NUMERIC prices cross Any as
// DOUBLE PRECISION, and integer/boolean columns cross as BIGINTs.
const PROFILE_COLUMNS: &str = "id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,
    rate_per_second,rate_per_minute,CAST(context_window_k AS BIGINT),COALESCE(reasoning_effort,''),
    CAST(is_default AS INTEGER),CAST(priority AS BIGINT),CAST(pool_exclude AS INTEGER),
    COALESCE(thinking_type,''),CAST(COALESCE(streaming,true) AS INTEGER),CAST(COALESCE(max_tokens,0) AS BIGINT),
    COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),
    CAST(COALESCE(retry_connect_attempts,0) AS BIGINT),CAST(COALESCE(retry_connect_interval_ms,0) AS BIGINT),
    CAST(COALESCE(retry_empty_attempts,0) AS BIGINT),CAST(COALESCE(retry_empty_interval_ms,0) AS BIGINT),
    CAST(COALESCE(retry_stream_attempts,0) AS BIGINT),CAST(COALESCE(retry_stream_interval_ms,0) AS BIGINT),
    CAST(COALESCE(price_input_per_m,0) AS DOUBLE PRECISION),CAST(COALESCE(price_output_per_m,0) AS DOUBLE PRECISION),
    CAST(COALESCE(price_cache_read_per_m,0) AS DOUBLE PRECISION),CAST(COALESCE(price_cache_write_per_m,0) AS DOUBLE PRECISION),
    COALESCE(user_agent,''),COALESCE(custom_headers,''),COALESCE(session_header_mode,'off'),
    COALESCE(session_recovery_mode,'off'),COALESCE(prompt_cache_key_mode,'off'),COALESCE(api_key_hint,'')";

fn profile_from_row(row: &AnyRow, include_key: bool) -> Result<LlmProfile, DbError> {
    let headers: String = row.try_get(29)?;
    let (api_key, custom_headers) = if include_key {
        (
            open_secret(LLM_KEY, row.try_get(34)?)?,
            open_secret(LLM_HEADERS, headers)?,
        )
    } else {
        (String::new(), headers)
    };
    Ok(LlmProfile {
        id: row.try_get(0)?,
        name: row.try_get(1)?,
        format: row.try_get(2)?,
        base_url: row.try_get(3)?,
        proxy: open_secret(LLM_PROXY, row.try_get(4)?)?,
        model: row.try_get(5)?,
        rate_per_second: row.try_get(6)?,
        rate_per_minute: row.try_get(7)?,
        context_window_k: row.try_get(8)?,
        reasoning_effort: row.try_get(9)?,
        is_default: row.try_get::<i64, _>(10)? != 0,
        priority: row.try_get(11)?,
        pool_exclude: row.try_get::<i64, _>(12)? != 0,
        thinking_type: row.try_get(13)?,
        streaming: row.try_get::<i64, _>(14)? != 0,
        max_tokens: row.try_get(15)?,
        max_tokens_field: row.try_get(16)?,
        session_header_key: row.try_get(17)?,
        retry: RetryOverride {
            connect: RetryRule {
                attempts: row.try_get(18)?,
                interval_ms: row.try_get(19)?,
            },
            empty: RetryRule {
                attempts: row.try_get(20)?,
                interval_ms: row.try_get(21)?,
            },
            stream: RetryRule {
                attempts: row.try_get(22)?,
                interval_ms: row.try_get(23)?,
            },
        },
        price_input_per_m: row.try_get(24)?,
        price_output_per_m: row.try_get(25)?,
        price_cache_read_per_m: row.try_get(26)?,
        price_cache_write_per_m: row.try_get(27)?,
        user_agent: row.try_get(28)?,
        custom_headers,
        options: LlmPolicyOptions {
            session_header_mode: row.try_get(30)?,
            session_recovery_mode: row.try_get(31)?,
            prompt_cache_key_mode: row.try_get(32)?,
        },
        api_key_hint: if include_key {
            String::new()
        } else {
            row.try_get(33)?
        },
        api_key,
        clear_custom_headers: false,
    })
}

pub async fn list_profiles(pool: &DbPool) -> Result<Vec<LlmProfile>, DbError> {
    sqlx::query(&format!(
        "SELECT {PROFILE_COLUMNS} FROM llm_profiles ORDER BY id"
    ))
    .fetch_all(pool)
    .await?
    .iter()
    .map(|row| profile_from_row(row, false))
    .collect()
}

pub async fn active_profile(pool: &DbPool) -> Result<Option<LlmProfile>, DbError> {
    sqlx::query(&format!(
        "SELECT {PROFILE_COLUMNS},COALESCE(api_key,'') FROM llm_profiles WHERE is_default LIMIT 1"
    ))
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(|row| profile_from_row(row, true))
    .transpose()
}

pub async fn profile_by_id(pool: &DbPool, id: i64) -> Result<Option<LlmProfile>, DbError> {
    sqlx::query(&format!(
        "SELECT {PROFILE_COLUMNS},COALESCE(api_key,'') FROM llm_profiles WHERE id=$1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(|row| profile_from_row(row, true))
    .transpose()
}

pub async fn pool_profiles(pool: &DbPool) -> Result<Vec<LlmProfile>, DbError> {
    sqlx::query(&format!(
        "SELECT {PROFILE_COLUMNS},COALESCE(api_key,'') FROM llm_profiles
        WHERE (COALESCE(api_key,'')<>'' OR format='ollama') AND (is_default OR NOT pool_exclude)
        ORDER BY is_default DESC, priority DESC, id ASC"
    ))
    .fetch_all(pool)
    .await?
    .iter()
    .map(|row| profile_from_row(row, true))
    .collect()
}

/// A blank key keeps the prior credential except on Bedrock endpoint changes.
/// Headers are cleared on endpoint change unless explicitly supplied and can be
/// stored only for Bedrock. All fields, including prices, change in one write.
pub async fn save_profile(pool: &DbPool, p: &mut LlmProfile) -> Result<i64, DbError> {
    let mut options = p.options.clone();
    options
        .normalize(&p.session_header_key)
        .map_err(DbError::Validation)?;
    p.options = options;
    p.api_key = p.api_key.trim().to_owned();
    // Go takes four bytes. At a split UTF-8 codepoint, Go JSON replaces invalid
    // bytes; lossy conversion is needed for Rust's UTF-8 strings.
    let hint = if p.api_key.len() >= 4 {
        format!(
            "…{}",
            String::from_utf8_lossy(&p.api_key.as_bytes()[p.api_key.len() - 4..])
        )
    } else {
        p.api_key_hint.clone()
    };
    let key = seal_secret(LLM_KEY, &p.api_key)?;
    let proxy = seal_secret(LLM_PROXY, &p.proxy)?;
    if p.format != "bedrock-gateway" {
        p.custom_headers.clear();
    }
    let replace_headers =
        p.format != "bedrock-gateway" || p.clear_custom_headers || !p.custom_headers.is_empty();
    let headers = seal_secret(LLM_HEADERS, &p.custom_headers)?;
    let retry = p.retry.clamped();
    let sql = if p.id == 0 {
        "INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,
          rate_per_second,rate_per_minute,context_window_k,reasoning_effort,priority,pool_exclude,thinking_type,
          streaming,max_tokens,max_tokens_field,session_header_key,retry_connect_attempts,retry_connect_interval_ms,
          retry_empty_attempts,retry_empty_interval_ms,retry_stream_attempts,retry_stream_interval_ms,user_agent,
          custom_headers,session_header_mode,session_recovery_mode,prompt_cache_key_mode,
          price_input_per_m,price_output_per_m,price_cache_read_per_m,price_cache_write_per_m)
         VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,
          $15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33) RETURNING id"
    } else {
        "UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,
          api_key=CASE WHEN $6<>'' THEN $6 WHEN $2='bedrock-gateway' AND (format<>$2 OR COALESCE(base_url,'')<>$3) THEN '' ELSE api_key END,
          api_key_hint=CASE WHEN $6<>'' THEN $7 WHEN $2='bedrock-gateway' AND (format<>$2 OR COALESCE(base_url,'')<>$3) THEN '' ELSE api_key_hint END,
          rate_per_second=$8,rate_per_minute=$9,context_window_k=$10,reasoning_effort=$11,priority=$12,pool_exclude=$13,
          thinking_type=$14,streaming=$15,max_tokens=$16,max_tokens_field=$17,session_header_key=$18,
          retry_connect_attempts=$19,retry_connect_interval_ms=$20,retry_empty_attempts=$21,retry_empty_interval_ms=$22,
          retry_stream_attempts=$23,retry_stream_interval_ms=$24,user_agent=$25,
          custom_headers=CASE WHEN $34 THEN $26 WHEN format<>$2 OR COALESCE(base_url,'')<>$3 THEN '' ELSE custom_headers END,
          session_header_mode=$27,session_recovery_mode=$28,prompt_cache_key_mode=$29,
          price_input_per_m=$30,price_output_per_m=$31,price_cache_read_per_m=$32,price_cache_write_per_m=$33 WHERE id=$35"
    };
    let query = sqlx::query(sql)
        .bind(&p.name)
        .bind(&p.format)
        .bind(&p.base_url)
        .bind(proxy)
        .bind(&p.model)
        .bind(key)
        .bind(hint)
        .bind(p.rate_per_second)
        .bind(p.rate_per_minute)
        .bind(p.context_window_k)
        .bind(&p.reasoning_effort)
        .bind(p.priority)
        .bind(p.pool_exclude)
        .bind(&p.thinking_type)
        .bind(p.streaming)
        .bind(p.max_tokens)
        .bind(&p.max_tokens_field)
        .bind(&p.session_header_key)
        .bind(retry.connect.attempts)
        .bind(retry.connect.interval_ms)
        .bind(retry.empty.attempts)
        .bind(retry.empty.interval_ms)
        .bind(retry.stream.attempts)
        .bind(retry.stream.interval_ms)
        .bind(&p.user_agent)
        .bind(headers)
        .bind(&p.options.session_header_mode)
        .bind(&p.options.session_recovery_mode)
        .bind(&p.options.prompt_cache_key_mode)
        .bind(p.price_input_per_m)
        .bind(p.price_output_per_m)
        .bind(p.price_cache_read_per_m)
        .bind(p.price_cache_write_per_m);
    if p.id == 0 {
        Ok(query.fetch_one(pool).await?.try_get(0)?)
    } else {
        query.bind(replace_headers).bind(p.id).execute(pool).await?;
        Ok(p.id)
    }
}

fn profile_not_found() -> DbError {
    DbError::NotFound(ERR_LLM_PROFILE_NOT_FOUND.into())
}

pub async fn set_active_profile(pool: &DbPool, id: i64) -> Result<(), DbError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::query("UPDATE llm_profiles SET is_default=false WHERE is_default")
        .execute(&mut *tx)
        .await?;
    let found = sqlx::query("UPDATE llm_profiles SET is_default=true WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if found.rows_affected() != 1 {
        return Err(profile_not_found());
    }
    tx.commit().await?;
    Ok(())
}

/// Dropping the Rust future is the equivalent of canceling the Go context.
pub async fn delete_profile(pool: &DbPool, id: i64) -> Result<(), DbError> {
    delete_profile_context(pool, id).await
}

/// Bound retries and elapsed time while preserving child-before-parent row locks.
pub async fn delete_profile_context(pool: &DbPool, id: i64) -> Result<(), DbError> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let pg = detect_engine(pool).await? == "postgres";
        for _ in 0..8 {
            if delete_profile_attempt(pool, id, pg).await? {
                return Ok(());
            }
        }
        Err(DbError::Validation(format!(
            "{ERR_LLM_PROFILE_REFERENCES_CHANGED}: profile {id}"
        )))
    })
    .await
    .map_err(|_| {
        DbError::Sql(sqlx::Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "delete LLM profile timed out",
        )))
    })?
}

// SQLite has no row-level locks. Acquire the write lock before any snapshot
// reads (a deferred read transaction cannot safely upgrade under contention).
async fn sqlite_write_lock(
    conn: &mut AnyConnection,
    pg: bool,
    statement: &str,
) -> Result<(), DbError> {
    if !pg {
        sqlx::query(statement).execute(conn).await?;
    }
    Ok(())
}

const TASK_PROFILE_REFS: &str =
    "SELECT t.id FROM tasks t WHERE t.llm_profile_id=$1 OR t.active_llm_profile_id=$1
    OR EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=$1)";

async fn profile_refs(
    conn: &mut AnyConnection,
    query: &str,
    id: i64,
) -> Result<HashSet<i64>, DbError> {
    Ok(sqlx::query_scalar(query)
        .bind(id)
        .fetch_all(conn)
        .await?
        .into_iter()
        .collect())
}

async fn delete_profile_attempt(pool: &DbPool, id: i64, pg: bool) -> Result<bool, DbError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlite_write_lock(&mut tx, pg, "UPDATE llm_profiles SET id=id WHERE false").await?;
    let lock = if pg { " FOR UPDATE" } else { "" };
    let tasks = profile_refs(
        &mut tx,
        &format!("{TASK_PROFILE_REFS} ORDER BY t.id{lock}"),
        id,
    )
    .await?;
    let agents = profile_refs(
        &mut tx,
        &format!("SELECT id FROM agents WHERE llm_profile_id=$1 ORDER BY id{lock}"),
        id,
    )
    .await?;
    let conversations = profile_refs(
        &mut tx,
        &format!("SELECT id FROM conversations WHERE llm_profile_id=$1 ORDER BY id{lock}"),
        id,
    )
    .await?;
    let active: i64 = sqlx::query_scalar(&format!(
        "SELECT CAST(is_default AS INTEGER) FROM llm_profiles WHERE id=$1{lock}"
    ))
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(profile_not_found)?;
    if active != 0 {
        return Err(DbError::Validation(ERR_ACTIVE_LLM_PROFILE_DELETE.into()));
    }
    if pg {
        // New references that committed before the parent lock was acquired
        // require retry; waiting on newly seen children here could deadlock.
        let refs = sqlx::query(&format!(
            "SELECT 'task', id FROM ({TASK_PROFILE_REFS}) AS task_refs
            UNION ALL SELECT 'agent',id FROM agents WHERE llm_profile_id=$1
            UNION ALL SELECT 'conversation',id FROM conversations WHERE llm_profile_id=$1"
        ))
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        for row in refs {
            let kind: String = row.try_get(0)?;
            let referenced: i64 = row.try_get(1)?;
            let locked = match kind.as_str() {
                "task" => tasks.contains(&referenced),
                "agent" => agents.contains(&referenced),
                "conversation" => conversations.contains(&referenced),
                _ => false,
            };
            if !locked {
                tx.rollback().await?;
                return Ok(false);
            }
        }
    }
    let affected = sqlx::query("SELECT x.task_id, CAST(x.position AS BIGINT), CAST(COALESCE(t.active_llm_profile_id=$1,false) AS INTEGER)
        FROM task_llm_profiles x JOIN tasks t ON t.id=x.task_id WHERE x.profile_id=$1 ORDER BY x.task_id")
        .bind(id).fetch_all(&mut *tx).await?;
    sqlx::query("DELETE FROM llm_profiles WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    for row in affected {
        let task_id: i64 = row.try_get(0)?;
        let position: i64 = row.try_get(1)?;
        let was_active = row.try_get::<i64, _>(2)? != 0;
        if !was_active {
            sqlx::query("UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=$1")
                .bind(task_id)
                .execute(&mut *tx)
                .await?;
            continue;
        }
        let successor: Option<i64> = sqlx::query_scalar(
            "SELECT profile_id FROM task_llm_profiles
            WHERE task_id=$1 AND position>$2 AND status='ready' ORDER BY position LIMIT 1",
        )
        .bind(task_id)
        .bind(position)
        .fetch_optional(&mut *tx)
        .await?;
        if successor.is_none() {
            sqlx::query("DELETE FROM task_llm_profiles WHERE task_id=$1")
                .bind(task_id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("UPDATE tasks SET active_llm_profile_id=$2,llm_profile_id=$2,llm_chain_revision=llm_chain_revision+1 WHERE id=$1")
            .bind(task_id).bind(successor).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// The caller owns the referencing child row before acquiring this lock.
pub(super) async fn lock_llm_profile_for_reference(
    conn: &mut AnyConnection,
    profile_id: Option<i64>,
    pg: bool,
) -> Result<(), DbError> {
    if let Some(id) = profile_id {
        let lock = if pg { " FOR KEY SHARE" } else { "" };
        let found: Option<i64> =
            sqlx::query_scalar(&format!("SELECT id FROM llm_profiles WHERE id=$1{lock}"))
                .bind(id)
                .fetch_optional(conn)
                .await?;
        if found.is_none() {
            return Err(profile_not_found());
        }
    }
    Ok(())
}

const AGENT_COLUMNS: &str = "id,key,name,COALESCE(description,''),role,CAST(builtin AS INTEGER),CAST(enabled AS INTEGER),
    CAST(COALESCE(max_turns,0) AS BIGINT),CAST(COALESCE(run_seconds,1200) AS BIGINT),
    CAST(COALESCE(web_search,false) AS INTEGER),CAST(COALESCE(interactive_shell,false) AS INTEGER),
    COALESCE(wrapup_prompt,''),CAST(COALESCE(wrapup_max_turns,0) AS BIGINT),COALESCE(task_timeout_wrapup_prompt,''),
    CAST(COALESCE(task_timeout_wrapup_max_turns,0) AS BIGINT),COALESCE(trigger_run_mode,'serial'),
    COALESCE(trigger_merge_mode,'all'),CAST(COALESCE(trigger_max_parallel,5) AS BIGINT),llm_profile_id";

fn agent_from_row(row: &AnyRow) -> Result<Agent, DbError> {
    Ok(Agent {
        id: row.try_get(0)?,
        key: row.try_get(1)?,
        name: row.try_get(2)?,
        description: row.try_get(3)?,
        role: row.try_get(4)?,
        builtin: row.try_get::<i64, _>(5)? != 0,
        enabled: row.try_get::<i64, _>(6)? != 0,
        max_turns: row.try_get(7)?,
        run_seconds: row.try_get(8)?,
        web_search: row.try_get::<i64, _>(9)? != 0,
        interactive_shell: row.try_get::<i64, _>(10)? != 0,
        wrapup_prompt: row.try_get(11)?,
        wrapup_max_turns: row.try_get(12)?,
        task_timeout_wrapup_prompt: row.try_get(13)?,
        task_timeout_wrapup_max_turns: row.try_get(14)?,
        trigger_run_mode: row.try_get(15)?,
        trigger_merge_mode: row.try_get(16)?,
        trigger_max_parallel: row.try_get(17)?,
        llm_profile_id: row.try_get(18)?,
    })
}

pub async fn list_agents(pool: &DbPool) -> Result<Vec<Agent>, DbError> {
    sqlx::query(&format!("SELECT {AGENT_COLUMNS} FROM agents ORDER BY id"))
        .fetch_all(pool)
        .await?
        .iter()
        .map(agent_from_row)
        .collect()
}

pub async fn get_agent_by_key(pool: &DbPool, key: &str) -> Result<Option<Agent>, DbError> {
    sqlx::query(&format!("SELECT {AGENT_COLUMNS} FROM agents WHERE key=$1"))
        .bind(key)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(agent_from_row)
        .transpose()
}

pub async fn agent_binding_counts(pool: &DbPool) -> Result<AgentBindingCounts, DbError> {
    let mcp = crate::foundation::query_id_map(pool, "SELECT agent_id,count(DISTINCT resource_id) FROM agent_visibility WHERE resource_kind='mcp' AND enabled GROUP BY agent_id").await?;
    let skill = crate::foundation::query_id_map(
        pool,
        "SELECT agent_id,count(*) FROM agent_skill_visibility WHERE enabled GROUP BY agent_id",
    )
    .await?;
    let query = if detect_engine(pool).await? == "postgres" {
        "SELECT elem,count(*) FROM tools,jsonb_array_elements_text(agents) AS elem GROUP BY elem"
    } else {
        "SELECT CAST(j.value AS TEXT),count(*) FROM tools,json_each(agents) AS j GROUP BY CAST(j.value AS TEXT)"
    };
    let tools = sqlx::query(query)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
        .collect::<Result<_, sqlx::Error>>()?;
    Ok(AgentBindingCounts { mcp, skill, tools })
}

pub async fn create_agent(
    pool: &DbPool,
    key: &str,
    name: &str,
    description: &str,
) -> Result<Agent, DbError> {
    let row = sqlx::query(&format!(
        "INSERT INTO agents(key,name,description,role,builtin,enabled)
        VALUES ($1,$2,NULLIF($3,''),'assistant',false,true) RETURNING {AGENT_COLUMNS}"
    ))
    .bind(key)
    .bind(name)
    .bind(description)
    .fetch_one(pool)
    .await?;
    agent_from_row(&row)
}

async fn execute(pool: &DbPool, query: Query<'_, Any, AnyArguments<'_>>) -> Result<(), DbError> {
    query.execute(pool).await?;
    Ok(())
}

pub async fn update_agent_meta(
    pool: &DbPool,
    key: &str,
    name: &str,
    description: &str,
) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query(
            "UPDATE agents SET name=$2,description=NULLIF($3,'') WHERE key=$1 AND builtin=false",
        )
        .bind(key)
        .bind(name)
        .bind(description),
    )
    .await
}

pub async fn delete_agent(pool: &DbPool, key: &str) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query("DELETE FROM agents WHERE key=$1 AND builtin=false").bind(key),
    )
    .await
}

pub async fn set_agent_max_turns(pool: &DbPool, key: &str, max_turns: i64) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query("UPDATE agents SET max_turns=$1 WHERE key=$2")
            .bind(max_turns.max(0))
            .bind(key),
    )
    .await
}

pub async fn set_agent_llm_profile(
    pool: &DbPool,
    key: &str,
    id: Option<i64>,
) -> Result<(), DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlite_write_lock(&mut tx, pg, "UPDATE agents SET id=id WHERE false").await?;
    let lock = if pg { " FOR UPDATE" } else { "" };
    let agent_id: Option<i64> =
        sqlx::query_scalar(&format!("SELECT id FROM agents WHERE key=$1{lock}"))
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(agent_id) = agent_id {
        lock_llm_profile_for_reference(&mut tx, id, pg).await?;
        sqlx::query("UPDATE agents SET llm_profile_id=$1 WHERE id=$2")
            .bind(id)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn set_agent_web_search(pool: &DbPool, key: &str, on: bool) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query("UPDATE agents SET web_search=$1 WHERE key=$2")
            .bind(on)
            .bind(key),
    )
    .await
}
pub async fn set_agent_interactive_shell(
    pool: &DbPool,
    key: &str,
    on: bool,
) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query("UPDATE agents SET interactive_shell=$1 WHERE key=$2")
            .bind(on)
            .bind(key),
    )
    .await
}
pub async fn set_agent_wrapup_prompt(
    pool: &DbPool,
    key: &str,
    prompt: &str,
) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query("UPDATE agents SET wrapup_prompt=$1 WHERE key=$2")
            .bind(prompt)
            .bind(key),
    )
    .await
}
pub async fn set_agent_wrapup_max_turns(pool: &DbPool, key: &str, n: i64) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query("UPDATE agents SET wrapup_max_turns=$1 WHERE key=$2")
            .bind(n)
            .bind(key),
    )
    .await
}
pub async fn set_agent_task_timeout_wrapup(
    pool: &DbPool,
    key: &str,
    prompt: &str,
    max_turns: i64,
) -> Result<(), DbError> {
    execute(pool,sqlx::query("UPDATE agents SET task_timeout_wrapup_prompt=$1,task_timeout_wrapup_max_turns=$2 WHERE key=$3")
        .bind(prompt).bind(max_turns).bind(key)).await
}
pub async fn set_agent_run_seconds(pool: &DbPool, key: &str, run_secs: i64) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query("UPDATE agents SET run_seconds=$1 WHERE key=$2")
            .bind(run_secs.max(0))
            .bind(key),
    )
    .await
}
pub async fn set_agent_trigger_behavior(
    pool: &DbPool,
    key: &str,
    run_mode: &str,
    merge_mode: &str,
    max_parallel: i64,
) -> Result<(), DbError> {
    let run_mode = match run_mode {
        "parallel" => "parallel",
        _ => "serial",
    };
    let merge_mode = match merge_mode {
        "all" | "none" => merge_mode,
        _ => "by_task",
    };
    execute(pool,sqlx::query("UPDATE agents SET trigger_run_mode=$1,trigger_merge_mode=$2,trigger_max_parallel=$3 WHERE key=$4")
        .bind(run_mode).bind(merge_mode).bind(max_parallel.max(0)).bind(key)).await
}

pub async fn prompt_vars(pool: &DbPool, agent_id: i64) -> Result<Vec<PromptVar>, DbError> {
    sqlx::query("SELECT var_name,COALESCE(description,''),COALESCE(example,''),source FROM agent_prompt_vars WHERE agent_id=$1 ORDER BY var_name")
        .bind(agent_id).fetch_all(pool).await?.iter().map(|row| Ok(PromptVar {
            name: row.try_get(0)?, description: row.try_get(1)?, example: row.try_get(2)?, source: row.try_get(3)?,
        })).collect()
}

pub async fn current_prompt(pool: &DbPool, agent_id: i64) -> Result<String, DbError> {
    Ok(sqlx::query_scalar("SELECT COALESCE(p.template_text,'') FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1")
        .bind(agent_id).fetch_optional(pool).await?.unwrap_or_default())
}

async fn lock_prompt_agent(
    conn: &mut AnyConnection,
    agent_id: i64,
    pg: bool,
) -> Result<Option<i64>, DbError> {
    sqlite_write_lock(conn, pg, "UPDATE agents SET id=id WHERE false").await?;
    let lock = if pg { " FOR UPDATE" } else { "" };
    // COALESCE to a sentinel because IDs are generated positive values.
    sqlx::query_scalar(&format!(
        "SELECT COALESCE(current_prompt_id,0) FROM agents WHERE id=$1{lock}"
    ))
    .bind(agent_id)
    .fetch_optional(conn)
    .await?
    .ok_or(sqlx::Error::RowNotFound)
    .map(|id| Some(id).filter(|id| *id != 0))
    .map_err(Into::into)
}

async fn append_prompt(
    conn: &mut AnyConnection,
    agent_id: i64,
    template: &str,
    note: &str,
    by: &str,
) -> Result<i64, DbError> {
    let version: i64 = sqlx::query_scalar(
        "SELECT CAST(COALESCE(max(version),0) AS BIGINT)+1 FROM agent_prompts WHERE agent_id=$1",
    )
    .bind(agent_id)
    .fetch_one(&mut *conn)
    .await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
        VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')) RETURNING id",
    )
    .bind(agent_id)
    .bind(version)
    .bind(template)
    .bind(note)
    .bind(by)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("UPDATE agents SET current_prompt_id=$1 WHERE id=$2")
        .bind(id)
        .bind(agent_id)
        .execute(conn)
        .await?;
    Ok(version)
}

pub async fn seed_prompt_if_empty(
    pool: &DbPool,
    agent_id: i64,
    template: &str,
) -> Result<(), DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    if lock_prompt_agent(&mut tx, agent_id, pg).await?.is_none() {
        append_prompt(&mut tx, agent_id, template, "built-in default", "system").await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn reset_prompt_to_default(
    pool: &DbPool,
    agent_id: i64,
    template: &str,
) -> Result<i64, DbError> {
    save_prompt(
        pool,
        agent_id,
        template,
        "restore to built-in default",
        "system",
    )
    .await
}

pub async fn save_prompt(
    pool: &DbPool,
    agent_id: i64,
    template: &str,
    note: &str,
    by: &str,
) -> Result<i64, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_prompt_agent(&mut tx, agent_id, pg).await?;
    let version = append_prompt(&mut tx, agent_id, template, note, by).await?;
    tx.commit().await?;
    Ok(version)
}

pub async fn list_prompt_versions(
    pool: &DbPool,
    agent_id: i64,
) -> Result<Vec<PromptVersion>, DbError> {
    sqlx::query("SELECT CAST(version AS BIGINT),template_text,COALESCE(note,''),CAST(created_at AS TEXT) FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC")
        .bind(agent_id).fetch_all(pool).await?.iter().map(|row| Ok(PromptVersion {
            version: row.try_get(0)?, template: row.try_get(1)?, note: row.try_get(2)?, created_at: parse_db_ts(&row.try_get::<String,_>(3)?)?,
        })).collect()
}

pub async fn list_mcp(pool: &DbPool) -> Result<Vec<McpServer>, DbError> {
    let rows = sqlx::query("SELECT id,name,transport,COALESCE(command,''),CAST(args AS TEXT),CAST(env AS TEXT),COALESCE(url,''),
        CAST(enabled AS INTEGER),CAST(insecure AS INTEGER),CAST(COALESCE(timeout_seconds,120) AS BIGINT),
        CAST(last_connect_at AS TEXT),CAST(last_connect_ok AS INTEGER),last_connect_err FROM mcp_servers ORDER BY id")
        .fetch_all(pool).await?;
    let mut servers = Vec::with_capacity(rows.len());
    for row in rows {
        let id = row.try_get(0)?;
        servers.push(McpServer {
            id,
            name: row.try_get(1)?,
            transport: row.try_get(2)?,
            command: row.try_get(3)?,
            args: Some(decode_json(
                &row.try_get::<String, _>(4)?,
                "mcp_servers.args",
            )?),
            env: Some(open_mcp_env(&row.try_get::<String, _>(5)?)?),
            url: row.try_get(6)?,
            enabled: row.try_get::<i64, _>(7)? != 0,
            insecure: row.try_get::<i64, _>(8)? != 0,
            timeout_seconds: row.try_get(9)?,
            last_connect_at: row
                .try_get::<Option<String>, _>(10)?
                .as_deref()
                .map(parse_db_ts)
                .transpose()?,
            last_connect_ok: row.try_get::<Option<i64>, _>(11)?.map(|v| v != 0),
            last_connect_err: row.try_get(12)?,
            tools: mcp_tool_names(pool, id).await.unwrap_or_default(),
        });
    }
    Ok(servers)
}

pub async fn mcp_tool_names(pool: &DbPool, server_id: i64) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name",
    )
    .bind(server_id)
    .fetch_all(pool)
    .await?)
}

pub async fn mcp_tools_detailed(pool: &DbPool, server_id: i64) -> Result<Vec<McpTool>, DbError> {
    sqlx::query("SELECT tool_name,COALESCE(description,'') FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name")
        .bind(server_id).fetch_all(pool).await?.iter().map(|row| Ok(McpTool { name: row.try_get(0)?, description: row.try_get(1)? })).collect()
}

pub async fn save_mcp_tools(
    pool: &DbPool,
    server_id: i64,
    tools: &[McpTool],
) -> Result<(), DbError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::query("DELETE FROM mcp_tools_cache WHERE server_id=$1")
        .bind(server_id)
        .execute(&mut *tx)
        .await?;
    for tool in tools {
        sqlx::query(
            "INSERT INTO mcp_tools_cache(server_id,tool_name,description) VALUES ($1,$2,$3)
            ON CONFLICT (server_id,tool_name) DO UPDATE SET description=EXCLUDED.description",
        )
        .bind(server_id)
        .bind(&tool.name)
        .bind(&tool.description)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn update_mcp_health(
    pool: &DbPool,
    id: i64,
    ok: bool,
    error: &str,
) -> Result<(), DbError> {
    execute(pool,sqlx::query("UPDATE mcp_servers SET last_connect_at=CURRENT_TIMESTAMP,last_connect_ok=$2,last_connect_err=NULLIF($3,'')
        WHERE id=$1 AND (last_connect_ok IS DISTINCT FROM $2 OR last_connect_err IS DISTINCT FROM NULLIF($3,'') OR last_connect_at IS NULL)")
        .bind(id).bind(ok).bind(error)).await
}

pub async fn save_mcp(pool: &DbPool, m: &McpServer) -> Result<i64, DbError> {
    let args = m
        .args
        .as_ref()
        .map_or_else(|| "[]".into(), Value::to_string);
    let env = match m.env.as_ref() {
        Some(env) => seal_mcp_env(env)?,
        None => "{}".into(),
    };
    let timeout = if m.timeout_seconds <= 0 {
        120
    } else {
        m.timeout_seconds
    };
    let pg = detect_engine(pool).await? == "postgres";
    let (args_expr, env_expr) = if pg {
        ("CAST($4 AS JSONB)", "CAST($5 AS JSONB)")
    } else {
        ("$4", "$5")
    };
    let sql = if m.id == 0 {
        format!("INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure,timeout_seconds)
            VALUES ($1,$2,NULLIF($3,''),{args_expr},{env_expr},NULLIF($6,''),$7,$8,$9) RETURNING id")
    } else {
        format!("UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args={args_expr},env={env_expr},
            url=NULLIF($6,''),enabled=$7,insecure=$8,timeout_seconds=$9 WHERE id=$10")
    };
    let q = sqlx::query(&sql)
        .bind(&m.name)
        .bind(&m.transport)
        .bind(&m.command)
        .bind(args)
        .bind(env)
        .bind(&m.url)
        .bind(m.enabled)
        .bind(m.insecure)
        .bind(timeout);
    if m.id == 0 {
        Ok(q.fetch_one(pool).await?.try_get(0)?)
    } else {
        q.bind(m.id).execute(pool).await?;
        Ok(m.id)
    }
}

pub async fn delete_mcp(pool: &DbPool, id: i64) -> Result<(), DbError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::query("DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM mcp_servers WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn agent_skill_names(pool: &DbPool, agent_id: i64) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar("SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name")
        .bind(agent_id).fetch_all(pool).await?)
}

pub async fn skill_agents(pool: &DbPool, skill_name: &str) -> Result<Vec<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT agent_id FROM agent_skill_visibility WHERE skill_name=$1 AND enabled",
    )
    .bind(skill_name)
    .fetch_all(pool)
    .await?)
}

const UPSERT_SKILL_VISIBILITY: &str =
    "INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,$3)
    ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=EXCLUDED.enabled";

pub async fn set_agent_skill_visibility<S: AsRef<str>>(
    pool: &DbPool,
    agent_id: i64,
    names: &[S],
) -> Result<(), DbError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::query("UPDATE agent_skill_visibility SET enabled=false WHERE agent_id=$1")
        .bind(agent_id)
        .execute(&mut *tx)
        .await?;
    for name in names {
        sqlx::query(UPSERT_SKILL_VISIBILITY)
            .bind(agent_id)
            .bind(name.as_ref())
            .bind(true)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn toggle_skill_visibility(
    pool: &DbPool,
    agent_id: i64,
    skill_name: &str,
    on: bool,
) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query(UPSERT_SKILL_VISIBILITY)
            .bind(agent_id)
            .bind(skill_name)
            .bind(on),
    )
    .await
}

pub async fn delete_skill_visibility(pool: &DbPool, skill_name: &str) -> Result<(), DbError> {
    execute(
        pool,
        sqlx::query("DELETE FROM agent_skill_visibility WHERE skill_name=$1").bind(skill_name),
    )
    .await
}

pub async fn agent_visible(pool: &DbPool, agent_id: i64, kind: &str) -> Result<Vec<i64>, DbError> {
    Ok(sqlx::query_scalar("SELECT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND enabled")
        .bind(agent_id).bind(kind).fetch_all(pool).await?)
}

pub async fn resource_agents(
    pool: &DbPool,
    kind: &str,
    resource_id: i64,
) -> Result<Vec<i64>, DbError> {
    Ok(sqlx::query_scalar("SELECT agent_id FROM agent_visibility WHERE resource_kind=$1 AND resource_id=$2 AND enabled")
        .bind(kind).bind(resource_id).fetch_all(pool).await?)
}

const UPSERT_VISIBILITY: &str = "INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
    ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true";

pub async fn set_agent_visibility_kind(
    pool: &DbPool,
    agent_id: i64,
    kind: &str,
    resource_ids: &[i64],
) -> Result<(), DbError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::query("DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2")
        .bind(agent_id)
        .bind(kind)
        .execute(&mut *tx)
        .await?;
    for id in resource_ids {
        sqlx::query(UPSERT_VISIBILITY)
            .bind(agent_id)
            .bind(kind)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn toggle_visibility(
    pool: &DbPool,
    agent_id: i64,
    kind: &str,
    resource_id: i64,
    on: bool,
) -> Result<(), DbError> {
    let sql = if on {
        UPSERT_VISIBILITY
    } else {
        "DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND resource_id=$3"
    };
    execute(
        pool,
        sqlx::query(sql).bind(agent_id).bind(kind).bind(resource_id),
    )
    .await
}

/// Explicit override, CWD config, executable-adjacent config, in that order.
pub fn postgres_config_path() -> PathBuf {
    let configured = std::env::var("ARTEX_CONFIG").unwrap_or_default();
    if !configured.trim().is_empty() {
        return PathBuf::from(configured.trim());
    }
    let cwd = std::env::current_dir().ok().map(|p| p.join("config.json"));
    let adjacent = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.join("config.json")));
    cwd.iter()
        .chain(adjacent.iter())
        .find(|p| p.exists())
        .cloned()
        .or(cwd)
        .or(adjacent)
        .unwrap_or_else(|| PathBuf::from("config.json"))
}

/// Resolve `(dsn, source)` without exposing the connection string in errors.
pub fn dsn() -> Result<(String, String), DbError> {
    postgres_dsn()
}

pub fn postgres_dsn() -> Result<(String, String), DbError> {
    resolve_postgres_dsn(
        |key| std::env::var(key).unwrap_or_default(),
        postgres_config_path,
    )
}

/// Look up only the required source. Injectable environment and path selection
/// allow callers/tests to resolve a DSN without changing the process environment.
pub fn resolve_postgres_dsn(
    env: impl Fn(&str) -> String,
    path: impl FnOnce() -> PathBuf,
) -> Result<(String, String), DbError> {
    let direct = env("ARTEX_PG_DSN");
    if !direct.trim().is_empty() {
        return Ok((
            direct.trim().into(),
            "environment variable ARTEX_PG_DSN".into(),
        ));
    }
    if let Some(dsn) = postgres_dsn_from_env(env)? {
        return Ok((
            dsn,
            "environment variables ARTEX_PG_HOST/USER/PASSWORD/DBNAME".into(),
        ));
    }
    postgres_dsn_from_config(&path())
}

pub fn postgres_dsn_from_env(env: impl Fn(&str) -> String) -> Result<Option<String>, DbError> {
    let trim = |key| env(key).trim().to_owned();
    let mut db = Database {
        host: trim("ARTEX_PG_HOST"),
        user: trim("ARTEX_PG_USER"),
        password: env("ARTEX_PG_PASSWORD"),
        dbname: trim("ARTEX_PG_DBNAME"),
        sslmode: trim("ARTEX_PG_SSLMODE"),
        ..Database::default()
    };
    let port = trim("ARTEX_PG_PORT");
    if db.host.is_empty()
        && db.user.is_empty()
        && db.password.is_empty()
        && db.dbname.is_empty()
        && db.sslmode.is_empty()
        && port.is_empty()
    {
        return Ok(None);
    }
    if !port.is_empty() {
        db.port = port
            .parse()
            .ok()
            .filter(|port| (1..=65535).contains(port))
            .ok_or_else(|| {
                DbError::Validation(format!("ARTEX_PG_PORT {port:?} is not a TCP port"))
            })?;
    }
    Ok(Some(build_postgres_dsn(&db)))
}

pub fn postgres_dsn_from_config(path: &Path) -> Result<(String, String), DbError> {
    let db = match std::fs::read(path) {
        Ok(bytes) => {
            let config: Value = serde_json::from_slice(&bytes).map_err(|_| {
                DbError::Validation(format!(
                    "parse config file {}: invalid JSON",
                    path.display()
                ))
            })?;
            if !config.is_object() && !config.is_null() {
                return Err(DbError::Validation(format!(
                    "parse config file {}: expected object",
                    path.display()
                )));
            }
            if config.get("assessment_identification").is_some() {
                return Err(DbError::Validation(format!("parse config file {}: assessment_identification was replaced by task_user_agents. Move each task entry to task_user_agents with its origins list", path.display())));
            }
            match config.get("database") {
                Some(db) if !db.is_null() => serde_json::from_value(db.clone()).map_err(|_| {
                    DbError::Validation(format!(
                        "parse config file {}: invalid database fields",
                        path.display()
                    ))
                })?,
                _ => Database::default(),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Database::default(),
        Err(e) => {
            return Err(DbError::Validation(format!(
                "read config file {}: {e}",
                path.display()
            )))
        }
    };
    if !db.dsn.trim().is_empty() {
        return Ok((
            db.dsn.trim().into(),
            format!("config file {} (database.dsn)", path.display()),
        ));
    }
    if !db.host.is_empty() || !db.user.is_empty() || !db.dbname.is_empty() {
        return Ok((
            build_postgres_dsn(&db),
            format!("config file {} (database fields)", path.display()),
        ));
    }
    Err(DbError::Validation(format!("no database config found: ARTEX_PG_DSN is not set, ARTEX_PG_HOST/USER/PASSWORD/DBNAME are not set, and config file {} provides no database (dsn or host/user/dbname). Create the config file or set the environment variable and retry", path.display())))
}

fn url_escape(value: &str, extra: &[u8], form: bool) -> String {
    let mut encoded = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || extra.contains(&b) {
            encoded.push(char::from(b));
        } else if form && b == b' ' {
            encoded.push('+');
        } else {
            let _ = write!(encoded, "%{b:02X}");
        }
    }
    encoded
}

/// Assemble a PostgreSQL URL with Go net/url escaping, including IPv6 zones.
pub fn build_postgres_dsn(db: &Database) -> String {
    let host = if db.host.is_empty() {
        "127.0.0.1"
    } else {
        &db.host
    };
    let host = host.strip_prefix('[').unwrap_or(host);
    let host = host.strip_suffix(']').unwrap_or(host);
    let url_host = url_escape(host, b"!$&'()*+,;=:[]<>\"", false);
    let port = if db.port == 0 { 5432 } else { db.port };
    let sslmode = if db.sslmode.is_empty() {
        "disable"
    } else {
        &db.sslmode
    };
    let mut dsn = String::from("postgres://");
    if !db.user.is_empty() {
        dsn.push_str(&url_escape(&db.user, b"$&+,;=!*'()", false));
        if !db.password.is_empty() {
            dsn.push(':');
            dsn.push_str(&url_escape(&db.password, b"$&+,;=!*'()", false));
        }
        dsn.push('@');
    }
    if host.contains(':') {
        let _ = write!(dsn, "[{url_host}]:{port}/");
    } else {
        let _ = write!(dsn, "{url_host}:{port}/");
    }
    dsn.push_str(&url_escape(&db.dbname, b"$&+,/:;=@!*'()", false));
    dsn.push_str("?sslmode=");
    dsn.push_str(&url_escape(sslmode, b"", true));
    dsn
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn sqlite() -> (DbPool, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("artex-config-{}.sqlite", uuid::Uuid::new_v4()));
        let pool = crate::foundation::open_sqlite(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        sqlx::raw_sql("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL CHECK (value <> 'reject-fixture'), updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, source TEXT NOT NULL, password_hash TEXT, updated_at TEXT);
            CREATE TABLE user_sessions (user_id BIGINT, revoked_at TEXT);
            INSERT INTO users VALUES (1,'Local','local',NULL,NULL),(2,'External','saml',NULL,NULL);
            INSERT INTO user_sessions VALUES (1,NULL),(2,NULL);")
            .execute(&pool).await.unwrap();
        (pool, path)
    }

    #[tokio::test]
    async fn dsn_precedence_password_encoding_and_invalid_port() {
        let path = std::env::temp_dir().join(format!("artex-config-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(
            &path,
            r#"{"database":{"dsn":" postgres://file/db ","host":"ignored"}}"#,
        )
        .unwrap();
        let mut env = HashMap::from([
            ("ARTEX_PG_DSN", "  postgres://direct/db  "),
            ("ARTEX_PG_PORT", "invalid"),
        ]);
        let lookup = |key: &str| env.get(key).unwrap_or(&"").to_string();
        assert_eq!(
            resolve_postgres_dsn(lookup, || panic!("explicit DSN must bypass file"))
                .unwrap()
                .0,
            "postgres://direct/db"
        );
        env.remove("ARTEX_PG_DSN");
        assert!(resolve_postgres_dsn(
            |key| env.get(key).unwrap_or(&"").to_string(),
            || panic!("invalid port must not fall through")
        )
        .is_err());
        env.insert("ARTEX_PG_PORT", "15432");
        env.insert("ARTEX_PG_HOST", " [::1] ");
        env.insert("ARTEX_PG_USER", " user ");
        env.insert("ARTEX_PG_PASSWORD", " a@/#:%+ ");
        env.insert("ARTEX_PG_DBNAME", " db name ");
        assert_eq!(
            resolve_postgres_dsn(
                |key| env.get(key).unwrap_or(&"").to_string(),
                || path.clone()
            )
            .unwrap()
            .0,
            "postgres://user:%20a%40%2F%23%3A%25+%20@[::1]:15432/db%20name?sslmode=disable"
        );
        assert_eq!(
            resolve_postgres_dsn(|_| String::new(), || path.clone())
                .unwrap()
                .0,
            "postgres://file/db"
        );
        std::fs::write(&path, r#"{"database":{"dbname":"db"}}"#).unwrap();
        assert_eq!(
            postgres_dsn_from_config(&path).unwrap().0,
            "postgres://127.0.0.1:5432/db?sslmode=disable"
        );
        std::fs::write(&path, "invalid").unwrap();
        assert!(postgres_dsn_from_config(&path).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(postgres_dsn_from_config(&path)
            .unwrap_err()
            .to_string()
            .contains("no database config found"));
    }

    #[tokio::test]
    async fn password_rotation_rollback_and_version_monotonicity() {
        let (pool, path) = sqlite().await;
        assert_eq!(
            insert_password(&pool, "LOCAL", "first", "version")
                .await
                .unwrap(),
            (1, true)
        );
        assert_eq!(
            insert_password(&pool, "Local", "overwrite", "version")
                .await
                .unwrap(),
            (0, false)
        );
        let mut revoked: Vec<i64> =
            sqlx::query_scalar("SELECT user_id FROM user_sessions WHERE revoked_at IS NOT NULL")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(revoked, vec![1]);
        set_setting(&pool, "broken-version", "not a number")
            .await
            .unwrap();
        assert!(rotate_password(&pool, 1, "new", "broken-version")
            .await
            .is_err());
        let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id=1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(hash, "first");
        assert_eq!(
            get_setting(&pool, "broken-version")
                .await
                .unwrap()
                .as_deref(),
            Some("not a number")
        );
        sqlx::raw_sql("INSERT INTO user_sessions VALUES (1,NULL);")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            rotate_password(&pool, 1, "new", "version").await.unwrap(),
            2
        );
        revoked = sqlx::query_scalar(
            "SELECT user_id FROM user_sessions WHERE revoked_at IS NOT NULL ORDER BY user_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(revoked, vec![1, 1]);
        assert!(rotate_password(&pool, 2, "sso", "version").await.is_err());
        assert!(insert_password(&pool, "missing", "missing", "version")
            .await
            .is_err());
        sqlx::raw_sql("UPDATE users SET password_hash='' WHERE id=1;")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            insert_password(&pool, "local", "third", "version")
                .await
                .unwrap(),
            (3, true)
        );
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn password_move_missing_initial_same_replacement_and_empty() {
        let (pool, path) = sqlite().await;
        assert!(
            !move_password_setting(&pool, "hash", "ver", "legacy", "Local")
                .await
                .unwrap()
        );
        set_setting(&pool, "hash", "first").await.unwrap();
        assert!(
            move_password_setting(&pool, "hash", "ver", "legacy", "missing")
                .await
                .is_err()
        );
        assert_eq!(
            get_setting(&pool, "hash").await.unwrap().as_deref(),
            Some("first")
        );
        for _ in 0..2 {
            assert!(
                move_password_setting(&pool, "hash", "ver", "legacy", "LOCAL")
                    .await
                    .unwrap()
            );
            assert_eq!(get_setting(&pool, "hash").await.unwrap(), None);
            assert_eq!(get_setting(&pool, "ver").await.unwrap(), None);
            assert_eq!(get_setting(&pool, "legacy").await.unwrap(), None);
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM user_sessions WHERE revoked_at IS NOT NULL",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(n, 0);
            set_setting(&pool, "hash", "first").await.unwrap();
        }
        set_setting(&pool, "hash", "replaced").await.unwrap();
        assert!(
            move_password_setting(&pool, "hash", "ver", "legacy", "local")
                .await
                .unwrap()
        );
        assert_eq!(
            get_setting(&pool, "ver").await.unwrap().as_deref(),
            Some("1")
        );
        assert_eq!(
            get_setting(&pool, "legacy").await.unwrap().as_deref(),
            Some("1")
        );
        let revoked: Vec<i64> =
            sqlx::query_scalar("SELECT user_id FROM user_sessions WHERE revoked_at IS NOT NULL")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(revoked, vec![1]);
        set_setting(&pool, "hash", "").await.unwrap();
        assert!(
            !move_password_setting(&pool, "hash", "ver", "legacy", "local")
                .await
                .unwrap()
        );
        assert_eq!(get_setting(&pool, "hash").await.unwrap(), None);
        let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id=1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(hash, "replaced");
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    async fn only_one_password_wins(pool: &DbPool, username: &str, key: &str) {
        let mut attempts = tokio::task::JoinSet::new();
        for n in 0..8 {
            let (pool, user, key) = (pool.clone(), username.to_owned(), key.to_owned());
            attempts.spawn(async move {
                insert_password(&pool, &user, &format!("test-hash-{n}"), &key).await
            });
        }
        let mut made = 0;
        while let Some(result) = attempts.join_next().await {
            let (version, inserted) = result.unwrap().unwrap();
            made += usize::from(inserted);
            assert_eq!(version, i64::from(inserted));
        }
        assert_eq!(made, 1);
        assert_eq!(get_setting(pool, key).await.unwrap().as_deref(), Some("1"));
    }

    #[tokio::test]
    async fn concurrent_first_password_is_written_once() {
        let (pool, path) = sqlite().await;
        only_one_password_wins(&pool, "Local", "once").await;
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn secrets_fail_closed_without_codec() {
        let (pool, path) = sqlite().await;
        let key = "global_proxy";
        assert!(set_setting(&pool, key, "never stored in plaintext")
            .await
            .is_err());
        assert_eq!(get_setting(&pool, key).await.unwrap(), None);
        sqlx::raw_sql("INSERT INTO settings(key,value) VALUES ('global_proxy','enc:v1:corrupt');")
            .execute(&pool)
            .await
            .unwrap();
        assert!(get_setting(&pool, key).await.is_err());
        assert!(seal_mcp_env(&json!({"__artex_enc": "spoofed"})).is_err());
        assert!(seal_mcp_env(&json!({"TOKEN": "not stored"})).is_err());
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    const SQLITE_CONFIG_SCHEMA: &str = "
        CREATE TABLE llm_profiles (id INTEGER PRIMARY KEY, name TEXT UNIQUE, format TEXT, base_url TEXT, proxy TEXT,
          model TEXT, api_key TEXT, api_key_hint TEXT, rate_per_second REAL, rate_per_minute REAL, context_window_k BIGINT,
          reasoning_effort TEXT, is_default BOOLEAN DEFAULT false, priority BIGINT, pool_exclude BOOLEAN, thinking_type TEXT,
          streaming BOOLEAN, max_tokens BIGINT, max_tokens_field TEXT, session_header_key TEXT, user_agent TEXT,
          custom_headers TEXT, retry_connect_attempts BIGINT,retry_connect_interval_ms BIGINT,retry_empty_attempts BIGINT,
          retry_empty_interval_ms BIGINT,retry_stream_attempts BIGINT,retry_stream_interval_ms BIGINT, price_input_per_m REAL,
          price_output_per_m REAL,price_cache_read_per_m REAL,price_cache_write_per_m REAL, session_header_mode TEXT,
          session_recovery_mode TEXT,prompt_cache_key_mode TEXT);
        CREATE UNIQUE INDEX uq_active ON llm_profiles(is_default) WHERE is_default;
        CREATE TABLE agents (id INTEGER PRIMARY KEY,key TEXT UNIQUE,name TEXT,description TEXT,role TEXT,builtin BOOLEAN,
          enabled BOOLEAN,llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,current_prompt_id BIGINT,max_turns BIGINT,
          run_seconds BIGINT,web_search BOOLEAN,interactive_shell BOOLEAN,wrapup_prompt TEXT,wrapup_max_turns BIGINT,
          task_timeout_wrapup_prompt TEXT,task_timeout_wrapup_max_turns BIGINT,trigger_run_mode TEXT,trigger_merge_mode TEXT,trigger_max_parallel BIGINT);
        CREATE TABLE agent_prompts (id INTEGER PRIMARY KEY,agent_id BIGINT,version BIGINT,template_text TEXT,note TEXT,
          updated_by TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(agent_id,version));
        CREATE TABLE agent_prompt_vars (agent_id BIGINT,var_name TEXT,description TEXT,example TEXT,source TEXT);
        CREATE TABLE conversations (id INTEGER PRIMARY KEY,llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL);
        CREATE TABLE tasks (id INTEGER PRIMARY KEY,llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
          active_llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,llm_chain_revision BIGINT DEFAULT 0);
        CREATE TABLE task_llm_profiles (task_id BIGINT,profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE CASCADE,position BIGINT,status TEXT);
        CREATE TABLE mcp_servers (id INTEGER PRIMARY KEY,name TEXT UNIQUE,transport TEXT,command TEXT,args TEXT,env TEXT,url TEXT,
          enabled BOOLEAN,insecure BOOLEAN,timeout_seconds BIGINT,last_connect_at TEXT,last_connect_ok BOOLEAN,last_connect_err TEXT);
        CREATE TABLE mcp_tools_cache (server_id BIGINT REFERENCES mcp_servers(id) ON DELETE CASCADE,tool_name TEXT,description TEXT,UNIQUE(server_id,tool_name));
        CREATE TABLE agent_visibility (agent_id BIGINT,resource_kind TEXT,resource_id BIGINT,mcp_tool_name TEXT DEFAULT '',enabled BOOLEAN,
          PRIMARY KEY(agent_id,resource_kind,resource_id,mcp_tool_name));
        CREATE TABLE agent_skill_visibility (agent_id BIGINT,skill_name TEXT,enabled BOOLEAN,PRIMARY KEY(agent_id,skill_name));
        CREATE TABLE tools (key TEXT PRIMARY KEY,agents TEXT NOT NULL);";

    async fn config_stores(pool: &DbPool) {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let mut base = LlmProfile {
            name: format!("low-{suffix}"),
            format: "openai".into(),
            model: "fixture".into(),
            priority: 1,
            max_tokens: 8192,
            max_tokens_field: "max_completion_tokens".into(),
            streaming: true,
            price_input_per_m: 1.25,
            ..LlmProfile::default()
        };
        let low = save_profile(pool, &mut base).await.unwrap();
        // Legacy-plaintext fixture exercises keyed reads/retention without a
        // crypto provider. Public writes must never store this plaintext.
        sqlx::query(
            "UPDATE llm_profiles SET api_key='fixture-legacy-key',api_key_hint='…-key' WHERE id=$1",
        )
        .bind(low)
        .execute(pool)
        .await
        .unwrap();
        let p = profile_by_id(pool, low).await.unwrap().unwrap();
        assert_eq!(p.max_tokens, 8192);
        assert_eq!(p.max_tokens_field, "max_completion_tokens");
        assert_eq!(p.price_input_per_m, 1.25);
        let profiles = list_profiles(pool).await.unwrap();
        let list_row = profiles.iter().find(|p| p.id == low).unwrap();
        assert_eq!(list_row.max_tokens, 8192);
        assert_eq!(list_row.max_tokens_field, "max_completion_tokens");
        assert_eq!(list_row.api_key_hint, "…-key");
        assert!(list_row.api_key.is_empty());
        assert!(!serde_json::to_string(&p)
            .unwrap()
            .contains("fixture-legacy-key"));
        base.id = low;
        base.max_tokens = 4096;
        base.max_tokens_field.clear();
        save_profile(pool, &mut base).await.unwrap();
        let p = profile_by_id(pool, low).await.unwrap().unwrap();
        assert_eq!(p.api_key, "fixture-legacy-key");
        assert_eq!(p.max_tokens, 4096);
        assert!(p.max_tokens_field.is_empty());
        let mut next = LlmProfile {
            name: format!("high-{suffix}"),
            format: "ollama".into(),
            model: "fixture".into(),
            priority: 9,
            ..LlmProfile::default()
        };
        let high = save_profile(pool, &mut next).await.unwrap();
        let p = profile_by_id(pool, high).await.unwrap().unwrap();
        assert_eq!(p.max_tokens, 0);
        assert!(p.max_tokens_field.is_empty());
        next.priority = 99;
        next.pool_exclude = true;
        next.name = format!("excluded-{suffix}");
        let excluded = save_profile(pool, &mut next).await.unwrap();
        next.format = "openai".into();
        next.pool_exclude = false;
        next.name = format!("keyless-{suffix}");
        let keyless = save_profile(pool, &mut next).await.unwrap();
        let ids = pool_profiles(pool)
            .await
            .unwrap()
            .iter()
            .map(|p| p.id)
            .filter(|id| [low, high, excluded, keyless].contains(id))
            .collect::<Vec<_>>();
        assert_eq!(ids, vec![high, low]);
        set_active_profile(pool, low).await.unwrap();
        assert!(set_active_profile(pool, -1).await.is_err());
        assert_eq!(active_profile(pool).await.unwrap().unwrap().id, low);
        assert_eq!(
            active_profile(pool).await.unwrap().unwrap().api_key,
            "fixture-legacy-key"
        );
        assert!(
            matches!(delete_profile(pool,low).await,Err(DbError::Validation(s)) if s == ERR_ACTIVE_LLM_PROFILE_DELETE)
        );

        let key = format!("test_{suffix}");
        let agent = create_agent(pool, &key, "Config test", "").await.unwrap();
        assert_eq!(agent.role, "assistant");
        assert_eq!(agent.run_seconds, 1200);
        assert_eq!(agent.llm_profile_id, None);
        set_agent_llm_profile(pool, &key, Some(high)).await.unwrap();
        assert_eq!(
            get_agent_by_key(pool, &key)
                .await
                .unwrap()
                .unwrap()
                .llm_profile_id,
            Some(high)
        );
        assert!(set_agent_llm_profile(pool, &key, Some(-1)).await.is_err());
        set_agent_llm_profile(pool, &key, None).await.unwrap();
        seed_prompt_if_empty(pool, agent.id, "first").await.unwrap();
        seed_prompt_if_empty(pool, agent.id, "do not overwrite")
            .await
            .unwrap();
        assert_eq!(current_prompt(pool, agent.id).await.unwrap(), "first");
        assert_eq!(
            save_prompt(pool, agent.id, "edit", "note", "tester")
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            reset_prompt_to_default(pool, agent.id, "reset")
                .await
                .unwrap(),
            3
        );
        assert_eq!(current_prompt(pool, agent.id).await.unwrap(), "reset");
        assert_eq!(
            list_prompt_versions(pool, agent.id)
                .await
                .unwrap()
                .iter()
                .map(|p| p.version)
                .collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
        sqlx::query("INSERT INTO agent_prompt_vars(agent_id,var_name,source) VALUES ($1,'Goal','runtime'),($1,'AssetSummary','runtime')").bind(agent.id).execute(pool).await.unwrap();
        assert_eq!(
            prompt_vars(pool, agent.id)
                .await
                .unwrap()
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>(),
            vec!["AssetSummary", "Goal"]
        );

        let mid = save_mcp(
            pool,
            &McpServer {
                name: format!("mcp-{suffix}"),
                transport: "stdio".into(),
                command: "npx".into(),
                args: Some(json!(["fixture-server"])),
                enabled: true,
                ..McpServer::default()
            },
        )
        .await
        .unwrap();
        let mut m = list_mcp(pool)
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.id == mid)
            .unwrap();
        assert_eq!(m.env, Some(json!({})));
        assert_eq!(m.last_connect_at, None);
        assert_eq!(m.timeout_seconds, 120);
        m.timeout_seconds = 15;
        save_mcp(pool, &m).await.unwrap();
        update_mcp_health(pool, mid, false, "fixture unavailable")
            .await
            .unwrap();
        let m = list_mcp(pool)
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.id == mid)
            .unwrap();
        assert_eq!(m.last_connect_ok, Some(false));
        assert!(m.last_connect_at.is_some());
        assert_eq!(m.timeout_seconds, 15);
        save_mcp_tools(
            pool,
            mid,
            &[McpTool {
                name: "sample".into(),
                description: "fixture doc".into(),
            }],
        )
        .await
        .unwrap();
        assert_eq!(mcp_tool_names(pool, mid).await.unwrap(), vec!["sample"]);
        assert_eq!(
            mcp_tools_detailed(pool, mid).await.unwrap()[0].description,
            "fixture doc"
        );
        toggle_visibility(pool, agent.id, "mcp", mid, true)
            .await
            .unwrap();
        assert_eq!(
            agent_visible(pool, agent.id, "mcp").await.unwrap(),
            vec![mid]
        );
        assert_eq!(
            resource_agents(pool, "mcp", mid).await.unwrap(),
            vec![agent.id]
        );
        toggle_visibility(pool, agent.id, "mcp", mid, false)
            .await
            .unwrap();
        assert!(agent_visible(pool, agent.id, "mcp")
            .await
            .unwrap()
            .is_empty());
        set_agent_visibility_kind(pool, agent.id, "mcp", &[mid])
            .await
            .unwrap();
        set_agent_skill_visibility(pool, agent.id, &["old", "new"])
            .await
            .unwrap();
        set_agent_skill_visibility(pool, agent.id, &["new"])
            .await
            .unwrap();
        assert!(skill_agents(pool, "old").await.unwrap().is_empty());
        toggle_skill_visibility(pool, agent.id, "old", true)
            .await
            .unwrap();
        assert_eq!(
            agent_skill_names(pool, agent.id).await.unwrap(),
            vec!["new", "old"]
        );
        let counts = agent_binding_counts(pool).await.unwrap();
        assert_eq!(counts.mcp.get(&agent.id), Some(&1));
        assert_eq!(counts.skill.get(&agent.id), Some(&2));
        delete_skill_visibility(pool, "old").await.unwrap();
        delete_skill_visibility(pool, "new").await.unwrap();
        assert!(agent_skill_names(pool, agent.id).await.unwrap().is_empty());
        delete_mcp(pool, mid).await.unwrap();
        assert!(agent_visible(pool, agent.id, "mcp")
            .await
            .unwrap()
            .is_empty());
        delete_agent(pool, &key).await.unwrap();
        set_active_profile(pool, high).await.unwrap();
        delete_profile(pool, low).await.unwrap();
        delete_profile(pool, excluded).await.unwrap();
        delete_profile(pool, keyless).await.unwrap();
        sqlx::query("DELETE FROM llm_profiles WHERE id=$1")
            .bind(high)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sqlite_config_stores_roundtrip() {
        let (pool, path) = sqlite().await;
        sqlx::raw_sql(SQLITE_CONFIG_SCHEMA)
            .execute(&pool)
            .await
            .unwrap();
        config_stores(&pool).await;
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn postgres_config_stores_and_password_race() {
        let override_dsn = std::env::var("ARTEX_PG_TEST_DSN").unwrap_or_else(|_| {
            let local_test_user = "postgres";
            format!("postgres://{local_test_user}:{local_test_user}@127.0.0.1:5433/artex_p1_config")
        });
        let (base, query) = override_dsn.split_once('?').unwrap_or((&override_dsn, ""));
        let Some((host, _)) = base.rsplit_once('/') else {
            eprintln!("PG-SKIP: expected a PostgreSQL URL with a database path");
            return;
        };
        if !host.starts_with("postgres://") && !host.starts_with("postgresql://") {
            eprintln!("PG-SKIP: expected a PostgreSQL URL with a database path");
            return;
        }
        // Never reuse the base test database from an override.
        let dsn = format!("{host}/artex_p1_config?{query}");
        let attempt = tokio::time::timeout(Duration::from_secs(5), async {
            crate::foundation::ensure_database(&dsn).await?;
            crate::foundation::open_postgres(&dsn).await
        })
        .await;
        let pool = match attempt {
            Ok(Ok(pool)) => pool,
            Ok(Err(_)) => {
                eprintln!("PG-SKIP: cannot open dedicated config test database");
                return;
            }
            Err(_) => {
                eprintln!("PG-SKIP: dedicated config test database connection timed out");
                return;
            }
        };
        assert_eq!(detect_engine(&pool).await.unwrap(), "postgres");
        crate::foundation::apply_schema(&pool, include_str!("../../../db/schema.sql"))
            .await
            .unwrap();
        crate::foundation::migrate(&pool).await.unwrap();
        config_stores(&pool).await;
        let user = format!("config-{}", uuid::Uuid::new_v4());
        let key = format!("{user}-version");
        let id: i64 = sqlx::query_scalar("INSERT INTO users(username) VALUES ($1) RETURNING id")
            .bind(&user)
            .fetch_one(&pool)
            .await
            .unwrap();
        only_one_password_wins(&pool, &user, &key).await;
        assert_eq!(
            rotate_password(&pool, id, "rotated", &key).await.unwrap(),
            2
        );
        sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM settings WHERE key=$1")
            .bind(key)
            .execute(&pool)
            .await
            .unwrap();
        eprintln!("PG-PASS: config stores and password race on artex_p1_config");
        pool.close().await;
    }

    #[tokio::test]
    async fn setting_insertion_and_atomic_rollback() {
        let (pool, path) = sqlite().await;
        let (first, second) = tokio::join!(
            insert_setting_if_absent(&pool, "first", "a"),
            insert_setting_if_absent(&pool, "first", "b")
        );
        assert_ne!(first.unwrap(), second.unwrap());
        assert!(!insert_setting_if_absent(&pool, "first", "c").await.unwrap());
        assert_ne!(
            get_setting(&pool, "first").await.unwrap().as_deref(),
            Some("c")
        );
        assert_eq!(get_setting(&pool, "missing").await.unwrap(), None);
        set_settings_atomic(
            &pool,
            &HashMap::from([("a".into(), "1".into()), ("b".into(), "2".into())]),
        )
        .await
        .unwrap();
        assert!(set_settings_atomic(
            &pool,
            &HashMap::from([
                ("a".into(), "3".into()),
                ("b".into(), "reject-fixture".into())
            ])
        )
        .await
        .is_err());
        assert_eq!(get_setting(&pool, "a").await.unwrap().as_deref(), Some("1"));
        set_bool(&pool, "flag", true).await.unwrap();
        assert!(get_bool(&pool, "flag", false).await);
        assert!(get_bool(&pool, "missing", true).await);
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }
}
