//! Notification storage and activity-outbox replay. PostgreSQL uses skip-locked
//! claims; SQLite serializes the writer portion of the equivalent transactions.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub use artex_core::notifications::{
    finding_status_invalidates_goal, valid_notify_mode, FindingStatusBatchResult,
    NotificationDeliveryFilter, NotificationStats, Snapshot, EVENT_FINDING_CREATED,
    EVENT_FINDING_STATUS_CHANGED, GOAL_INVALIDATING_FINDING_STATUSES, MAX_DIGEST_BATCH_SIZE,
    MAX_NOTIFY_ATTEMPTS, NOTIFY_MODE_DIGEST, NOTIFY_MODE_REALTIME, NOTIFY_STATE_FAILED,
    NOTIFY_STATE_PENDING, NOTIFY_STATE_SENDING, NOTIFY_STATE_SENT, NOTIFY_STATE_SKIPPED,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::any::AnyRow;
use sqlx::{Acquire, Any, Row, Transaction};

use crate::foundation::{detect_engine, parse_db_ts, DbError, DbPool};

pub type NotificationChannel = artex_core::notifications::NotificationChannel<Value>;
pub type NotificationEvent = artex_core::notifications::NotificationEvent<Value>;
pub type NotificationDelivery = artex_core::notifications::NotificationDelivery<Value>;
pub type Activity = artex_core::notifications::Activity<Value>;
pub const ERR_NOTIFICATION_CHANNEL_NOT_FOUND: &str = "notification channel does not exist";
const ACTIVITY_OUTBOX_MAX_ATTEMPTS: i64 = 5;
const CONFIG_AAD: &str = "notification_channels.config";
const SEALED_JSON_KEY: &str = "__artex_enc";
const SECRET_PREFIX: &str = "enc:v1:";
const EVIDENCE_LOCK_KEY: i64 = 7_337_741_004;

type Tx<'a> = Transaction<'a, Any>;

/// Boundary for the instance secrets-at-rest service. Implementations must use
/// the Go-compatible AES-256-GCM envelope with the given associated data.
/// `seal` returns `enc:v1:<base64(nonce || ciphertext || tag)>`.
pub trait NotificationConfigCodec: Send + Sync {
    fn seal(&self, aad: &str, plaintext_json: &str) -> Result<String, DbError>;
    fn open(&self, aad: &str, ciphertext: &str) -> Result<String, DbError>;
}

static CONFIG_CODEC: OnceLock<Box<dyn NotificationConfigCodec>> = OnceLock::new();

/// Install the instance codec at startup. A second install is rejected so a
/// concurrent caller cannot swap keys independently of the rest of the store.
pub fn install_notification_config_codec(
    codec: Box<dyn NotificationConfigCodec>,
) -> Result<(), DbError> {
    CONFIG_CODEC
        .set(codec)
        .map_err(|_| DbError::Validation("notification config codec already installed".into()))
}

fn config_codec() -> Result<&'static dyn NotificationConfigCodec, DbError> {
    CONFIG_CODEC.get().map(Box::as_ref).ok_or_else(|| {
        DbError::Validation("secrets at rest: notification config codec not initialized".into())
    })
}

fn seal_config(value: &Value) -> Result<String, DbError> {
    if let Some(object) = value.as_object() {
        if object.contains_key(SEALED_JSON_KEY) {
            return Err(DbError::Validation(format!(
                "{CONFIG_AAD}: key {SEALED_JSON_KEY:?} is reserved"
            )));
        }
        if object.is_empty() {
            return Ok("{}".into());
        }
    }
    if value.is_null() {
        return Ok("null".into());
    }
    let encoded = config_codec()?.seal(CONFIG_AAD, &value.to_string())?;
    if !encoded.starts_with(SECRET_PREFIX) {
        return Err(DbError::Validation(
            "notification config codec returned an invalid envelope".into(),
        ));
    }
    Ok(serde_json::json!({ SEALED_JSON_KEY: encoded }).to_string())
}

fn open_config(raw: &str) -> Result<Value, DbError> {
    let value = decode_json(raw)?;
    if let Some(encoded) = value
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get(SEALED_JSON_KEY))
        .and_then(Value::as_str)
        .filter(|s| s.starts_with(SECRET_PREFIX))
    {
        return decode_json(&config_codec()?.open(CONFIG_AAD, encoded)?);
    }
    // Historical plaintext rows pass through, like Go's openSecret.
    Ok(value)
}

fn decode_json(raw: &str) -> Result<Value, DbError> {
    serde_json::from_str(raw)
        .map_err(|e| DbError::Validation(format!("invalid stored notification JSON: {e}")))
}

#[derive(Clone, Copy)]
struct Backend {
    pg: bool,
}

impl Backend {
    async fn detect(pool: &DbPool) -> Result<Self, DbError> {
        Ok(Self {
            pg: detect_engine(pool).await? == "postgres",
        })
    }

    fn json(self, bind: &str) -> String {
        if self.pg {
            format!("CAST({bind} AS JSONB)")
        } else {
            bind.into()
        }
    }

    fn now(self) -> &'static str {
        if self.pg {
            "now()"
        } else {
            "strftime('%Y-%m-%d %H:%M:%f','now')"
        }
    }

    fn add_micros(self, bind: &str) -> String {
        if self.pg {
            format!("now() + ({bind} * INTERVAL '1 microsecond')")
        } else {
            format!("strftime('%Y-%m-%d %H:%M:%f','now',printf('%+.6f seconds',CAST({bind} AS REAL)/1000000))")
        }
    }

    async fn evidence_lock(self, tx: &mut Tx<'_>) -> Result<(), DbError> {
        if self.pg {
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(EVIDENCE_LOCK_KEY)
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }

    async fn sqlite_write_lock(self, tx: &mut Tx<'_>, no_op_update: &str) -> Result<(), DbError> {
        if !self.pg {
            // Start SQLite's write transaction before the first read, avoiding
            // a deferred read transaction upgrading a stale snapshot to write.
            sqlx::query(no_op_update).execute(&mut **tx).await?;
        }
        Ok(())
    }
}

fn placeholders(start: usize, count: usize) -> String {
    (start..start + count)
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn micros(span: TimeDelta) -> Result<i64, DbError> {
    span.num_microseconds()
        .ok_or_else(|| DbError::Validation("notification duration out of range".into()))
}

fn timestamp(row: &AnyRow, field: &str) -> Result<DateTime<Utc>, DbError> {
    parse_db_ts(&row.try_get::<String, _>(field)?)
}

fn channel_not_found() -> DbError {
    DbError::NotFound(ERR_NOTIFICATION_CHANNEL_NOT_FOUND.into())
}

const CHANNEL_COLS: &str = "id AS channel_id, name AS channel_name, kind AS channel_kind, mode,
    CAST(CASE WHEN enabled THEN 1 ELSE 0 END AS BIGINT) AS enabled, CAST(config AS TEXT) AS config, CAST(filter AS TEXT) AS filter,
    CAST(rate_per_min AS BIGINT) AS rate_per_min, CAST(created_at AS TEXT) AS created_at,
    CAST(updated_at AS TEXT) AS updated_at";

fn decode_channel(row: &AnyRow) -> Result<NotificationChannel, DbError> {
    Ok(NotificationChannel {
        id: row.try_get("channel_id")?,
        name: row.try_get("channel_name")?,
        kind: row.try_get("channel_kind")?,
        mode: row.try_get("mode")?,
        enabled: Some(row.try_get::<i64, _>("enabled")? != 0),
        config: Some(open_config(&row.try_get::<String, _>("config")?)?),
        filter: Some(decode_json(&row.try_get::<String, _>("filter")?)?),
        rate_per_min: row.try_get("rate_per_min")?,
        ..Default::default()
    })
}

fn decode_standalone_channel(row: &AnyRow) -> Result<NotificationChannel, DbError> {
    let mut channel = decode_channel(row)?;
    channel.created_at = timestamp(row, "created_at")?;
    channel.updated_at = timestamp(row, "updated_at")?;
    Ok(channel)
}

/// Enabled channels first, followed by a stable ID order within each group.
pub async fn list_notification_channels(
    pool: &DbPool,
) -> Result<Vec<NotificationChannel>, DbError> {
    let rows = sqlx::query(&format!(
        "SELECT {CHANNEL_COLS} FROM notification_channels ORDER BY enabled DESC,id"
    ))
    .fetch_all(pool)
    .await?;
    rows.iter().map(decode_standalone_channel).collect()
}

pub async fn notification_channel_by_id(
    pool: &DbPool,
    id: i64,
) -> Result<NotificationChannel, DbError> {
    let row = sqlx::query(&format!(
        "SELECT {CHANNEL_COLS} FROM notification_channels WHERE id=$1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(channel_not_found)?;
    decode_standalone_channel(&row)
}

/// Save a complete channel (the server merges partial form updates before this call).
/// Like Go, defaults are written back to the struct; zero rate means unlimited.
pub async fn save_notification_channel(
    pool: &DbPool,
    channel: &mut NotificationChannel,
) -> Result<i64, DbError> {
    if channel.mode.is_empty() {
        channel.mode = NOTIFY_MODE_REALTIME.into();
    }
    if channel.rate_per_min < 0 {
        return Err(DbError::Validation(
            "rate limit must not be negative".into(),
        ));
    }
    let config = channel.config.get_or_insert_with(|| serde_json::json!({}));
    let filter = channel.filter.get_or_insert_with(|| serde_json::json!({}));
    let config = seal_config(config)?;
    let filter = filter.to_string();
    let db = Backend::detect(pool).await?;
    if channel.id == 0 {
        return Ok(sqlx::query_scalar(&format!(
            "INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
            VALUES ($1,$2,$3,{},$5,{},$7) RETURNING id",
            db.json("$4"),
            db.json("$6")
        ))
        .bind(&channel.name)
        .bind(&channel.kind)
        .bind(channel.is_enabled())
        .bind(config)
        .bind(&channel.mode)
        .bind(filter)
        .bind(channel.rate_per_min)
        .fetch_one(pool)
        .await?);
    }
    let result = sqlx::query(&format!(
        "UPDATE notification_channels SET name=$2, kind=$3, enabled=$4,
        config={}, mode=$6, filter={}, rate_per_min=$8 WHERE id=$1",
        db.json("$5"),
        db.json("$7")
    ))
    .bind(channel.id)
    .bind(&channel.name)
    .bind(&channel.kind)
    .bind(channel.is_enabled())
    .bind(config)
    .bind(&channel.mode)
    .bind(filter)
    .bind(channel.rate_per_min)
    .execute(pool)
    .await?;
    if result.rows_affected() == 0 {
        return Err(channel_not_found());
    }
    Ok(channel.id)
}

/// Disabling a channel atomically skips pending and leased deliveries.
pub async fn set_notification_channel_enabled(
    pool: &DbPool,
    id: i64,
    enabled: bool,
) -> Result<(), DbError> {
    let db = Backend::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    db.evidence_lock(&mut tx).await?;
    let result = sqlx::query("UPDATE notification_channels SET enabled=$2 WHERE id=$1")
        .bind(id)
        .bind(enabled)
        .execute(&mut *tx)
        .await?;
    if result.rows_affected() == 0 {
        return Err(channel_not_found());
    }
    if !enabled {
        sqlx::query("UPDATE notification_deliveries SET state=$2,last_error='channel disabled' WHERE channel_id=$1 AND state IN ($3,$4)")
            .bind(id).bind(NOTIFY_STATE_SKIPPED).bind(NOTIFY_STATE_PENDING).bind(NOTIFY_STATE_SENDING)
            .execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn delete_notification_channel(pool: &DbPool, id: i64) -> Result<(), DbError> {
    let result = sqlx::query("DELETE FROM notification_channels WHERE id=$1")
        .bind(id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(channel_not_found());
    }
    Ok(())
}

/// Best-effort blind insert. The caller supplies its engine (from `detect_engine`
/// before opening the transaction) so this path never reads any tables.
pub async fn record_notification_event_tx(
    tx: &mut Tx<'_>,
    engine: &str,
    kind: &str,
    finding_id: i64,
    snap: &Snapshot,
) -> bool {
    let db = Backend {
        pg: engine == "postgres",
    };
    let Ok(raw) = serde_json::to_string(snap).inspect_err(|error| {
        tracing::error!(finding_id, %error, "failed to serialize notification event");
    }) else {
        return false;
    };
    let mut savepoint = match tx.begin().await {
        Ok(sp) => sp,
        Err(error) => {
            tracing::error!(finding_id, %error, "failed to create notification savepoint");
            return false;
        }
    };
    let sql = format!(
        "INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,{})",
        db.json("$3")
    );
    if let Err(error) = sqlx::query(&sql)
        .bind(kind)
        .bind(finding_id)
        .bind(raw)
        .execute(&mut *savepoint)
        .await
    {
        tracing::error!(finding_id, %error, "failed to write notification event; finding record unaffected");
        if let Err(error) = savepoint.rollback().await {
            tracing::error!(finding_id, %error, "failed to roll back notification savepoint");
        }
        return false;
    }
    let _ = savepoint.commit().await;
    true
}

pub async fn add_notification_event(
    pool: &DbPool,
    kind: &str,
    finding_id: i64,
    snap: &Snapshot,
) -> Result<i64, DbError> {
    let db = Backend::detect(pool).await?;
    let raw = serde_json::to_string(snap).map_err(|e| {
        DbError::Validation(format!(
            "failed to serialize notification event snapshot: {e}"
        ))
    })?;
    Ok(sqlx::query_scalar(&format!(
        "INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,{}) RETURNING id",
        db.json("$3")
    ))
    .bind(kind)
    .bind(finding_id)
    .bind(raw)
    .fetch_one(pool)
    .await?)
}

// Decode fields independently: Go's json.Unmarshal leaves successfully decoded
// fields populated even when another field has the wrong JSON type.
fn json_field<T: serde::de::DeserializeOwned + Default>(value: &Value, field: &str) -> T {
    value
        .get(field)
        .and_then(|v| T::deserialize(v).ok())
        .unwrap_or_default()
}

fn json_list<T: serde::de::DeserializeOwned + Default>(value: &Value, field: &str) -> Vec<T> {
    value
        .get(field)
        .and_then(Value::as_array)
        .map(|array| {
            array
                .iter()
                .map(|v| T::deserialize(v).unwrap_or_default())
                .collect()
        })
        .unwrap_or_default()
}

struct ChannelFilter {
    min_severity: String,
    task_ids: Vec<i64>,
    asset_ids: Vec<i64>,
    include: Vec<String>,
    exclude: Vec<String>,
    on_status_change: bool,
}

impl ChannelFilter {
    fn parse(raw: &str) -> Self {
        let v = serde_json::from_str(raw).unwrap_or(Value::Null);
        Self {
            min_severity: json_field(&v, "min_severity"),
            task_ids: json_list(&v, "task_ids"),
            asset_ids: json_list(&v, "asset_ids"),
            include: json_list(&v, "vulnclass_include"),
            exclude: json_list(&v, "vulnclass_exclude"),
            on_status_change: json_field(&v, "on_status_change"),
        }
    }

    fn matches(&self, kind: &str, snapshot: &Value) -> bool {
        fn rank(severity: &str) -> u8 {
            match severity {
                "low" => 1,
                "medium" => 2,
                "high" => 3,
                "critical" => 4,
                _ => 0,
            }
        }
        let class = json_field::<String>(snapshot, "vulnclass").to_lowercase();
        let matches_keyword = |keyword: &String| {
            let keyword = keyword.trim().to_lowercase();
            !keyword.is_empty() && class.contains(&keyword)
        };
        (kind != EVENT_FINDING_STATUS_CHANGED || self.on_status_change)
            && rank(&json_field::<String>(snapshot, "severity")) >= rank(&self.min_severity)
            && (self.task_ids.is_empty()
                || self.task_ids.contains(&json_field(snapshot, "task_id")))
            && (self.asset_ids.is_empty()
                || json_list::<i64>(snapshot, "asset_ids")
                    .iter()
                    .any(|id| self.asset_ids.contains(id)))
            && !self.exclude.iter().any(matches_keyword)
            && (self.include.is_empty() || self.include.iter().any(matches_keyword))
    }
}

/// Fan out enabled-channel matches; mark even unmatched events as processed.
pub async fn fan_out_pending_events(pool: &DbPool, limit: i64) -> Result<(i64, i64), DbError> {
    let db = Backend::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    db.sqlite_write_lock(
        &mut tx,
        "UPDATE notification_events SET fanned_out=fanned_out WHERE false",
    )
    .await?;
    let channels = sqlx::query("SELECT id,CAST(config AS TEXT) AS config, CAST(filter AS TEXT) AS filter FROM notification_channels WHERE enabled ORDER BY id")
        .fetch_all(&mut *tx).await?;
    let channels = channels
        .iter()
        .map(|row| {
            // Preserve the same failure if a channel's sealed config cannot be opened.
            open_config(&row.try_get::<String, _>("config")?)?;
            Ok((
                row.try_get::<i64, _>("id")?,
                ChannelFilter::parse(&row.try_get::<String, _>("filter")?),
            ))
        })
        .collect::<Result<Vec<_>, DbError>>()?;
    let lock = if db.pg { " FOR UPDATE SKIP LOCKED" } else { "" };
    let rows = sqlx::query(&format!("SELECT id,kind,CAST(snapshot AS TEXT) AS snapshot FROM notification_events WHERE NOT fanned_out ORDER BY id LIMIT $1{lock}"))
        .bind(if limit > 0 { limit } else { 200 }).fetch_all(&mut *tx).await?;
    let mut deliveries = 0;
    for event in &rows {
        let id: i64 = event.try_get("id")?;
        let kind: String = event.try_get("kind")?;
        let snapshot =
            serde_json::from_str(&event.try_get::<String, _>("snapshot")?).unwrap_or(Value::Null);
        for (channel_id, filter) in &channels {
            if filter.matches(&kind, &snapshot) {
                sqlx::query(
                    "INSERT INTO notification_deliveries(event_id,channel_id) VALUES($1,$2)",
                )
                .bind(id)
                .bind(channel_id)
                .execute(&mut *tx)
                .await?;
                deliveries += 1;
            }
        }
        sqlx::query("UPDATE notification_events SET fanned_out=true WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok((rows.len() as i64, deliveries))
}

/// Resolve assets in input order, skipping duplicates and unknown/unnamed rows.
pub async fn notification_asset_names(pool: &DbPool, ids: &[i64]) -> Result<Vec<String>, DbError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!("SELECT id,type,COALESCE(domain,'') AS domain,COALESCE(ip,'') AS ip,
        COALESCE(url,'') AS url,COALESCE(app_name,'') AS app_name,COALESCE(bundle_id,'') AS bundle_id
        FROM assets WHERE id IN ({})", placeholders(1, ids.len()));
    let query = ids.iter().fold(sqlx::query(&sql), |q, id| q.bind(id));
    let mut labels = HashMap::new();
    for row in query.fetch_all(pool).await? {
        let id = row.try_get::<i64, _>("id")?;
        let typ = row.try_get::<String, _>("type")?;
        let domain = row.try_get::<String, _>("domain")?;
        let ip = row.try_get::<String, _>("ip")?;
        let url = row.try_get::<String, _>("url")?;
        let app_name = row.try_get::<String, _>("app_name")?;
        let bundle_id = row.try_get::<String, _>("bundle_id")?;
        let label = match typ.as_str() {
            "root_domain" | "subdomain" => domain,
            "ip" => ip,
            "app" => first_nonblank([app_name, bundle_id]),
            "service" | "endpoint" => first_nonblank([url, domain, ip]),
            _ => first_nonblank([domain, ip, url, app_name]),
        };
        if !label.is_empty() {
            labels.insert(id, label);
        }
    }
    Ok(ids.iter().filter_map(|id| labels.remove(id)).collect())
}

fn first_nonblank<const N: usize>(values: [String; N]) -> String {
    values
        .into_iter()
        .find(|value| !value.trim().is_empty())
        .unwrap_or_default()
}

const JOINED_DELIVERY: &str = "SELECT d.id,d.event_id,d.channel_id,d.state,
    CAST(d.attempts AS BIGINT) AS attempts, CAST(d.next_attempt_at AS TEXT) AS next_attempt_at,
    COALESCE(d.last_error,'') AS last_error,d.batch_id,CAST(d.created_at AS TEXT) AS created_at,
    CAST(d.sent_at AS TEXT) AS sent_at,e.kind AS event_kind,e.finding_id,
    CAST(e.snapshot AS TEXT) AS snapshot,c.name AS channel_name,c.kind AS channel_kind,c.mode,
    CAST(CASE WHEN c.enabled THEN 1 ELSE 0 END AS BIGINT) AS enabled,
    CAST(c.config AS TEXT) AS config,CAST(c.filter AS TEXT) AS filter,
    CAST(c.rate_per_min AS BIGINT) AS rate_per_min
    FROM notification_deliveries d JOIN notification_events e ON e.id=d.event_id
    JOIN notification_channels c ON c.id=d.channel_id";

fn decode_delivery(row: &AnyRow) -> Result<NotificationDelivery, DbError> {
    let channel = decode_channel(row)?;
    Ok(NotificationDelivery {
        id: row.try_get("id")?,
        event_id: row.try_get("event_id")?,
        channel_id: channel.id,
        state: row.try_get("state")?,
        attempts: row.try_get("attempts")?,
        next_attempt_at: timestamp(row, "next_attempt_at")?,
        last_error: row.try_get("last_error")?,
        batch_id: row.try_get("batch_id")?,
        created_at: timestamp(row, "created_at")?,
        sent_at: row
            .try_get::<Option<String>, _>("sent_at")?
            .as_deref()
            .map(parse_db_ts)
            .transpose()?,
        snapshot: Some(decode_json(&row.try_get::<String, _>("snapshot")?)?),
        channel_name: channel.name.clone(),
        channel_kind: channel.kind.clone(),
        channel: Some(channel),
        finding_id: row.try_get("finding_id")?,
        event_kind: row.try_get("event_kind")?,
    })
}

/// Claim due realtime deliveries for one enabled realtime channel. The
/// transaction commits before the caller attempts any delivery I/O.
pub async fn claim_realtime_deliveries(
    pool: &DbPool,
    channel_id: i64,
    limit: i64,
    lease: TimeDelta,
) -> Result<Vec<NotificationDelivery>, DbError> {
    claim_deliveries(pool, channel_id, limit, lease, false).await
}

/// Digest age is the age of the oldest pending/sending item; not the retry time.
pub async fn digest_batch_due(
    pool: &DbPool,
    channel_id: i64,
    min_age: TimeDelta,
) -> Result<bool, DbError> {
    let db = Backend::detect(pool).await?;
    let sql = format!(
        "SELECT CAST(CASE WHEN EXISTS (
        SELECT 1 FROM notification_deliveries d JOIN notification_channels c ON c.id=d.channel_id
        WHERE d.channel_id=$1 AND d.state IN ($2,$3) AND c.enabled
        GROUP BY d.channel_id HAVING MIN(d.created_at) <= {}
    ) THEN 1 ELSE 0 END AS BIGINT)",
        db.add_micros("$4")
    );
    let due: i64 = sqlx::query_scalar(&sql)
        .bind(channel_id)
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_SENDING)
        .bind(micros(-TimeDelta::seconds(min_age.num_seconds()))?)
        .fetch_one(pool)
        .await?;
    Ok(due != 0)
}

/// Claim a bounded batch of due deliveries, retaining any prior batch IDs.
pub async fn claim_digest_batch(
    pool: &DbPool,
    channel_id: i64,
    limit: i64,
    lease: TimeDelta,
) -> Result<Vec<NotificationDelivery>, DbError> {
    claim_deliveries(
        pool,
        channel_id,
        limit.min(MAX_DIGEST_BATCH_SIZE),
        lease,
        true,
    )
    .await
}

async fn claim_deliveries(
    pool: &DbPool,
    channel_id: i64,
    limit: i64,
    lease: TimeDelta,
    digest: bool,
) -> Result<Vec<NotificationDelivery>, DbError> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let lease_micros = micros(lease)?;
    let db = Backend::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    db.sqlite_write_lock(
        &mut tx,
        "UPDATE notification_deliveries SET attempts=attempts WHERE false",
    )
    .await?;
    let mode = if digest { "" } else { " AND c.mode=$5" };
    let order = if digest {
        "dd.id"
    } else {
        "dd.next_attempt_at,dd.id"
    };
    let lock = if db.pg {
        " FOR UPDATE OF dd SKIP LOCKED"
    } else {
        ""
    };
    let sql = format!("SELECT dd.id FROM notification_deliveries dd JOIN notification_channels c ON c.id=dd.channel_id
        WHERE dd.channel_id=$1 AND dd.state IN ($2,$3) AND dd.next_attempt_at <= {} AND c.enabled{mode}
        ORDER BY {order} LIMIT $4{lock}", db.now());
    let query = sqlx::query_scalar::<_, i64>(&sql)
        .bind(channel_id)
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_SENDING)
        .bind(limit);
    let query = if digest {
        query
    } else {
        query.bind(NOTIFY_MODE_REALTIME)
    };
    let ids = query.fetch_all(&mut *tx).await?;
    if ids.is_empty() {
        tx.commit().await?;
        return Ok(Vec::new());
    }
    // No attempts gate here: like Go, enforcing MAX_NOTIFY_ATTEMPTS belongs to
    // the dispatcher, not claim SQL. Expired sending rows are always eligible.
    let sql = format!(
        "UPDATE notification_deliveries SET state=$1,attempts=attempts+1,
        next_attempt_at={} WHERE id IN ({})",
        db.add_micros("$2"),
        placeholders(3, ids.len())
    );
    let query = sqlx::query(&sql)
        .bind(NOTIFY_STATE_SENDING)
        .bind(lease_micros);
    ids.iter()
        .fold(query, |q, id| q.bind(id))
        .execute(&mut *tx)
        .await?;
    if digest {
        // Digest candidates are ordered by ascending id.
        let sql = format!(
            "UPDATE notification_deliveries SET batch_id=COALESCE(batch_id,$1) WHERE id IN ({})",
            placeholders(2, ids.len())
        );
        ids.iter()
            .fold(sqlx::query(&sql).bind(ids[0]), |q, id| q.bind(id))
            .execute(&mut *tx)
            .await?;
    }
    let sql = format!(
        "{JOINED_DELIVERY} WHERE d.id IN ({}) ORDER BY d.id",
        placeholders(1, ids.len())
    );
    let rows = ids
        .iter()
        .fold(sqlx::query(&sql), |q, id| q.bind(id))
        .fetch_all(&mut *tx)
        .await?;
    let deliveries = rows
        .iter()
        .map(decode_delivery)
        .collect::<Result<Vec<_>, _>>()?;
    tx.commit().await?;
    Ok(deliveries)
}

pub async fn mark_deliveries_sent(pool: &DbPool, ids: &[i64]) -> Result<(), DbError> {
    if ids.is_empty() {
        return Ok(());
    }
    let db = Backend::detect(pool).await?;
    let sql = format!(
        "UPDATE notification_deliveries SET state=$1,sent_at={},last_error='' WHERE id IN ({})",
        db.now(),
        placeholders(2, ids.len())
    );
    ids.iter()
        .fold(sqlx::query(&sql).bind(NOTIFY_STATE_SENT), |q, id| {
            q.bind(id)
        })
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn reschedule_deliveries(
    pool: &DbPool,
    ids: &[i64],
    delay: TimeDelta,
    error: &str,
) -> Result<(), DbError> {
    if ids.is_empty() {
        return Ok(());
    }
    let db = Backend::detect(pool).await?;
    let sql = format!("UPDATE notification_deliveries SET state=$1,next_attempt_at={},last_error=$3 WHERE id IN ({})", db.add_micros("$2"), placeholders(4,ids.len()));
    let query = sqlx::query(&sql)
        .bind(NOTIFY_STATE_PENDING)
        .bind(micros(delay)?)
        .bind(truncate_notify_error(error));
    ids.iter()
        .fold(query, |q, id| q.bind(id))
        .execute(pool)
        .await?;
    Ok(())
}

/// Release unsent digest overflow immediately without consuming an attempt.
pub async fn defer_deliveries(pool: &DbPool, ids: &[i64], reason: &str) -> Result<(), DbError> {
    if ids.is_empty() {
        return Ok(());
    }
    let db = Backend::detect(pool).await?;
    let sql = format!(
        "UPDATE notification_deliveries SET state=$1,
         attempts=CASE WHEN attempts>0 THEN attempts-1 ELSE 0 END,
         next_attempt_at={},last_error=$2 WHERE id IN ({})",
        db.now(),
        placeholders(3, ids.len())
    );
    let query = sqlx::query(&sql)
        .bind(NOTIFY_STATE_PENDING)
        .bind(truncate_notify_error(reason));
    ids.iter()
        .fold(query, |q, id| q.bind(id))
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn fail_deliveries(pool: &DbPool, ids: &[i64], error: &str) -> Result<(), DbError> {
    if ids.is_empty() {
        return Ok(());
    }
    let sql = format!(
        "UPDATE notification_deliveries SET state=$1,last_error=$2 WHERE id IN ({})",
        placeholders(3, ids.len())
    );
    let query = sqlx::query(&sql)
        .bind(NOTIFY_STATE_FAILED)
        .bind(truncate_notify_error(error));
    ids.iter()
        .fold(query, |q, id| q.bind(id))
        .execute(pool)
        .await?;
    Ok(())
}

/// A manual resend is allowed only from failed/skipped; it resets attempts.
pub async fn retry_notification_delivery(pool: &DbPool, id: i64) -> Result<(), DbError> {
    let db = Backend::detect(pool).await?;
    let sql = format!("UPDATE notification_deliveries SET state=$2,attempts=0,next_attempt_at={},last_error='' WHERE id=$1 AND state IN ($3,$4)", db.now());
    let result = sqlx::query(&sql)
        .bind(id)
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_FAILED)
        .bind(NOTIFY_STATE_SKIPPED)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "delivery {id} does not exist or its current state does not allow resending"
        )));
    }
    Ok(())
}

/// Newest-first history and total count before pagination.
pub async fn list_notification_deliveries(
    pool: &DbPool,
    filter: &NotificationDeliveryFilter,
    page: i64,
    page_size: i64,
) -> Result<(Vec<NotificationDelivery>, i64), DbError> {
    // Empty/zero filters are unrestricted. Both queries use identical predicates.
    let conditions =
        "WHERE ($1 <= 0 OR d.channel_id=$1) AND ($2='' OR d.state=$2) AND ($3='' OR e.kind=$3)";
    let count = format!("SELECT count(*) FROM notification_deliveries d JOIN notification_events e ON e.id=d.event_id {conditions}");
    let total = sqlx::query_scalar(&count)
        .bind(filter.channel_id)
        .bind(&filter.state)
        .bind(&filter.event_kind)
        .fetch_one(pool)
        .await?;
    let page_size = if (1..=200).contains(&page_size) {
        page_size
    } else {
        50
    };
    let offset = (page.max(1) - 1).saturating_mul(page_size);
    let sql = format!("{JOINED_DELIVERY} {conditions} ORDER BY d.id DESC LIMIT $4 OFFSET $5");
    let rows = sqlx::query(&sql)
        .bind(filter.channel_id)
        .bind(&filter.state)
        .bind(&filter.event_kind)
        .bind(page_size)
        .bind(offset)
        .fetch_all(pool)
        .await?;
    Ok((
        rows.iter().map(decode_delivery).collect::<Result<_, _>>()?,
        total,
    ))
}

fn truncate_notify_error(message: &str) -> std::borrow::Cow<'_, str> {
    if message.len() <= 500 {
        return message.into();
    }
    let mut cut = 500;
    while !message.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &message[..cut]).into()
}

pub async fn notification_stats_snapshot(pool: &DbPool) -> Result<NotificationStats, DbError> {
    let db = Backend::detect(pool).await?;
    let (day, age) = if db.pg {
        (
            "date_trunc('day',now())",
            "CAST(EXTRACT(EPOCH FROM (now()-min(created_at)))*1000 AS BIGINT)",
        )
    } else {
        (
            "datetime('now','start of day')",
            "CAST(ROUND((julianday('now')-julianday(min(created_at)))*86400000) AS BIGINT)",
        )
    };
    let sql = format!(
        "SELECT (SELECT count(*) FROM notification_channels),
        (SELECT count(*) FROM notification_channels WHERE enabled),
        (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
        (SELECT count(*) FROM notification_deliveries WHERE state=$3),
        (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at>={day}),
        COALESCE((SELECT {age} FROM notification_deliveries WHERE state=$1),0)"
    );
    let row = sqlx::query(&sql)
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_SENDING)
        .bind(NOTIFY_STATE_FAILED)
        .bind(NOTIFY_STATE_SENT)
        .fetch_one(pool)
        .await?;
    Ok(NotificationStats {
        channels: row.try_get(0)?,
        channels_on: row.try_get(1)?,
        pending: row.try_get(2)?,
        failed: row.try_get(3)?,
        sent_today: row.try_get(4)?,
        backlog_age_ms: row.try_get(5)?,
    })
}

/// Transaction-level status update used by retest completion and other callers.
/// The result is (previous status, found, changed, event recorded).
pub async fn set_finding_status_tx(
    tx: &mut Tx<'_>,
    engine: &str,
    id: i64,
    status: &str,
) -> Result<(String, bool, bool, bool), DbError> {
    let (result, _) = update_finding_status(
        tx,
        Backend {
            pg: engine == "postgres",
        },
        id,
        status,
    )
    .await?;
    Ok((result.from, result.found, result.changed, result.notified))
}

async fn update_finding_status(
    tx: &mut Tx<'_>,
    db: Backend,
    id: i64,
    status: &str,
) -> Result<(FindingStatusBatchResult, i64), DbError> {
    let lock = if db.pg { " FOR UPDATE" } else { "" };
    let row = sqlx::query(&format!(
        "SELECT vulnclass,name,severity,summary,COALESCE(task_id,0) AS task_id,
        CAST(asset_ids AS TEXT) AS asset_ids,status,node_id FROM findings WHERE id=$1{lock}"
    ))
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    let mut result = FindingStatusBatchResult {
        id,
        from: String::new(),
        found: row.is_some(),
        changed: false,
        notified: false,
    };
    let Some(row) = row else {
        return Ok((result, 0));
    };
    result.from = row.try_get("status")?;
    if result.from == status {
        return Ok((result, 0));
    }
    sqlx::query("UPDATE findings SET status=$2 WHERE id=$1")
        .bind(id)
        .bind(status)
        .execute(&mut **tx)
        .await?;
    if let Some(node_id) = row.try_get::<Option<i64>, _>("node_id")? {
        let payload = if db.pg {
            "jsonb_set(payload, '{status}', to_jsonb(CAST($1 AS TEXT)))"
        } else {
            "json_set(payload, '$.status', $1)"
        };
        sqlx::query(&format!(
            "UPDATE exploration_nodes SET payload={payload} WHERE id=$2"
        ))
        .bind(status)
        .bind(node_id)
        .execute(&mut **tx)
        .await?;
        if finding_status_invalidates_goal(status) {
            reopen_goals(tx, db, node_id).await?;
        }
    }
    let asset_ids = row.try_get::<String, _>("asset_ids")?;
    let snapshot = Snapshot {
        kind: EVENT_FINDING_STATUS_CHANGED.into(),
        finding_id: id,
        task_id: row.try_get("task_id")?,
        vulnclass: row.try_get("vulnclass")?,
        name: row.try_get("name")?,
        severity: row.try_get("severity")?,
        summary: row.try_get("summary")?,
        asset_ids: serde_json::from_str(&asset_ids).unwrap_or_default(),
        from_status: result.from.clone(),
        to_status: status.into(),
    };
    result.changed = true;
    result.notified = record_notification_event_tx(
        tx,
        if db.pg { "postgres" } else { "sqlite" },
        EVENT_FINDING_STATUS_CHANGED,
        id,
        &snapshot,
    )
    .await;
    Ok((result, snapshot.task_id))
}

async fn reopen_goals(tx: &mut Tx<'_>, db: Backend, node_id: i64) -> Result<(), DbError> {
    let attr = |key| {
        if db.pg {
            format!("src.payload->>'{key}'")
        } else {
            format!("json_extract(src.payload,'$.{key}')")
        }
    };
    let sql = format!("UPDATE exploration_nodes AS g SET state='open',blocked_reason=NULL,content_version=content_version+1
        WHERE g.kind=$3 AND g.state='met' AND EXISTS (
            SELECT 1 FROM exploration_edges e WHERE e.src_id=$1 AND e.rel=$2 AND e.dst_id=g.id
        ) AND NOT EXISTS (
            SELECT 1 FROM exploration_edges pe JOIN exploration_nodes src ON src.id=pe.src_id
            WHERE pe.dst_id=g.id AND pe.rel=$2 AND src.id<>$1 AND (
                (src.kind=$4 AND EXISTS (SELECT 1 FROM findings f WHERE f.node_id=src.id
                    AND lower(trim(f.status)) NOT IN ($6,$7,$8)))
                OR (src.kind=$5 AND lower(trim(COALESCE({},'')))='observed'
                    AND lower(trim(COALESCE({},'')))<>'target_response'
                    AND lower(trim(COALESCE({},'')))<>'unverified')
            )
        )", attr("confidence"),attr("source"),attr("provenance"));
    use artex_core::foundation::{KIND_FACT, KIND_FINDING, KIND_GOAL, REL_PROVES};
    let query = sqlx::query(&sql)
        .bind(node_id)
        .bind(REL_PROVES)
        .bind(KIND_GOAL)
        .bind(KIND_FINDING)
        .bind(KIND_FACT);
    GOAL_INVALIDATING_FINDING_STATUSES
        .into_iter()
        .fold(query, |q, s| q.bind(s))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Atomically change the status, mirror it onto its node, synchronize lessons
/// and best-effort record an event. Missing rows and no-ops do not emit events.
pub async fn set_finding_status_with_notify(
    pool: &DbPool,
    id: i64,
    status: &str,
) -> Result<(String, bool, bool), DbError> {
    let mut results = change_finding_statuses(pool, &[id], status).await?;
    let result = results
        .pop()
        .ok_or_else(|| DbError::Validation("single status change produced no result".into()))?;
    Ok((result.from, result.found, result.notified))
}

/// All changes and lesson updates commit together. Duplicated input IDs retain
/// their individual (changed, then no-op) outcomes in input order.
pub async fn set_finding_statuses_with_notify(
    pool: &DbPool,
    ids: &[i64],
    status: &str,
) -> Result<Vec<FindingStatusBatchResult>, DbError> {
    change_finding_statuses(pool, ids, status).await
}

async fn change_finding_statuses(
    pool: &DbPool,
    ids: &[i64],
    status: &str,
) -> Result<Vec<FindingStatusBatchResult>, DbError> {
    let db = Backend::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    db.evidence_lock(&mut tx).await?;
    if !ids.is_empty() {
        db.sqlite_write_lock(&mut tx, "UPDATE findings SET status=status WHERE false")
            .await?;
    }
    let mut results = Vec::with_capacity(ids.len());
    let mut task_ids = Vec::new();
    let mut seen = HashSet::new();
    for &id in ids {
        let (result, task_id) = update_finding_status(&mut tx, db, id, status).await?;
        if result.changed && task_id != 0 && seen.insert(task_id) {
            task_ids.push(task_id);
        }
        results.push(result);
    }
    for task_id in task_ids {
        sync_task_lessons(&mut tx, db, task_id).await?;
    }
    tx.commit().await?;
    Ok(results)
}

// Local, transaction-only bridge to Go lessons.go. Keep the scope, support and
// withdrawal behavior identical until the lessons cluster exposes a shared API.
async fn sync_task_lessons(tx: &mut Tx<'_>, db: Backend, task_id: i64) -> Result<(), DbError> {
    let category: i64 = sqlx::query_scalar(
        "SELECT COALESCE(category_id,0) FROM tasks WHERE id=$1 AND deleted_at IS NULL",
    )
    .bind(task_id)
    .fetch_one(&mut **tx)
    .await?;
    let companies: Vec<i64> = sqlx::query_scalar(
        "SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company'
        AND company_id IS NOT NULL AND approved_by_operator=true ORDER BY id",
    )
    .bind(task_id)
    .fetch_all(&mut **tx)
    .await?;
    let write = companies.len() <= 1;
    let scope = (
        category,
        if let [only] = companies.as_slice() {
            *only
        } else {
            0
        },
    );
    let rows = sqlx::query("SELECT f.id,f.vulnclass,f.name,f.summary,f.severity,f.status,
        COALESCE(r.id,0) AS retest_id,COALESCE(r.verdict,'') AS verdict FROM findings f
        LEFT JOIN finding_retests r ON r.id=(SELECT latest.id FROM finding_retests latest
            WHERE latest.finding_id=f.id AND latest.status='completed' AND latest.verdict<>'' ORDER BY latest.id DESC LIMIT 1)
        WHERE f.task_id=$1 ORDER BY f.id").bind(task_id).fetch_all(&mut **tx).await?;
    for row in rows {
        let finding_id: i64 = row.try_get("id")?;
        let retest: i64 = row.try_get("retest_id")?;
        let verdict: String = row.try_get("verdict")?;
        let status: String = row.try_get("status")?;
        let severity: String = row.try_get("severity")?;
        let name: String = row.try_get("name")?;
        let cue = first_nonblank([
            lesson_text(&row.try_get::<String, _>("vulnclass")?, 160),
            lesson_text(&name, 160),
            "finding".into(),
        ]);
        let label = first_nonblank([
            lesson_text(&row.try_get::<String, _>("summary")?, 320),
            lesson_text(&name, 320),
            "a confirmed issue".into(),
        ]);
        let detail = format!("finding #{finding_id} status={status} severity={severity}");
        match status.as_str() {
            "confirmed" | "resolved" | "fixed" => {
                if write {
                    add_lesson(
                        tx,
                        db,
                        scope,
                        &cue,
                        "positive",
                        &format!("Confirmed {cue}: {label}"),
                        ("finding", finding_id, &detail),
                    )
                    .await?;
                    let (kind, action) = match verdict.as_str() {
                        "reproduced" => {
                            ("positive", format!("Reproduced {cue} on retest: {label}"))
                        }
                        "fixed" | "inconclusive" => (
                            "caution",
                            format!("Recheck before reporting {cue}: a prior retest was {verdict}"),
                        ),
                        _ => ("", String::new()),
                    };
                    if retest > 0 && !action.is_empty() {
                        add_lesson(
                            tx,
                            db,
                            scope,
                            &cue,
                            kind,
                            &action,
                            ("retest", retest, &format!("verdict={verdict}")),
                        )
                        .await?;
                    }
                }
                retract_lessons(tx, db, finding_id, "negative", "", false).await?;
            }
            "false_positive" | "duplicate" | "ignored" | "risk_accepted" => {
                let prefix = "Do not re-report without new mechanics: ";
                let suffix = format!(" (prior {status})");
                let label = lesson_text(&label, 320 - prefix.len() - suffix.len());
                let action = format!("{prefix}{label}{suffix}");
                retract_lessons(tx, db, finding_id, "negative", &action, false).await?;
                if write {
                    add_lesson(
                        tx,
                        db,
                        scope,
                        &cue,
                        "negative",
                        &action,
                        ("finding", finding_id, &detail),
                    )
                    .await?;
                }
                retract_lessons(tx, db, finding_id, "positive", "", false).await?;
                retract_lessons(tx, db, finding_id, "positive", "", true).await?;
                retract_lessons(tx, db, finding_id, "caution", "", true).await?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn lesson_text(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| if c.is_ascii_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max)
        .collect()
}

async fn add_lesson(
    tx: &mut Tx<'_>,
    db: Backend,
    scope: (i64, i64),
    cue: &str,
    kind: &str,
    action: &str,
    source: (&str, i64, &str),
) -> Result<(), DbError> {
    use sha2::{Digest, Sha256};
    let (category, company) = scope;
    let (source_kind, source_id, detail) = source;
    let action = lesson_text(action, 320);
    if cue.is_empty() || action.is_empty() || source_id == 0 {
        return Ok(());
    }
    let raw = format!(
        "{kind}|{category}|{company}|{}|{}",
        cue.to_lowercase(),
        action.to_lowercase()
    );
    let key = format!("{:x}", Sha256::digest(raw));
    let id: i64 = sqlx::query_scalar(&format!("INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id,company_id)
        VALUES($1,$2,$3,$4,NULLIF($5,0),NULLIF($6,0)) ON CONFLICT(dedupe_key) DO UPDATE SET updated_at={},
        status=CASE WHEN rsi_lessons.status='retired' AND NOT EXISTS (SELECT 1 FROM rsi_lesson_evidence e
            WHERE e.lesson_id=rsi_lessons.id AND e.withdrawn_at IS NULL) THEN 'candidate' ELSE rsi_lessons.status END
        RETURNING id",db.now())).bind(key).bind(kind).bind(cue).bind(action).bind(category).bind(company)
        .fetch_one(&mut **tx).await?;
    sqlx::query("INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES($1,$2,$3,$4)
        ON CONFLICT(lesson_id,source_kind,source_id) WHERE withdrawn_at IS NULL DO UPDATE SET detail=excluded.detail")
        .bind(id).bind(source_kind).bind(source_id).bind(lesson_text(detail,200)).execute(&mut **tx).await?;
    Ok(())
}

async fn retract_lessons(
    tx: &mut Tx<'_>,
    db: Backend,
    finding_id: i64,
    kind: &str,
    keep_action: &str,
    retests: bool,
) -> Result<(), DbError> {
    let source_filter = if retests {
        "source_kind='retest' AND source_id IN (SELECT id FROM finding_retests WHERE finding_id=$2)"
    } else {
        "source_kind='finding' AND source_id=$2"
    };
    let ids: Vec<i64> = sqlx::query_scalar(&format!("UPDATE rsi_lesson_evidence SET withdrawn_at={}
        WHERE withdrawn_at IS NULL AND {source_filter} AND lesson_id IN (SELECT id FROM rsi_lessons WHERE kind=$1
        AND ($3='' OR lower(action)<>lower($3))) RETURNING lesson_id", db.now())).bind(kind).bind(finding_id).bind(keep_action)
        .fetch_all(&mut **tx).await?;
    for id in ids {
        sqlx::query(&format!("UPDATE rsi_lessons SET status='retired',updated_at={} WHERE id=$1 AND status<>'retired'
            AND NOT EXISTS (SELECT 1 FROM rsi_lesson_evidence WHERE lesson_id=$1 AND withdrawn_at IS NULL)",db.now()))
            .bind(id).execute(&mut **tx).await?;
    }
    Ok(())
}

#[derive(Serialize)]
struct OutboxPayloadRef<'a> {
    #[serde(flatten)]
    activity: &'a Activity,
    #[serde(skip_serializing_if = "str::is_empty")]
    detail: &'a str,
}

#[derive(Deserialize)]
struct OutboxPayload {
    #[serde(flatten)]
    activity: Activity,
    #[serde(default)]
    detail: String,
}

fn marshal_activity(activity: &Activity) -> Result<String, serde_json::Error> {
    serde_json::to_string(&OutboxPayloadRef {
        activity,
        detail: &activity.detail,
    })
}

fn unmarshal_activity(raw: &str) -> Result<Activity, serde_json::Error> {
    let OutboxPayload {
        mut activity,
        detail,
    } = serde_json::from_str(raw)?;
    activity.detail = detail;
    Ok(activity)
}

pub async fn enqueue_activity(
    pool: &DbPool,
    exploration_id: i64,
    activity: &Activity,
    cause: &str,
) -> Result<(), DbError> {
    let db = Backend::detect(pool).await?;
    let raw = marshal_activity(activity)
        .map_err(|e| DbError::Validation(format!("invalid activity payload: {e}")))?;
    sqlx::query(&format!(
        "INSERT INTO activity_outbox(exploration_id,payload,last_error) VALUES($1,{},$3)",
        db.json("$2")
    ))
    .bind(exploration_id)
    .bind(raw)
    .bind(cause)
    .execute(pool)
    .await?;
    Ok(())
}

/// The number already committed is retained when a flush stops on a store error.
#[derive(Debug, thiserror::Error)]
#[error("activity outbox flush stopped after storing {stored}: {source}")]
pub struct ActivityOutboxFlushError {
    pub stored: i64,
    #[source]
    pub source: DbError,
}

/// Replay in ID order. Committing the append and deletion together prevents a
/// restart replaying an already-committed activity. A failed append increments
/// attempts (dropping at five); malformed payloads are discarded immediately.
/// Like Go, the owning exploration must serialize its own flush calls.
pub async fn flush_activity_outbox(
    pool: &DbPool,
    exploration_id: i64,
) -> Result<i64, ActivityOutboxFlushError> {
    let mut stored = 0;
    flush_activity_outbox_inner(pool, exploration_id, &mut stored)
        .await
        .map_err(|source| ActivityOutboxFlushError { stored, source })?;
    Ok(stored)
}

async fn flush_activity_outbox_inner(
    pool: &DbPool,
    exploration_id: i64,
    stored: &mut i64,
) -> Result<(), DbError> {
    let db = Backend::detect(pool).await?;
    let rows = sqlx::query(
        "SELECT id,CAST(payload AS TEXT) AS payload,CAST(attempts AS BIGINT) AS attempts
        FROM activity_outbox WHERE exploration_id=$1 ORDER BY id",
    )
    .bind(exploration_id)
    .fetch_all(pool)
    .await?;
    for row in rows {
        let id: i64 = row.try_get("id")?;
        let payload: String = row.try_get("payload")?;
        let attempts: i64 = row.try_get("attempts")?;
        let delete = "DELETE FROM activity_outbox WHERE id=$1";
        let Ok(activity) = unmarshal_activity(&payload) else {
            sqlx::query(delete).bind(id).execute(pool).await?;
            continue;
        };
        let mut conn = pool.acquire().await?;
        let mut tx = conn.begin().await?;
        if let Err(error) = append_outbox_activity(&mut tx, db, exploration_id, &activity).await {
            let _ = tx.rollback().await;
            drop(conn);
            let next = attempts + 1;
            if next >= ACTIVITY_OUTBOX_MAX_ATTEMPTS {
                tracing::error!(outbox_id=id,exploration_id,attempts=next,%error,"activity outbox entry dropped");
                sqlx::query(delete).bind(id).execute(pool).await?;
            } else {
                sqlx::query("UPDATE activity_outbox SET attempts=$2,last_error=$3 WHERE id=$1")
                    .bind(id)
                    .bind(next)
                    .bind(error.to_string())
                    .execute(pool)
                    .await?;
            }
            continue;
        }
        sqlx::query(delete).bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        *stored += 1;
    }
    Ok(())
}

async fn append_outbox_activity(
    tx: &mut Tx<'_>,
    db: Backend,
    exploration_id: i64,
    a: &Activity,
) -> Result<(), DbError> {
    let metadata = a
        .metadata
        .as_ref()
        .map_or_else(|| "{}".into(), Value::to_string);
    let sql = format!("INSERT INTO activity(exploration_id,node_id,worker,kind,tool,tool_use_id,is_error,summary,detail,metadata,
        input_tokens,output_tokens,cache_read_tokens,cache_write_tokens,main_seg)
        VALUES($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),{},$11,$12,$13,$14,$15)", db.json("$10"));
    sqlx::query(&sql)
        .bind(exploration_id)
        .bind(a.node_id)
        .bind(a.worker.replace('\0', ""))
        .bind(a.kind.replace('\0', ""))
        .bind(a.tool.replace('\0', ""))
        .bind(a.tool_use_id.replace('\0', ""))
        .bind(a.is_error)
        .bind(a.summary.replace('\0', ""))
        .bind(a.detail.replace('\0', ""))
        .bind(metadata)
        .bind(a.input_tokens)
        .bind(a.output_tokens)
        .bind(a.cache_read_tokens)
        .bind(a.cache_write_tokens)
        .bind(a.main_seg)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::{ensure_database, open_postgres, open_sqlite};
    use serde_json::json;

    const LEASE: TimeDelta = TimeDelta::seconds(60);

    async fn fixtures(pool: &DbPool, pg: bool) {
        let (pk, ts, json) = if pg {
            ("BIGSERIAL PRIMARY KEY", "TIMESTAMPTZ", "JSONB")
        } else {
            ("INTEGER PRIMARY KEY AUTOINCREMENT", "TEXT", "TEXT")
        };
        let sql = format!("CREATE TABLE notification_channels (id {pk}, name TEXT NOT NULL,
            kind TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT true, config {json} NOT NULL DEFAULT '{{}}',
            mode TEXT NOT NULL DEFAULT 'realtime', filter {json} NOT NULL DEFAULT '{{}}', rate_per_min INTEGER NOT NULL DEFAULT 20,
            created_at {ts} NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at {ts} NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE notification_events (id {pk}, kind TEXT NOT NULL CHECK(kind <> 'reject'), finding_id BIGINT NOT NULL,
            snapshot {json} NOT NULL, fanned_out BOOLEAN NOT NULL DEFAULT false, created_at {ts} NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE notification_deliveries (id {pk}, event_id BIGINT NOT NULL REFERENCES notification_events(id) ON DELETE CASCADE,
            channel_id BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE, state TEXT NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at {ts} NOT NULL DEFAULT CURRENT_TIMESTAMP, last_error TEXT NOT NULL DEFAULT '',
            batch_id BIGINT, created_at {ts} NOT NULL DEFAULT CURRENT_TIMESTAMP, sent_at {ts});
        CREATE TABLE assets (id {pk},type TEXT NOT NULL,domain TEXT,ip TEXT,url TEXT,app_name TEXT,bundle_id TEXT);
        CREATE TABLE explorations (id {pk});
        CREATE TABLE activity_outbox (id {pk},exploration_id BIGINT NOT NULL,payload {json} NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,last_error TEXT NOT NULL DEFAULT '');
        CREATE TABLE activity (id {pk},exploration_id BIGINT NOT NULL REFERENCES explorations(id),node_id BIGINT,
            worker TEXT,kind TEXT,tool TEXT,tool_use_id TEXT,is_error BOOLEAN NOT NULL,summary TEXT CHECK(summary <> 'stuck'),
            detail TEXT,metadata {json},input_tokens INTEGER,output_tokens INTEGER,cache_read_tokens INTEGER,cache_write_tokens INTEGER,main_seg INTEGER);
        CREATE TABLE exploration_nodes (id {pk},kind TEXT,state TEXT,blocked_reason TEXT,content_version INTEGER NOT NULL DEFAULT 1,payload {json} NOT NULL DEFAULT '{{}}');
        CREATE TABLE exploration_edges (src_id BIGINT,dst_id BIGINT,rel TEXT);
        CREATE TABLE findings (id {pk},vulnclass TEXT NOT NULL DEFAULT '',name TEXT NOT NULL DEFAULT '',severity TEXT NOT NULL DEFAULT '',
            summary TEXT NOT NULL DEFAULT '',task_id BIGINT,asset_ids {json} NOT NULL DEFAULT '[]',status TEXT NOT NULL DEFAULT 'pending',node_id BIGINT);
        CREATE TABLE tasks (id {pk},category_id BIGINT,deleted_at {ts});
        CREATE TABLE task_scope (id {pk},task_id BIGINT,kind TEXT,company_id BIGINT,approved_by_operator BOOLEAN);
        CREATE TABLE finding_retests (id {pk},finding_id BIGINT,status TEXT,verdict TEXT);
        CREATE TABLE rsi_lessons (id {pk},dedupe_key TEXT UNIQUE,kind TEXT,cue TEXT,action TEXT,category_id BIGINT,company_id BIGINT,
            status TEXT NOT NULL DEFAULT 'candidate',updated_at {ts});
        CREATE TABLE rsi_lesson_evidence (id {pk},lesson_id BIGINT,source_kind TEXT,source_id BIGINT,detail TEXT,withdrawn_at {ts});
        CREATE UNIQUE INDEX active_evidence ON rsi_lesson_evidence(lesson_id,source_kind,source_id) WHERE withdrawn_at IS NULL;");
        sqlx::raw_sql(&sql).execute(pool).await.unwrap();
    }

    async fn sqlite() -> DbPool {
        let path = std::env::temp_dir().join(format!(
            "artex-notifications-{}.sqlite",
            uuid::Uuid::new_v4().simple()
        ));
        let pool = open_sqlite(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        fixtures(&pool, false).await;
        pool
    }

    async fn channel(pool: &DbPool, mode: &str, filter: Value) -> i64 {
        save_notification_channel(
            pool,
            &mut NotificationChannel {
                name: mode.into(),
                kind: "email".into(),
                mode: mode.into(),
                filter: Some(filter),
                ..Default::default()
            },
        )
        .await
        .unwrap()
    }

    async fn event(pool: &DbPool, kind: &str, severity: &str) -> i64 {
        add_notification_event(
            pool,
            kind,
            9_007_199_254_740_993,
            &Snapshot {
                kind: "old_snapshot_kind".into(),
                severity: severity.into(),
                task_id: 7,
                asset_ids: Some(vec![10, 20]),
                vulnclass: "Browser issue alpha".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap()
    }

    async fn count(pool: &DbPool, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
    }

    async fn assets_case(pool: &DbPool) {
        sqlx::raw_sql(
            "INSERT INTO assets(id,type,domain,ip,url,app_name,bundle_id) VALUES
            (1,'root_domain','example.test',NULL,NULL,NULL,NULL),
            (2,'endpoint','fallback.test',NULL,'https://endpoint.test',NULL,NULL),
            (3,'app',NULL,NULL,NULL,'   ','org.app'),(4,'ip',NULL,'192.0.2.5',NULL,NULL,NULL),
            (5,'app',NULL,NULL,NULL,NULL,NULL)",
        )
        .execute(pool)
        .await
        .unwrap();
        assert_eq!(
            notification_asset_names(pool, &[3, 5, 2, 1, 4, 2, 99])
                .await
                .unwrap(),
            [
                "org.app",
                "https://endpoint.test",
                "example.test",
                "192.0.2.5"
            ]
        );
    }

    async fn channel_case(pool: &DbPool) {
        let id = channel(
            pool,
            "",
            json!({"min_severity":"medium","on_status_change":true}),
        )
        .await;
        let mut saved = notification_channel_by_id(pool, id).await.unwrap();
        assert_eq!(
            (saved.mode.as_str(), saved.rate_per_min, saved.is_enabled()),
            ("realtime", 0, true)
        );
        assert_eq!(saved.config, Some(json!({})));
        assert_eq!(
            saved.filter,
            Some(json!({"min_severity":"medium","on_status_change":true}))
        );
        saved.rate_per_min = -1;
        assert!(matches!(
            save_notification_channel(pool, &mut saved).await,
            Err(DbError::Validation(_))
        ));
        saved.rate_per_min = 42;
        saved.name = "renamed".into();
        saved.enabled = Some(false);
        save_notification_channel(pool, &mut saved).await.unwrap();
        let updated = notification_channel_by_id(pool, id).await.unwrap();
        assert_eq!(
            (
                updated.name.as_str(),
                updated.rate_per_min,
                updated.is_enabled()
            ),
            ("renamed", 42, false)
        );
        let other = channel(pool, "realtime", json!({})).await;
        assert_eq!(
            list_notification_channels(pool)
                .await
                .unwrap()
                .iter()
                .map(|ch| ch.id)
                .collect::<Vec<_>>(),
            [other, id]
        );
        let ev = event(pool, EVENT_FINDING_CREATED, "high").await;
        assert_eq!(fan_out_pending_events(pool, 0).await.unwrap(), (1, 1));
        let deliveries = count(pool, "SELECT count(*) FROM notification_deliveries").await;
        assert_eq!(deliveries, 1);
        delete_notification_channel(pool, other).await.unwrap();
        assert_eq!(
            count(pool, "SELECT count(*) FROM notification_deliveries").await,
            0
        );
        assert_eq!(
            count(
                pool,
                &format!("SELECT count(*) FROM notification_events WHERE id={ev}")
            )
            .await,
            1
        );
        assert!(matches!(
            delete_notification_channel(pool, other).await,
            Err(DbError::NotFound(_))
        ));
        assert!(matches!(
            notification_channel_by_id(pool, other).await,
            Err(DbError::NotFound(_))
        ));
        delete_notification_channel(pool, id).await.unwrap();
    }

    async fn event_case(pool: &DbPool, engine: &str) {
        let mut conn = pool.acquire().await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        assert!(
            !record_notification_event_tx(&mut tx, engine, "reject", 99, &Snapshot::default())
                .await
        );
        assert!(
            record_notification_event_tx(
                &mut tx,
                engine,
                EVENT_FINDING_CREATED,
                99,
                &Snapshot::default()
            )
            .await
        );
        tx.commit().await.unwrap();
        assert_eq!(
            count(
                pool,
                "SELECT count(*) FROM notification_events WHERE finding_id=99"
            )
            .await,
            1
        );
        assert_eq!(fan_out_pending_events(pool, 200).await.unwrap().1, 0);
        let strict = channel(
            pool,
            "realtime",
            json!({"min_severity":"high","task_ids":[7],"asset_ids":[20],
            "vulnclass_include":[" BROWSER "],"vulnclass_exclude":["beta"]}),
        )
        .await;
        let status = channel(
            pool,
            "digest",
            json!({"on_status_change":true,"min_severity":"high"}),
        )
        .await;
        let high = event(pool, EVENT_FINDING_CREATED, "high").await;
        let changed = event(pool, EVENT_FINDING_STATUS_CHANGED, "high").await;
        event(pool, EVENT_FINDING_CREATED, "low").await;
        assert_eq!(fan_out_pending_events(pool, 0).await.unwrap(), (3, 3));
        assert_eq!(fan_out_pending_events(pool, 0).await.unwrap(), (0, 0));
        let (rows, total) = list_notification_deliveries(
            pool,
            &NotificationDeliveryFilter {
                channel_id: strict,
                ..Default::default()
            },
            1,
            1,
        )
        .await
        .unwrap();
        assert_eq!((total, rows[0].event_id), (1, high));
        assert_eq!(
            serde_json::to_value(&rows[0]).unwrap()["finding_id"],
            "9007199254740993"
        );
        let filter = NotificationDeliveryFilter {
            channel_id: status,
            state: NOTIFY_STATE_PENDING.into(),
            event_kind: EVENT_FINDING_STATUS_CHANGED.into(),
        };
        let (rows, total) = list_notification_deliveries(pool, &filter, 1, 0)
            .await
            .unwrap();
        assert_eq!((total, rows[0].event_id), (1, changed));
        assert!(list_notification_deliveries(pool, &filter, 2, 1)
            .await
            .unwrap()
            .0
            .is_empty());
        delete_notification_channel(pool, strict).await.unwrap();
        delete_notification_channel(pool, status).await.unwrap();
    }

    async fn realtime_case(pool: &DbPool) {
        let real = channel(pool, "realtime", json!({})).await;
        let digest = channel(pool, "digest", json!({})).await;
        for _ in 0..3 {
            event(pool, EVENT_FINDING_CREATED, "high").await;
        }
        assert_eq!(fan_out_pending_events(pool, 0).await.unwrap(), (3, 6));
        assert!(claim_realtime_deliveries(pool, digest, 10, LEASE)
            .await
            .unwrap()
            .is_empty());
        assert!(claim_realtime_deliveries(pool, real, 0, LEASE)
            .await
            .unwrap()
            .is_empty());
        let claimed = claim_realtime_deliveries(pool, real, 1, LEASE)
            .await
            .unwrap();
        let id = claimed[0].id;
        assert_eq!(
            (claimed[0].state.as_str(), claimed[0].attempts),
            (NOTIFY_STATE_SENDING, 1)
        );
        assert_eq!(claimed[0].batch_id, None);
        assert_eq!(claimed[0].sent_at, None);
        let rest = claim_realtime_deliveries(pool, real, 10, LEASE)
            .await
            .unwrap();
        assert_eq!(rest.len(), 2);
        assert!(rest.iter().all(|row| row.id != id));
        assert!(claim_realtime_deliveries(pool, real, 10, LEASE)
            .await
            .unwrap()
            .is_empty());
        sqlx::query(
            "UPDATE notification_deliveries SET next_attempt_at='2000-01-01 00:00:00' WHERE id=$1",
        )
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
        let reclaimed = claim_realtime_deliveries(pool, real, 1, LEASE)
            .await
            .unwrap();
        assert_eq!((reclaimed[0].id, reclaimed[0].attempts), (id, 2));
        reschedule_deliveries(pool, &[id], LEASE, &"é".repeat(300))
            .await
            .unwrap();
        assert!(claim_realtime_deliveries(pool, real, 10, LEASE)
            .await
            .unwrap()
            .is_empty());
        let filter = NotificationDeliveryFilter {
            channel_id: real,
            state: NOTIFY_STATE_PENDING.into(),
            ..Default::default()
        };
        let (pending, total) = list_notification_deliveries(pool, &filter, 1, 50)
            .await
            .unwrap();
        assert_eq!(
            (total, pending[0].attempts, pending[0].last_error.len()),
            (1, 2, 503)
        );
        assert!(pending[0].last_error.ends_with('…'));
        fail_deliveries(pool, &[id], "unreachable").await.unwrap();
        assert_eq!(notification_stats_snapshot(pool).await.unwrap().failed, 1);
        retry_notification_delivery(pool, id).await.unwrap();
        assert!(retry_notification_delivery(pool, id).await.is_err());
        let retried = claim_realtime_deliveries(pool, real, 1, LEASE)
            .await
            .unwrap();
        assert_eq!(
            (retried[0].attempts, retried[0].last_error.as_str()),
            (1, "")
        );
        mark_deliveries_sent(pool, &[id]).await.unwrap();
        assert_eq!(
            notification_stats_snapshot(pool).await.unwrap().sent_today,
            1
        );
        set_notification_channel_enabled(pool, real, false)
            .await
            .unwrap();
        assert!(claim_realtime_deliveries(pool, real, 10, LEASE)
            .await
            .unwrap()
            .is_empty());
        set_notification_channel_enabled(pool, real, true)
            .await
            .unwrap();
        let filter = NotificationDeliveryFilter {
            channel_id: real,
            state: NOTIFY_STATE_SKIPPED.into(),
            ..Default::default()
        };
        assert_eq!(
            list_notification_deliveries(pool, &filter, 1, 50)
                .await
                .unwrap()
                .1,
            2
        );
        retry_notification_delivery(pool, rest[0].id).await.unwrap();
        assert_eq!(
            claim_realtime_deliveries(pool, real, 10, LEASE)
                .await
                .unwrap()
                .len(),
            1
        );
        delete_notification_channel(pool, real).await.unwrap();
        delete_notification_channel(pool, digest).await.unwrap();
    }

    async fn digest_case(pool: &DbPool) {
        let id = channel(pool, "digest", json!({})).await;
        assert!(!digest_batch_due(pool, id, TimeDelta::zero()).await.unwrap());
        for _ in 0..4 {
            event(pool, EVENT_FINDING_CREATED, "high").await;
        }
        fan_out_pending_events(pool, 200).await.unwrap();
        assert!(!digest_batch_due(pool, id, LEASE).await.unwrap());
        sqlx::query("UPDATE notification_deliveries SET created_at='2000-01-01 00:00:00' WHERE id=(SELECT min(id) FROM notification_deliveries)").execute(pool).await.unwrap();
        let stats = notification_stats_snapshot(pool).await.unwrap();
        assert_eq!(
            (
                stats.channels,
                stats.channels_on,
                stats.pending,
                stats.failed,
                stats.sent_today
            ),
            (1, 1, 4, 0, 0)
        );
        assert!(stats.backlog_age_ms > 60_000);
        assert!(digest_batch_due(pool, id, LEASE).await.unwrap());
        let first = claim_digest_batch(pool, id, 2, LEASE).await.unwrap();
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(|d| d.batch_id == Some(first[0].id)));
        defer_deliveries(pool, &[first[1].id], "digest overflow")
            .await
            .unwrap();
        let second = claim_digest_batch(pool, id, MAX_DIGEST_BATCH_SIZE + 1, LEASE)
            .await
            .unwrap();
        assert_eq!(second.len(), 3);
        assert_eq!(
            (second[0].id, second[0].batch_id, second[0].attempts),
            (first[1].id, Some(first[0].id), 1)
        );
        assert!(second[1..].iter().all(|d| d.batch_id == Some(second[0].id)));
        mark_deliveries_sent(
            pool,
            &[first[0].id, second[0].id, second[1].id, second[2].id],
        )
        .await
        .unwrap();
        assert!(!digest_batch_due(pool, id, TimeDelta::zero()).await.unwrap());
        delete_notification_channel(pool, id).await.unwrap();
    }

    async fn status_case(pool: &DbPool) {
        sqlx::raw_sql("INSERT INTO tasks(id) VALUES(1);
            INSERT INTO exploration_nodes(id,kind,state,blocked_reason,payload) VALUES
              (1,'finding','active',NULL,'{}'),(2,'goal','met','old','{}'),(3,'goal','met',NULL,'{}'),
              (4,'fact','active',NULL,'{\"confidence\":\"observed\",\"source\":\"other\"}');
            INSERT INTO exploration_edges VALUES(1,2,'proves'),(1,3,'proves'),(4,3,'proves');
            INSERT INTO findings(id,task_id,node_id,name,asset_ids) VALUES(1,1,1,'test','[17]'),(2,NULL,NULL,'other','[]');
            INSERT INTO finding_retests(id,finding_id,status,verdict) VALUES (1,1,'completed','reproduced')")
            .execute(pool).await.unwrap();
        assert_eq!(
            set_finding_status_with_notify(pool, 99, "confirmed")
                .await
                .unwrap(),
            (String::new(), false, false)
        );
        assert_eq!(
            set_finding_status_with_notify(pool, 1, "confirmed")
                .await
                .unwrap(),
            ("pending".into(), true, true)
        );
        assert_eq!(
            set_finding_status_with_notify(pool, 1, "confirmed")
                .await
                .unwrap(),
            ("confirmed".into(), true, false)
        );
        assert_eq!(
            count(
                pool,
                "SELECT count(*) FROM rsi_lessons WHERE kind='positive'"
            )
            .await,
            2
        );
        let results = set_finding_statuses_with_notify(pool, &[1, 99, 2, 1], "false_positive")
            .await
            .unwrap();
        assert_eq!(
            results
                .iter()
                .map(|r| (r.found, r.changed, r.notified))
                .collect::<Vec<_>>(),
            [
                (true, true, true),
                (false, false, false),
                (true, true, true),
                (true, false, false)
            ]
        );
        assert_eq!(count(pool,"SELECT count(*) FROM exploration_nodes WHERE id=2 AND state='open' AND blocked_reason IS NULL AND content_version=2").await,1);
        assert_eq!(
            count(
                pool,
                "SELECT count(*) FROM exploration_nodes WHERE id=3 AND state='met'"
            )
            .await,
            1
        );
        assert_eq!(
            count(
                pool,
                "SELECT count(*) FROM rsi_lessons WHERE kind='positive' AND status='retired'"
            )
            .await,
            2
        );
        let raw: String = sqlx::query_scalar("SELECT CAST(snapshot AS TEXT) FROM notification_events WHERE finding_id=1 ORDER BY id DESC LIMIT 1")
            .fetch_one(pool).await.unwrap();
        let snap: Snapshot = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            (
                snap.from_status.as_str(),
                snap.to_status.as_str(),
                snap.asset_ids
            ),
            ("confirmed", "false_positive", Some(vec![17]))
        );
        assert_eq!(
            count(
                pool,
                "SELECT count(*) FROM notification_events WHERE finding_id IN (1,2)"
            )
            .await,
            3
        );
        // The actual retest lifecycle is owned by findings; exercise its transaction-level entry point.
        let engine = detect_engine(pool).await.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        assert_eq!(
            set_finding_status_tx(&mut tx, engine, 1, "fixed")
                .await
                .unwrap(),
            ("false_positive".into(), true, true, true)
        );
        tx.commit().await.unwrap();
    }

    async fn outbox_case(pool: &DbPool) {
        let activity = Activity {
            worker: "worker".into(),
            kind: "tool_result".into(),
            summary: "kept".into(),
            detail: "full body".into(),
            is_error: true,
            metadata: Some(json!({"a":1})),
            input_tokens: Some(17),
            ..Default::default()
        };
        assert_eq!(
            unmarshal_activity(&marshal_activity(&activity).unwrap()).unwrap(),
            activity
        );
        assert!(serde_json::to_value(&activity)
            .unwrap()
            .get("detail")
            .is_none());
        sqlx::raw_sql("INSERT INTO explorations(id) VALUES(1); INSERT INTO activity_outbox(exploration_id,payload) VALUES(1,'[]')")
            .execute(pool).await.unwrap();
        let stuck = Activity {
            summary: "stuck".into(),
            ..Default::default()
        };
        enqueue_activity(pool, 1, &stuck, "first failed")
            .await
            .unwrap();
        enqueue_activity(pool, 1, &activity, "first failed")
            .await
            .unwrap();
        let missing = 9_000_000_000_001;
        enqueue_activity(pool, missing, &activity, "missing parent")
            .await
            .unwrap();
        assert_eq!(flush_activity_outbox(pool, 1).await.unwrap(), 1);
        assert_eq!(count(pool,"SELECT count(*) FROM activity WHERE detail='full body' AND input_tokens=17 AND is_error").await,1);
        for attempt in 1..=ACTIVITY_OUTBOX_MAX_ATTEMPTS {
            assert_eq!(flush_activity_outbox(pool, missing).await.unwrap(), 0);
            let pending = count(
                pool,
                "SELECT count(*) FROM activity_outbox WHERE exploration_id=9000000000001",
            )
            .await;
            assert_eq!(pending, i64::from(attempt < ACTIVITY_OUTBOX_MAX_ATTEMPTS));
            if pending != 0 {
                assert_eq!(count(pool,"SELECT CAST(attempts AS BIGINT) FROM activity_outbox WHERE exploration_id=9000000000001 AND last_error<>'missing parent'").await,attempt);
            }
        }
        for _ in 1..ACTIVITY_OUTBOX_MAX_ATTEMPTS {
            assert_eq!(flush_activity_outbox(pool, 1).await.unwrap(), 0);
        }
        assert_eq!(count(pool, "SELECT count(*) FROM activity_outbox").await, 0);
        assert_eq!(flush_activity_outbox(pool, 1).await.unwrap(), 0);
        assert_eq!(count(pool, "SELECT count(*) FROM activity").await, 1);
    }

    #[tokio::test]
    async fn asset_display_order() {
        assets_case(&sqlite().await).await;
    }
    #[tokio::test]
    async fn channel_crud_zero_rate_and_cascade() {
        channel_case(&sqlite().await).await;
    }
    #[tokio::test]
    async fn event_savepoint_filter_and_history() {
        event_case(&sqlite().await, "sqlite").await;
    }
    #[tokio::test]
    async fn realtime_lease_disable_ack_and_retry() {
        realtime_case(&sqlite().await).await;
    }
    #[tokio::test]
    async fn digest_due_limit_stable_batch_and_stats() {
        digest_case(&sqlite().await).await;
    }
    #[tokio::test]
    async fn finding_status_updates_events_and_lessons() {
        status_case(&sqlite().await).await;
    }
    #[tokio::test]
    async fn outbox_replays_detail_once_and_drops_bad_rows() {
        outbox_case(&sqlite().await).await;
    }

    #[tokio::test]
    async fn nonempty_config_fails_closed_without_codec() {
        let pool = sqlite().await;
        let mut channel = NotificationChannel {
            name: "test".into(),
            kind: "email".into(),
            config: Some(json!({"token":"test-value"})),
            ..Default::default()
        };
        assert!(matches!(
            save_notification_channel(&pool, &mut channel).await,
            Err(DbError::Validation(_))
        ));
        channel.config = Some(json!({"__artex_enc":"enc:v1:pretend"}));
        let error = save_notification_channel(&pool, &mut channel)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("reserved"));
        assert_eq!(
            count(&pool, "SELECT count(*) FROM notification_channels").await,
            0
        );
        assert!(open_config(r#"{"__artex_enc":"enc:v1:pretend"}"#).is_err());
        assert_eq!(
            open_config(r#"{"host":"legacy.test"}"#).unwrap(),
            json!({"host":"legacy.test"})
        );
    }

    #[tokio::test]
    async fn postgres_parity_and_skip_locked() {
        // Force this suite's own database even when the shared test DSN names
        // the foundation database. Never log the password or DSN on skips.
        let base = std::env::var("ARTEX_NOTIFY_PG_TEST_DSN")
            .or_else(|_| std::env::var("ARTEX_PG_TEST_DSN"))
            .unwrap_or_else(|_| "postgres://postgres:***@127.0.0.1:5433/artex_p1_notify".into());
        let (dsn, query) = base
            .split_once('?')
            .map_or((base.as_str(), ""), |(base, query)| (base, query));
        let Some((server, _)) = dsn.rsplit_once('/') else {
            eprintln!("PG-SKIP: invalid notification test DSN");
            return;
        };
        let suffix = if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        };
        let dsn = format!("{server}/artex_p1_notify{suffix}");
        let admin = format!("{server}/postgres{suffix}");
        let Ok(Ok(admin_pool)) =
            tokio::time::timeout(std::time::Duration::from_secs(3), open_postgres(&admin)).await
        else {
            eprintln!("PG-SKIP: notification test PostgreSQL unavailable");
            return;
        };
        admin_pool.close().await;
        ensure_database(&dsn).await.unwrap();
        let bootstrap = open_postgres(&dsn).await.unwrap();
        let schema = format!("notify_{}", uuid::Uuid::new_v4().simple());
        sqlx::raw_sql(&format!("CREATE SCHEMA {schema}"))
            .execute(&bootstrap)
            .await
            .unwrap();
        let search_path = format!("SET search_path TO {schema}");
        let pool = sqlx::any::AnyPoolOptions::new()
            .after_connect(move |conn, _| {
                let search_path = search_path.clone();
                Box::pin(async move {
                    sqlx::query(&search_path).execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&dsn)
            .await
            .unwrap();
        fixtures(&pool, true).await;
        channel_case(&pool).await;
        assets_case(&pool).await;
        event_case(&pool, "postgres").await;
        realtime_case(&pool).await;
        digest_case(&pool).await;
        status_case(&pool).await;
        outbox_case(&pool).await;
        fan_out_pending_events(&pool, 200).await.unwrap();
        let ch = channel(&pool, "realtime", json!({})).await;
        for _ in 0..2 {
            event(&pool, EVENT_FINDING_CREATED, "high").await;
        }
        fan_out_pending_events(&pool, 200).await.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        let locked: i64 = sqlx::query_scalar(
            "SELECT id FROM notification_deliveries ORDER BY id LIMIT 1 FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let claimed = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            claim_realtime_deliveries(&pool, ch, 10, LEASE),
        )
        .await
        .expect("skip-locked must not wait")
        .unwrap();
        assert_eq!(claimed.len(), 1);
        assert_ne!(claimed[0].id, locked);
        tx.rollback().await.unwrap();
        drop(conn);
        pool.close().await;
        // Only drop the randomly named schema created by this test.
        sqlx::raw_sql(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&bootstrap)
            .await
            .unwrap();
        bootstrap.close().await;
    }
}
