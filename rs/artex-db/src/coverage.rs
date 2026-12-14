//! Task coverage frontier and ledger persistence.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use artex_core::coverage::*;
use sqlx::any::AnyRow;
use sqlx::{Acquire, AnyConnection, Row};

use crate::foundation::{detect_engine, parse_db_ts, DbError, DbPool};

fn validation(err: impl std::fmt::Display) -> DbError {
    DbError::Validation(err.to_string())
}

fn json(value: &impl serde::Serialize) -> Result<String, DbError> {
    serde_json::to_string(value).map_err(validation)
}

/// Read the task's stored coverage configuration. Missing tasks default to goal mode.
pub async fn task_coverage_config(
    pool: &DbPool,
    task_id: i64,
) -> Result<TaskCoverageConfig, DbError> {
    let default = || (TASK_MODE_GOAL.into(), String::new(), Vec::new());
    if task_id <= 0 {
        return Ok(default());
    }
    let row = sqlx::query(
        "SELECT COALESCE(NULLIF(task_mode,''),'goal'), COALESCE(coverage_profile,''),
        COALESCE(CAST(coverage_risk_classes AS TEXT),'[]') FROM tasks WHERE id=$1",
    )
    .bind(task_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(default());
    };
    let raw: String = row.try_get(2)?;
    Ok((
        row.try_get(0)?,
        row.try_get(1)?,
        serde_json::from_str(&raw).unwrap_or_default(),
    ))
}

fn normalize_frontier_seed_inputs(
    surfaces: &[FrontierSurface],
    risk_areas: &[String],
) -> (Vec<FrontierSurface>, Vec<String>) {
    let mut valid: Vec<FrontierSurface> = Vec::new();
    let mut indices: HashMap<String, usize> = HashMap::new();
    for candidate in surfaces {
        let surface = normalize_coverage_field(&candidate.surface);
        if surface.is_empty() || surface.chars().count() > MAX_COVERAGE_SURFACE {
            continue;
        }
        let id = candidate.asset_id.max(0);
        if let Some(&index) = indices.get(&surface) {
            if valid[index].asset_id == 0 {
                valid[index].asset_id = id;
            }
        } else {
            indices.insert(surface.clone(), valid.len());
            valid.push(FrontierSurface {
                surface,
                asset_id: id,
            });
        }
    }
    let mut seen = HashSet::new();
    let risks = risk_areas
        .iter()
        .map(|r| normalize_risk_area(r))
        .filter(|r| {
            !r.is_empty() && r.chars().count() <= MAX_COVERAGE_RISK_AREA && seen.insert(r.clone())
        })
        .collect();
    (valid, risks)
}

async fn lock_task(tx: &mut AnyConnection, task_id: i64, pg: bool) -> Result<(), DbError> {
    // PostgreSQL locks only this task; on SQLite a no-op update takes the writer
    // lock before the cap is read (a read-first deferred transaction can race).
    let sql = if pg {
        "SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE"
    } else {
        "UPDATE tasks SET id=id WHERE id=$1"
    };
    sqlx::query(sql).bind(task_id).execute(tx).await?;
    Ok(())
}

const FRONTIER_COUNT: &str = "SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1";

async fn frontier_count(tx: &mut AnyConnection, task_id: i64) -> Result<i64, DbError> {
    Ok(sqlx::query(FRONTIER_COUNT)
        .bind(task_id)
        .fetch_one(tx)
        .await?
        .try_get(0)?)
}

/// Seed new cells (surface-major, risk-minor) without changing existing cells.
pub async fn seed_coverage_frontier(
    pool: &DbPool,
    task_id: i64,
    surfaces: &[FrontierSurface],
    risk_areas: &[String],
    actor: &str,
) -> Result<(i64, bool), DbError> {
    if task_id <= 0 || surfaces.is_empty() || risk_areas.is_empty() {
        return Ok((0, false));
    }
    let actor = normalize_coverage_actor(actor).map_err(validation)?;
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_task(&mut tx, task_id, pg).await?;
    let current = frontier_count(&mut tx, task_id).await?;
    let limit = MAX_FRONTIER_CELLS_PER_TASK - current;
    if limit <= 0 {
        tx.commit().await?;
        return Ok((0, true));
    }
    let (surfaces, risks) = normalize_frontier_seed_inputs(surfaces, risk_areas);
    if surfaces.is_empty() || risks.is_empty() {
        tx.commit().await?;
        return Ok((0, false));
    }
    // Any cannot bind PostgreSQL arrays. Send ordered JSON arrays as text and
    // unpack them in the engine; filtering existing keys happens BEFORE LIMIT.
    let inputs: Vec<_> = surfaces
        .iter()
        .map(|sf| (&sf.surface, sf.asset_id))
        .collect();
    let candidates = if pg {
        "SELECT sf.value->>0 AS surface, CAST(sf.value->>1 AS BIGINT) AS asset_id,
         ra.value AS risk_area, sf.ordinality AS s_ord, ra.ordinality AS r_ord
         FROM jsonb_array_elements(CAST($2 AS JSONB)) WITH ORDINALITY AS sf
         CROSS JOIN jsonb_array_elements_text(CAST($3 AS JSONB)) WITH ORDINALITY AS ra"
    } else {
        "SELECT json_extract(sf.value,'$[0]') AS surface, CAST(json_extract(sf.value,'$[1]') AS BIGINT) AS asset_id,
         ra.value AS risk_area, sf.key AS s_ord, ra.key AS r_ord
         FROM json_each($2) AS sf CROSS JOIN json_each($3) AS ra"
    };
    let sql = format!(
        "WITH candidates AS ({candidates}), new_candidates AS (
        SELECT c.surface,c.risk_area,c.asset_id FROM candidates c
        WHERE NOT EXISTS (SELECT 1 FROM coverage_frontier f WHERE f.task_id=$1
            AND f.surface=c.surface AND f.risk_area=c.risk_area AND f.actor=$4)
        ORDER BY c.s_ord,c.r_ord LIMIT $5)
        INSERT INTO coverage_frontier(task_id,surface,risk_area,actor,state,asset_id)
        SELECT $1,surface,risk_area,$4,'untested',NULLIF(asset_id,0) FROM new_candidates WHERE TRUE
        ON CONFLICT (task_id,surface,risk_area,actor) DO NOTHING"
    );
    let added = sqlx::query(&sql)
        .bind(task_id)
        .bind(json(&inputs)?)
        .bind(json(&risks)?)
        .bind(actor)
        .bind(limit)
        .execute(&mut *tx)
        .await?
        .rows_affected() as i64;
    tx.commit().await?;
    Ok((added, current + added >= MAX_FRONTIER_CELLS_PER_TASK))
}

async fn goal_classes(pool: &DbPool, task_id: i64) -> Result<Vec<String>, DbError> {
    // PostgreSQL JSONB and SQLite JSON text both support ->> on the workspace's
    // SQLite. CAST keeps scalar payloads at the text boundary as in PostgreSQL.
    let rows = sqlx::query("SELECT DISTINCT lower(trim(CAST(n.payload->>'vulnclass' AS TEXT)))
         FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
         WHERE t.id=$1 AND n.kind='goal' AND COALESCE(trim(CAST(n.payload->>'vulnclass' AS TEXT)),'')<>''
         ORDER BY 1").bind(task_id).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|row| row.try_get(0))
        .collect::<Result<_, _>>()?)
}

async fn effective_coverage_risk_areas(
    pool: &DbPool,
    task_id: i64,
) -> Result<Option<Vec<String>>, DbError> {
    let (mode, _, mut configured) = task_coverage_config(pool, task_id).await?;
    if mode != TASK_MODE_COVERAGE {
        return Ok(None);
    }
    configured.extend(goal_classes(pool, task_id).await?);
    let (_, _, risks) = normalize_task_mode_and_coverage(TASK_MODE_COVERAGE, "", &configured)
        .map_err(validation)?;
    Ok((!risks.is_empty()).then_some(risks))
}

async fn task_frontier_actors(pool: &DbPool, task_id: i64) -> Vec<String> {
    let users = sqlx::query(
        "SELECT DISTINCT trim(username) FROM task_credentials
        WHERE task_id=$1 AND trim(username)<>'' ORDER BY 1 LIMIT $2",
    )
    .bind(task_id)
    .bind(MAX_FRONTIER_ACTORS)
    .fetch_all(pool)
    .await
    .and_then(|rows| rows.iter().map(|row| row.try_get::<String, _>(0)).collect());
    let Ok(users): Result<Vec<_>, _> = users else {
        return vec![String::new()];
    };
    if users.is_empty() {
        return vec![String::new()];
    }
    let mut actors = vec!["anon".to_string()];
    let mut seen = HashSet::from(["anon".to_string()]);
    for user in users {
        if let Ok(actor) = normalize_coverage_actor(&user) {
            if !actor.is_empty() && seen.insert(actor.to_lowercase()) {
                actors.push(actor);
            }
        }
    }
    actors
}

async fn seed_frontier_matrix(
    pool: &DbPool,
    task_id: i64,
    surfaces: &[FrontierSurface],
    risk_areas: Vec<String>,
) -> Result<(i64, bool), DbError> {
    if surfaces.is_empty() || risk_areas.is_empty() {
        return Ok((0, false));
    }
    let (scoped, generic): (Vec<_>, Vec<_>) = risk_areas
        .into_iter()
        .partition(|r| is_actor_scoped_risk_area(r));
    let (mut added, mut capped) =
        seed_coverage_frontier(pool, task_id, surfaces, &generic, "").await?;
    if !scoped.is_empty() && !capped {
        for actor in task_frontier_actors(pool, task_id).await {
            let (n, full) =
                seed_coverage_frontier(pool, task_id, surfaces, &scoped, &actor).await?;
            added += n;
            capped = full;
            if capped {
                break;
            }
        }
    }
    Ok((added, capped))
}

// Scope predicate mirrored from Go db/task_scope.go. Only the target portion
// applies to frontier seeding; the separate tested/anchor CTE is not read.
const PG_TARGETS: &str = "SELECT DISTINCT a.id, COALESCE(a.url,a.domain,a.ip,a.app_name,a.root_domain,'') AS label
    FROM assets a JOIN task_scope ts ON ts.task_id=$1 AND (
        (ts.kind='company' AND a.company_id=ts.company_id)
        OR (ts.kind='root_domain' AND a.root_domain=ts.domain)
        OR (ts.kind='subdomain' AND a.domain=ts.domain)
        OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
        OR (ts.kind='icp' AND (lower(regexp_replace(COALESCE(a.icp,''),'[[:space:]]+','','g'))=ts.value
            OR lower(regexp_replace(COALESCE(a.app_icp,''),'[[:space:]]+','','g'))=ts.value))
    ) AND (ts.source<>'auto' OR EXISTS (SELECT 1 FROM task_scope d
        WHERE d.task_id=ts.task_id AND d.source<>'auto' AND (
            (d.kind IN ('root_domain','subdomain') AND ts.domain IS NOT NULL
                AND (ts.domain=d.domain OR right(ts.domain,length(d.domain)+1)='.'||d.domain))
            OR (d.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.net <<= d.net))))";

fn decode_surface(row: &AnyRow) -> Result<FrontierSurface, DbError> {
    Ok(FrontierSurface {
        asset_id: row.try_get("id")?,
        surface: row.try_get("label")?,
    })
}

async fn declared_surfaces(
    pool: &DbPool,
    task_id: i64,
    ids: Option<&[i64]>,
) -> Result<Vec<FrontierSurface>, DbError> {
    if detect_engine(pool).await? == "postgres" {
        let mut sql =
            format!("WITH target AS ({PG_TARGETS}) SELECT id,label FROM target WHERE label<>''");
        if ids.is_some() {
            sql.push_str(" AND id IN (SELECT CAST(value AS BIGINT) FROM jsonb_array_elements_text(CAST($2 AS JSONB)))");
        }
        sql.push_str(" ORDER BY id");
        let mut query = sqlx::query(&sql).bind(task_id);
        if let Some(ids) = ids {
            query = query.bind(json(&ids)?);
        }
        return query
            .fetch_all(pool)
            .await?
            .iter()
            .map(decode_surface)
            .collect();
    }
    sqlite_declared_surfaces(pool, task_id, ids).await
}

// SQLite has neither PostgreSQL's INET operators nor regexp_replace. Read the
// minimal scope/asset projection and apply the corresponding predicates here.
struct ScopeRow {
    source: String,
    kind: String,
    domain: String,
    net: Option<Network>,
    company_id: i64,
    value: String,
}

#[derive(Clone, Copy)]
struct Network {
    addr: IpAddr,
    prefix: u8,
}

impl Network {
    fn parse(s: &str) -> Option<Self> {
        let (literal, prefix) = s
            .split_once('/')
            .map_or((s, None), |(literal, prefix)| (literal, Some(prefix)));
        let addr: IpAddr = match literal.parse() {
            Ok(addr) => addr,
            Err(_) if prefix.is_some() => {
                // PostgreSQL accepts abbreviated IPv4 with an explicit mask.
                let mut octets = [0; 4];
                for (i, octet) in literal.split('.').enumerate() {
                    *octets.get_mut(i)? = octet.parse().ok()?;
                }
                Ipv4Addr::from(octets).into()
            }
            Err(_) => return None,
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(s) => s.parse().ok()?,
            None => max,
        };
        (prefix <= max).then_some(Self { addr, prefix })
    }

    fn contains(self, other: Self) -> bool {
        if self.prefix > other.prefix {
            return false;
        }
        match (self.addr, other.addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                self.prefix == 0 || ((u32::from(a) ^ u32::from(b)) >> (32 - self.prefix)) == 0
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                self.prefix == 0 || ((u128::from(a) ^ u128::from(b)) >> (128 - self.prefix)) == 0
            }
            _ => false,
        }
    }
}

fn under_declared_root(scope: &ScopeRow, root: &ScopeRow) -> bool {
    if root.source == "auto" {
        return false;
    }
    match root.kind.as_str() {
        "root_domain" | "subdomain" if !scope.domain.is_empty() && !root.domain.is_empty() => {
            scope.domain == root.domain
                || scope
                    .domain
                    .strip_suffix(&root.domain)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        }
        "ip" | "cidr" => root
            .net
            .zip(scope.net)
            .is_some_and(|(root, net)| root.contains(net)),
        _ => false,
    }
}

async fn sqlite_declared_surfaces(
    pool: &DbPool,
    task_id: i64,
    ids: Option<&[i64]>,
) -> Result<Vec<FrontierSurface>, DbError> {
    let rows = sqlx::query("SELECT source,kind,COALESCE(domain,''),COALESCE(net,''),COALESCE(company_id,0),COALESCE(value,'')
        FROM task_scope WHERE task_id=$1").bind(task_id).fetch_all(pool).await?;
    let mut scopes = Vec::new();
    for row in rows {
        scopes.push(ScopeRow {
            source: row.try_get(0)?,
            kind: row.try_get(1)?,
            domain: row.try_get(2)?,
            net: Network::parse(&row.try_get::<String, _>(3)?),
            company_id: row.try_get(4)?,
            value: row.try_get(5)?,
        });
    }
    let active: Vec<_> = scopes
        .iter()
        .filter(|s| s.source != "auto" || scopes.iter().any(|root| under_declared_root(s, root)))
        .collect();
    if active.is_empty() {
        return Ok(Vec::new());
    }
    let mut sql = "SELECT id,COALESCE(url,domain,ip,app_name,root_domain,'') AS label,
         COALESCE(domain,''),COALESCE(root_domain,''),COALESCE(ip,''),COALESCE(company_id,0),COALESCE(icp,''),COALESCE(app_icp,'') FROM assets".to_owned();
    if ids.is_some() {
        sql.push_str(" WHERE id IN (SELECT CAST(value AS BIGINT) FROM json_each($1))");
    }
    sql.push_str(" ORDER BY id");
    let mut query = sqlx::query(&sql);
    if let Some(ids) = ids {
        query = query.bind(json(&ids)?);
    }
    let mut out = Vec::new();
    for row in query.fetch_all(pool).await? {
        let surface = decode_surface(&row)?;
        if surface.surface.is_empty() {
            continue;
        }
        let domain: String = row.try_get(2)?;
        let root: String = row.try_get(3)?;
        let net = Network::parse(&row.try_get::<String, _>(4)?);
        let company: i64 = row.try_get(5)?;
        let normalize_icp = |s: String| {
            s.chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_lowercase()
        };
        let icp = normalize_icp(row.try_get(6)?);
        let app_icp = normalize_icp(row.try_get(7)?);
        let matches = active.iter().any(|scope| match scope.kind.as_str() {
            "company" => company > 0 && company == scope.company_id,
            "root_domain" => !root.is_empty() && root == scope.domain,
            "subdomain" => !domain.is_empty() && domain == scope.domain,
            "ip" | "cidr" => scope
                .net
                .zip(net)
                .is_some_and(|(scope, addr)| scope.contains(addr)),
            "icp" => icp == scope.value || app_icp == scope.value,
            _ => false,
        });
        if matches {
            out.push(surface);
        }
    }
    Ok(out)
}

/// Refresh frontier cells from declared-scope assets in coverage mode.
pub async fn refresh_frontier_from_task_assets(
    pool: &DbPool,
    task_id: i64,
) -> Result<(i64, bool), DbError> {
    let Some(risks) = effective_coverage_risk_areas(pool, task_id).await? else {
        return Ok((0, false));
    };
    let surfaces = declared_surfaces(pool, task_id, None).await?;
    seed_frontier_matrix(pool, task_id, &surfaces, risks).await
}

/// Seed only supplied asset IDs that are in declared scope.
pub async fn seed_frontier_assets_in_declared_scope(
    pool: &DbPool,
    task_id: i64,
    asset_ids: &[i64],
) -> Result<(i64, bool), DbError> {
    if task_id <= 0 || asset_ids.is_empty() {
        return Ok((0, false));
    }
    let Some(risks) = effective_coverage_risk_areas(pool, task_id).await? else {
        return Ok((0, false));
    };
    let mut seen = HashSet::new();
    let ids: Vec<_> = asset_ids
        .iter()
        .copied()
        .filter(|&id| id > 0 && seen.insert(id))
        .collect();
    if ids.is_empty() {
        return Ok((0, false));
    }
    let surfaces = declared_surfaces(pool, task_id, Some(&ids)).await?;
    seed_frontier_matrix(pool, task_id, &surfaces, risks).await
}

fn normalize_asset_url(raw: &str) -> String {
    // Mirror the asset authority rules without pulling an unrelated asset
    // implementation into this module: remove userinfo, preserve suffix bytes.
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(end);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let suffix = if suffix == "/" { "" } else { suffix };
    format!(
        "{}://{}{suffix}",
        scheme.to_ascii_lowercase(),
        host.to_lowercase()
    )
}

/// Seed explicitly discovered assets, stripping URL userinfo from labels.
pub async fn seed_frontier_surfaces(
    pool: &DbPool,
    task_id: i64,
    assets: &[FrontierAsset],
) -> Result<(i64, bool), DbError> {
    if task_id <= 0 || assets.is_empty() {
        return Ok((0, false));
    }
    let Some(risks) = effective_coverage_risk_areas(pool, task_id).await? else {
        return Ok((0, false));
    };
    let surfaces: Vec<_> = assets
        .iter()
        .filter_map(|asset| {
            let url = asset.url.trim();
            let domain = asset.domain.trim().to_lowercase();
            let domain = domain.strip_suffix('.').unwrap_or(&domain);
            let surface = if !url.is_empty() {
                normalize_asset_url(url)
            } else if !domain.is_empty() {
                domain.to_owned()
            } else {
                asset.ip.trim().to_owned()
            };
            (!surface.is_empty()).then_some(FrontierSurface {
                surface,
                asset_id: asset.id,
            })
        })
        .collect();
    seed_frontier_matrix(pool, task_id, &surfaces, risks).await
}

/// Reserve matching untested cells for an active intent in coverage mode.
pub async fn mark_frontier_cells_running(
    pool: &DbPool,
    task_id: i64,
    intent_id: i64,
    asset_ids: &[i64],
    surfaces: &[String],
) -> Result<i64, DbError> {
    if task_id <= 0
        || intent_id <= 0
        || task_coverage_config(pool, task_id).await?.0 != TASK_MODE_COVERAGE
    {
        return Ok(0);
    }
    let ids: Vec<_> = asset_ids.iter().copied().filter(|id| *id > 0).collect();
    let surfaces: Vec<_> = surfaces
        .iter()
        .map(|s| normalize_coverage_field(s))
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() && surfaces.is_empty() {
        return Ok(0);
    }
    let membership = if detect_engine(pool).await? == "postgres" {
        "asset_id IN (SELECT CAST(value AS BIGINT) FROM jsonb_array_elements_text(CAST($3 AS JSONB)))
         OR surface IN (SELECT value FROM jsonb_array_elements_text(CAST($4 AS JSONB)))"
    } else {
        "asset_id IN (SELECT CAST(value AS BIGINT) FROM json_each($3)) OR surface IN (SELECT value FROM json_each($4))"
    };
    let sql = format!(
        "UPDATE coverage_frontier SET state='running', intent_id=$2, updated_at=CURRENT_TIMESTAMP
        WHERE task_id=$1 AND state='untested' AND ({membership})"
    );
    Ok(sqlx::query(&sql)
        .bind(task_id)
        .bind(intent_id)
        .bind(json(&ids)?)
        .bind(json(&surfaces)?)
        .execute(pool)
        .await?
        .rows_affected() as i64)
}

/// Return only still-running cells of the given intent to the untested state.
pub async fn release_frontier_cells_running(
    pool: &DbPool,
    task_id: i64,
    intent_id: i64,
) -> Result<i64, DbError> {
    if task_id <= 0 || intent_id <= 0 {
        return Ok(0);
    }
    Ok(sqlx::query(
        "UPDATE coverage_frontier SET state='untested',updated_at=CURRENT_TIMESTAMP
         WHERE task_id=$1 AND intent_id=$2 AND state='running'",
    )
    .bind(task_id)
    .bind(intent_id)
    .execute(pool)
    .await?
    .rows_affected() as i64)
}

async fn update_from_entry(
    tx: &mut AnyConnection,
    task_id: i64,
    entry: &CoverageEntry,
    actor: &str,
    next: &str,
) -> Result<bool, DbError> {
    let res = sqlx::query("UPDATE coverage_frontier SET
        state=CASE WHEN state='waived' AND $5<>'vulnerable' THEN state ELSE CAST($5 AS TEXT) END,
        intent_id=COALESCE(NULLIF(CAST($6 AS BIGINT),0),intent_id),
        evidence=CASE WHEN $7<>'' THEN CAST($7 AS TEXT) ELSE evidence END, updated_at=CURRENT_TIMESTAMP
        WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4")
        .bind(task_id).bind(&entry.surface).bind(&entry.risk_area).bind(actor).bind(next)
        .bind(entry.intent_id.max(0)).bind(&entry.evidence).execute(tx).await?;
    Ok(res.rows_affected() > 0)
}

async fn sync_frontier_from_entry(
    tx: &mut AnyConnection,
    task_id: i64,
    entry: &CoverageEntry,
) -> Result<(), DbError> {
    let row = sqlx::query("SELECT COALESCE(task_mode,'goal') FROM tasks WHERE id=$1")
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = row else {
        return Ok(());
    };
    let mode: String = row.try_get(0)?;
    let next = frontier_state_for_outcome(entry);
    if update_from_entry(tx, task_id, entry, &entry.actor, next).await? {
        return Ok(());
    }
    // An actor-specific negative cannot close an actor-agnostic identity check.
    // Generic risks use the actor-agnostic cell even if a record names an actor.
    if !entry.actor.is_empty()
        && (next == FRONTIER_STATE_VULNERABLE || !is_actor_scoped_risk_area(&entry.risk_area))
        && update_from_entry(tx, task_id, entry, "", next).await?
    {
        return Ok(());
    }
    if mode == TASK_MODE_COVERAGE
        && frontier_count(tx, task_id).await? < MAX_FRONTIER_CELLS_PER_TASK
    {
        sqlx::query("INSERT INTO coverage_frontier(task_id,surface,risk_area,actor,state,intent_id,evidence)
            VALUES ($1,$2,$3,$4,$5,NULLIF(CAST($6 AS BIGINT),0),$7)
            ON CONFLICT (task_id,surface,risk_area,actor) DO NOTHING")
            .bind(task_id).bind(&entry.surface).bind(&entry.risk_area).bind(&entry.actor).bind(next)
            .bind(entry.intent_id.max(0)).bind(&entry.evidence).execute(tx).await?;
    }
    Ok(())
}

/// Waive open cells in one transaction. A reason is mandatory.
pub async fn waive_frontier_cells(
    pool: &DbPool,
    task_id: i64,
    keys: &[FrontierKey],
    reason: &str,
    waived_by: &str,
) -> Result<i64, DbError> {
    if task_id <= 0 {
        return Err(validation("valid task_id is required"));
    }
    let reason = normalize_coverage_field(reason);
    if reason.is_empty() {
        return Err(validation(CoverageError::WaiverReasonRequired));
    }
    let invalid = |message| validation(CoverageError::FrontierInvalidInput(message));
    if reason.chars().count() > MAX_WAIVER_REASON {
        return Err(invalid(format!(
            "waiver reason too long (max {MAX_WAIVER_REASON})"
        )));
    }
    if keys.is_empty() {
        return Err(invalid("at least one frontier cell is required".into()));
    }
    let waived_by = normalize_coverage_field(waived_by);
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_task(&mut tx, task_id, pg).await?;
    let mut updated = 0;
    for key in keys {
        let surface = normalize_coverage_field(&key.surface);
        let risk = normalize_risk_area(&key.risk_area);
        let actor = normalize_coverage_actor(&key.actor).map_err(|e| invalid(e.to_string()))?;
        if surface.is_empty() || risk.is_empty() {
            return Err(invalid(
                "surface and risk_area are required for each cell".into(),
            ));
        }
        updated += sqlx::query("UPDATE coverage_frontier SET state='waived',waiver_reason=$5,waived_by=$6,updated_at=CURRENT_TIMESTAMP
            WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4 AND state IN ('untested','running')")
            .bind(task_id).bind(surface).bind(risk).bind(actor).bind(&reason).bind(&waived_by)
            .execute(&mut *tx).await?.rows_affected() as i64;
    }
    tx.commit().await?;
    Ok(updated)
}

/// Load the task frontier and its deterministic top uncovered cells.
pub async fn coverage_frontier_summary(
    pool: &DbPool,
    task_id: i64,
    top_n: i64,
) -> Result<CoverageFrontierReport, DbError> {
    if task_id <= 0 {
        return Ok(build_frontier_summary(TASK_MODE_GOAL, "", &[], &[], top_n));
    }
    let (mode, profile, classes) = task_coverage_config(pool, task_id).await?;
    let rows = sqlx::query("SELECT surface,risk_area,COALESCE(actor,''),state,COALESCE(asset_id,0),COALESCE(intent_id,0),
        COALESCE(evidence,''),COALESCE(waiver_reason,''),COALESCE(waived_by,''),CAST(updated_at AS TEXT)
        FROM coverage_frontier WHERE task_id=$1 ORDER BY risk_area,surface,actor").bind(task_id).fetch_all(pool).await?;
    let cells: Vec<_> = rows
        .iter()
        .map(|row| -> Result<_, DbError> {
            Ok(FrontierCell {
                surface: row.try_get(0)?,
                risk_area: row.try_get(1)?,
                actor: row.try_get(2)?,
                state: row.try_get(3)?,
                asset_id: row.try_get(4)?,
                intent_id: row.try_get(5)?,
                evidence: row.try_get(6)?,
                waiver_reason: row.try_get(7)?,
                waived_by: row.try_get(8)?,
                updated_at: parse_db_ts(&row.try_get::<String, _>(9)?)?,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(build_frontier_summary(
        &mode, &profile, &classes, &cells, top_n,
    ))
}

/// Append audit history, upsert the current ledger row, and update the frontier atomically.
pub async fn record_coverage(
    pool: &DbPool,
    task_id: i64,
    entry: CoverageEntry,
) -> Result<(), DbError> {
    if task_id <= 0 {
        return Err(validation("task, surface and risk_area are required"));
    }
    let entry = normalize_coverage_entry(entry).map_err(validation)?;
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_task(&mut tx, task_id, pg).await?;
    let row = sqlx::query("SELECT CASE WHEN EXISTS (SELECT 1 FROM coverage_ledger WHERE task_id=$1 AND surface=$2 AND risk_area=$3)
        THEN CAST(1 AS BIGINT) ELSE CAST(0 AS BIGINT) END, (SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1)")
        .bind(task_id).bind(&entry.surface).bind(&entry.risk_area).fetch_one(&mut *tx).await?;
    if row.try_get::<i64, _>(0)? == 0 && row.try_get::<i64, _>(1)? >= MAX_COVERAGE_ROWS_PER_TASK {
        return Err(validation(format!("coverage ledger full for this task (max {MAX_COVERAGE_ROWS_PER_TASK} entries): update an existing surface and risk_area instead")));
    }
    for sql in [
        "INSERT INTO coverage_ledger_history(task_id,surface,risk_area,actor,outcome,evidence,reason,worker,intent_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF(CAST($9 AS BIGINT),0))",
        "INSERT INTO coverage_ledger(task_id,surface,risk_area,actor,outcome,evidence,reason,worker,intent_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF(CAST($9 AS BIGINT),0))
         ON CONFLICT (task_id,surface,risk_area) DO UPDATE SET actor=EXCLUDED.actor,outcome=EXCLUDED.outcome,evidence=EXCLUDED.evidence,
         reason=EXCLUDED.reason,worker=EXCLUDED.worker,intent_id=EXCLUDED.intent_id,updated_at=CURRENT_TIMESTAMP",
    ] {
        sqlx::query(sql).bind(task_id).bind(&entry.surface).bind(&entry.risk_area).bind(&entry.actor).bind(&entry.outcome)
            .bind(&entry.evidence).bind(&entry.reason).bind(&entry.worker).bind(entry.intent_id.max(0)).execute(&mut *tx).await?;
    }
    sync_frontier_from_entry(&mut tx, task_id, &entry).await?;
    tx.commit().await?;
    Ok(())
}

/// Count current ledger keys, not history records.
pub async fn coverage_entry_count(pool: &DbPool, task_id: i64) -> Result<i64, DbError> {
    Ok(
        sqlx::query("SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1")
            .bind(task_id)
            .fetch_one(pool)
            .await?
            .try_get(0)?,
    )
}

/// Load the ledger entries, obligatory goal classes, findings counts and run state.
pub async fn coverage_ledger(pool: &DbPool, task_id: i64) -> Result<CoverageLedger, DbError> {
    let entries = sqlx::query("SELECT surface,risk_area,COALESCE(actor,''),outcome,evidence,reason,worker,
         COALESCE(intent_id,0),CAST(updated_at AS TEXT) FROM coverage_ledger WHERE task_id=$1 ORDER BY risk_area,surface")
        .bind(task_id).fetch_all(pool).await?.iter().map(|row| -> Result<_, DbError> {
            Ok(CoverageEntry { surface: row.try_get(0)?, risk_area: row.try_get(1)?, actor: row.try_get(2)?,
                outcome: row.try_get(3)?, evidence: row.try_get(4)?, reason: row.try_get(5)?, worker: row.try_get(6)?,
                intent_id: row.try_get(7)?, updated_at: parse_db_ts(&row.try_get::<String, _>(8)?)? })
        }).collect::<Result<_, _>>()?;
    let mandatory = goal_classes(pool, task_id).await?;
    let mut findings = HashMap::new();
    for row in sqlx::query(
        "SELECT lower(trim(vulnclass)),COUNT(*) FROM findings
        WHERE task_id=$1 AND trim(vulnclass)<>'' GROUP BY 1",
    )
    .bind(task_id)
    .fetch_all(pool)
    .await?
    {
        findings.insert(row.try_get(0)?, row.try_get(1)?);
    }
    let row = sqlx::query("SELECT status,CASE WHEN paused THEN CAST(1 AS BIGINT) ELSE CAST(0 AS BIGINT) END,
        end_reason, COALESCE(CAST(deadline_at AS TEXT),''),COALESCE(CAST(completed_at AS TEXT),'') FROM tasks WHERE id=$1")
        .bind(task_id).fetch_one(pool).await?;
    let deadline: String = row.try_get(3)?;
    let completed: String = row.try_get(4)?;
    let past_deadline = !deadline.is_empty()
        && !completed.is_empty()
        && parse_db_ts(&completed)? >= parse_db_ts(&deadline)?;
    let completeness = coverage_completeness_for(
        &row.try_get::<String, _>(0)?,
        row.try_get::<i64, _>(1)? != 0,
        row.try_get::<String, _>(2)? == END_REASON_BUDGET,
        past_deadline,
    );
    let mut ledger = build_coverage_ledger(entries, &mandatory, completeness);
    ledger.findings_by_class = findings;
    Ok(ledger)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::{ensure_database, open_postgres, open_sqlite};

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    fn cell(surface: &str, risk: &str, state: &str, actor: &str) -> FrontierCell {
        FrontierCell {
            surface: surface.into(),
            risk_area: risk.into(),
            state: state.into(),
            actor: actor.into(),
            ..Default::default()
        }
    }

    fn entry(
        surface: &str,
        risk: &str,
        outcome: &str,
        evidence: &str,
        reason: &str,
    ) -> CoverageEntry {
        CoverageEntry {
            surface: surface.into(),
            risk_area: risk.into(),
            outcome: outcome.into(),
            evidence: evidence.into(),
            reason: reason.into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn normalize_task_mode_and_coverage_cases() {
        assert_eq!(
            normalize_task_mode_and_coverage("", "", &[]).unwrap(),
            (TASK_MODE_GOAL.into(), String::new(), vec![])
        );
        let (mode, profile, classes) =
            normalize_task_mode_and_coverage("coverage", "", &[]).unwrap();
        assert_eq!(
            (mode.as_str(), profile.as_str()),
            (TASK_MODE_COVERAGE, "web_api")
        );
        assert!(!classes.is_empty());
        let (mode, profile, classes) = normalize_task_mode_and_coverage(
            "COVERAGE",
            "auth_access",
            &strings(&["IDOR_BOLA", " Custom_Check "]),
        )
        .unwrap();
        assert_eq!(
            (mode.as_str(), profile.as_str()),
            (TASK_MODE_COVERAGE, "auth_access")
        );
        assert!(classes.contains(&"custom_check".into()));
        assert_eq!(classes.iter().filter(|c| *c == "idor_bola").count(), 1);
        assert!(matches!(
            normalize_task_mode_and_coverage("exhaustive", "", &[]),
            Err(CoverageError::TaskModeInvalid)
        ));
        assert!(matches!(
            normalize_task_mode_and_coverage("coverage", "nonexistent_profile", &[]),
            Err(CoverageError::CoverageProfileInvalid(_))
        ));
    }

    #[tokio::test]
    async fn frontier_outcome_requires_evidence_or_reason() {
        for (outcome, evidence, reason, want) in [
            (OUTCOME_REPORTED, "", "", FRONTIER_STATE_VULNERABLE),
            (
                OUTCOME_NO_ISSUE_FOUND,
                "fact#10",
                "",
                FRONTIER_STATE_VERIFIED_CLEAN,
            ),
            (OUTCOME_NO_ISSUE_FOUND, "", "", FRONTIER_STATE_UNTESTED),
            (
                OUTCOME_RULED_OUT,
                "",
                "static asset",
                FRONTIER_STATE_OUT_OF_SCOPE,
            ),
            (OUTCOME_RULED_OUT, "", "", FRONTIER_STATE_UNTESTED),
            (
                OUTCOME_NOT_APPLICABLE,
                "",
                "no SQL",
                FRONTIER_STATE_OUT_OF_SCOPE,
            ),
            (OUTCOME_NEEDS_FOLLOW_UP, "", "", FRONTIER_STATE_UNTESTED),
        ] {
            assert_eq!(
                frontier_state_for_outcome(&entry("/", "risk", outcome, evidence, reason)),
                want
            );
        }
    }

    #[tokio::test]
    async fn frontier_deterministic_selection() {
        let cells = vec![
            cell("/b", "route_discovery", FRONTIER_STATE_RUNNING, ""),
            cell("/a", "sqli", FRONTIER_STATE_VERIFIED_CLEAN, ""),
            cell("/z", "idor", FRONTIER_STATE_UNTESTED, "user_a"),
            cell("/a", "idor", FRONTIER_STATE_UNTESTED, ""),
            cell("/c", "ssrf", FRONTIER_STATE_WAIVED, ""),
        ];
        let rep = build_frontier_summary(
            TASK_MODE_COVERAGE,
            "web_api",
            &strings(&["idor", "sqli", "xss"]),
            &cells,
            2,
        );
        assert_eq!((rep.open_count, rep.total_count), (3, 5));
        assert_eq!(
            rep.top_uncovered
                .iter()
                .map(|c| c.surface.as_str())
                .collect::<Vec<_>>(),
            ["/a", "/z"]
        );
        assert_eq!(rep.top_uncovered[1].to_string(), "idor @ /z [actor=user_a]");
    }

    #[tokio::test]
    async fn frontier_stage_priority_then_actor() {
        let cells = [
            "ssrf",
            "authn_authz",
            "route_discovery",
            "business_logic",
            "custom_check",
        ]
        .map(|risk| {
            cell(
                "https://app.example.test",
                risk,
                FRONTIER_STATE_UNTESTED,
                "",
            )
        });
        let rep = build_frontier_summary(TASK_MODE_COVERAGE, "web_api", &[], &cells, 10);
        assert_eq!(
            rep.top_uncovered
                .iter()
                .map(|c| c.risk_area.as_str())
                .collect::<Vec<_>>(),
            [
                "route_discovery",
                "authn_authz",
                "business_logic",
                "ssrf",
                "custom_check"
            ]
        );
        let tied = [
            cell("/x", "risk", FRONTIER_STATE_UNTESTED, "z"),
            cell("/x", "risk", FRONTIER_STATE_UNTESTED, "a"),
        ];
        assert_eq!(
            build_frontier_summary("", "", &[], &tied, 0).top_uncovered[0].actor,
            "a"
        );
    }

    #[tokio::test]
    async fn normalize_frontier_seed_prefers_asset_anchor() {
        let surfaces = [
            FrontierSurface {
                surface: " https://api.example.test ".into(),
                asset_id: 0,
            },
            FrontierSurface {
                surface: "https://api.example.test".into(),
                asset_id: 42,
            },
            FrontierSurface::default(),
        ];
        let (surfaces, risks) =
            normalize_frontier_seed_inputs(&surfaces, &strings(&[" IDOR_BOLA ", "idor_bola", ""]));
        assert_eq!(
            surfaces,
            [FrontierSurface {
                surface: "https://api.example.test".into(),
                asset_id: 42
            }]
        );
        assert_eq!(risks, ["idor_bola"]);
    }

    #[tokio::test]
    async fn normalize_coverage_entry_limits_and_controls() {
        let e = normalize_coverage_entry(entry(
            " /a\r\n\n\t[[x]]\0\x7f\u{85}\u{2028}b  ",
            " SQLi\n",
            OUTCOME_NO_ISSUE_FOUND,
            "fact\n\n12",
            "\tr\x1b[31m",
        ))
        .unwrap();
        assert_eq!(
            (
                e.surface.as_str(),
                e.risk_area.as_str(),
                e.evidence.as_str(),
                e.reason.as_str()
            ),
            ("/a [[x]] b", "sqli", "fact 12", "r [31m")
        );
        for (name, max, value) in [
            ("surface", 200, "s"),
            ("risk_area", 64, "r"),
            ("evidence", 500, "é"),
            ("reason", 500, "x"),
        ] {
            for len in [max, max + 1] {
                let mut e = entry("/s", "xss", OUTCOME_REPORTED, "", "");
                *match name {
                    "surface" => &mut e.surface,
                    "risk_area" => &mut e.risk_area,
                    "evidence" => &mut e.evidence,
                    _ => &mut e.reason,
                } = value.repeat(len);
                let result = normalize_coverage_entry(e);
                if len == max {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(
                        result.unwrap_err().to_string(),
                        format!("{name} too long (max {max})")
                    );
                }
            }
        }
        assert!(normalize_coverage_entry(entry("\n\t", "xss", OUTCOME_REPORTED, "", "")).is_err());
    }

    #[tokio::test]
    async fn ledger_gap_sources_and_order() {
        let cases: &[(_, &[&str], &[&str], &[&str])] = &[
            (
                vec![],
                &["SQLi"],
                &["unrecorded_risk_class sqli"],
                &["sqli"],
            ),
            (
                vec![entry("/login", "idor", OUTCOME_NEEDS_FOLLOW_UP, "", "")],
                &[],
                &["needs_follow_up /login idor"],
                &[],
            ),
            (
                vec![entry("/q", "sqli", OUTCOME_NO_ISSUE_FOUND, " ", "")],
                &["sqli"],
                &["missing_evidence /q sqli"],
                &[],
            ),
            (
                vec![entry("/q", "sqli", OUTCOME_NO_ISSUE_FOUND, "fact 12", "")],
                &["SQLi "],
                &[],
                &[],
            ),
            (
                vec![entry("/a", "xss", OUTCOME_RULED_OUT, "", "")],
                &[],
                &["missing_reason /a xss"],
                &[],
            ),
            (
                vec![entry("/a", "ssrf", OUTCOME_NOT_APPLICABLE, "", "")],
                &[],
                &["missing_reason /a ssrf"],
                &[],
            ),
            (
                vec![
                    entry("/b", "xss", OUTCOME_NEEDS_FOLLOW_UP, "", ""),
                    entry("/c", "rce", OUTCOME_NO_ISSUE_FOUND, "", ""),
                ],
                &["xss", "idor"],
                &[
                    "unrecorded_risk_class idor",
                    "needs_follow_up /b xss",
                    "missing_evidence /c rce",
                ],
                &["idor"],
            ),
            (vec![], &[], &[], &[]),
            (
                vec![entry("/r", "sqli", OUTCOME_REPORTED, "", "")],
                &["sqli"],
                &[],
                &[],
            ),
        ];
        for (entries, mandatory, gaps, unexamined) in cases {
            let ledger = build_coverage_ledger(
                entries.to_vec(),
                &strings(mandatory),
                CoverageCompleteness::default(),
            );
            assert_eq!(
                ledger
                    .gaps
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                *gaps
            );
            assert_eq!(ledger.unexamined, *unexamined);
        }
    }

    #[tokio::test]
    async fn coverage_completeness_precedence() {
        for (status, paused, budget, past, state) in [
            ("done", false, false, false, "complete"),
            ("timeout", false, false, true, "timeout"),
            ("done", false, false, true, "timeout"),
            ("timeout", false, true, false, "budget"),
            ("done", false, true, false, "budget"),
            ("failed", false, false, false, "aborted"),
            ("running", true, false, false, "paused"),
            ("running", false, false, false, "in_progress"),
        ] {
            let got = coverage_completeness_for(status, paused, budget, past);
            assert_eq!(
                (got.state.as_str(), got.complete),
                (state, state == "complete")
            );
            assert!(!got.caveat.is_empty());
        }
    }

    async fn fixture_schema(pool: &DbPool, pg: bool) {
        let timestamp = if pg { "TIMESTAMPTZ" } else { "TEXT" };
        let json = if pg { "JSONB" } else { "TEXT" };
        let net = if pg { "INET" } else { "TEXT" };
        if pg {
            sqlx::raw_sql(
                r#"CREATE OR REPLACE FUNCTION try_inet(value text) RETURNS inet AS $$
                BEGIN RETURN value::inet; EXCEPTION WHEN others THEN RETURN NULL; END;
                $$ LANGUAGE plpgsql IMMUTABLE STRICT;"#,
            )
            .execute(pool)
            .await
            .unwrap();
        }
        sqlx::raw_sql(&format!(r#"
            CREATE TABLE IF NOT EXISTS tasks (id BIGINT PRIMARY KEY, exploration_id BIGINT, task_mode TEXT,
                coverage_profile TEXT, coverage_risk_classes {json}, status TEXT NOT NULL DEFAULT 'running',
                paused BOOLEAN, end_reason TEXT NOT NULL DEFAULT '', deadline_at {timestamp}, completed_at {timestamp});
            CREATE TABLE IF NOT EXISTS task_scope (task_id BIGINT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
                domain TEXT, net {net}, company_id BIGINT, value TEXT);
            CREATE TABLE IF NOT EXISTS assets (id BIGINT PRIMARY KEY, url TEXT, domain TEXT, root_domain TEXT, ip TEXT,
                app_name TEXT, company_id BIGINT, icp TEXT, app_icp TEXT);
            CREATE TABLE IF NOT EXISTS task_credentials (task_id BIGINT, username TEXT, password TEXT);
            CREATE TABLE IF NOT EXISTS exploration_nodes (exploration_id BIGINT, kind TEXT, payload {json});
            CREATE TABLE IF NOT EXISTS findings (task_id BIGINT, vulnclass TEXT);
            CREATE TABLE IF NOT EXISTS coverage_frontier (
                task_id BIGINT REFERENCES tasks(id), surface TEXT NOT NULL, risk_area TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '',
                state TEXT NOT NULL, asset_id BIGINT, intent_id BIGINT, evidence TEXT, waiver_reason TEXT, waived_by TEXT,
                updated_at {timestamp} NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(task_id,surface,risk_area,actor));
            CREATE TABLE IF NOT EXISTS coverage_ledger (
                task_id BIGINT REFERENCES tasks(id), surface TEXT NOT NULL, risk_area TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '',
                outcome TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', worker TEXT NOT NULL DEFAULT '',
                intent_id BIGINT, updated_at {timestamp} NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(task_id,surface,risk_area));
            CREATE TABLE IF NOT EXISTS coverage_ledger_history (
                task_id BIGINT REFERENCES tasks(id), surface TEXT NOT NULL, risk_area TEXT NOT NULL, actor TEXT NOT NULL,
                outcome TEXT NOT NULL, evidence TEXT NOT NULL, reason TEXT NOT NULL, worker TEXT NOT NULL, intent_id BIGINT);
        "#)).execute(pool).await.unwrap();
    }

    async fn sqlite_fixture() -> DbPool {
        let pool = open_sqlite("sqlite::memory:").await.unwrap();
        fixture_schema(&pool, false).await;
        pool
    }

    async fn actor_and_running_lifecycle(pool: &DbPool) {
        sqlx::raw_sql(r#"
            DELETE FROM coverage_frontier WHERE task_id=1;
            DELETE FROM coverage_ledger_history WHERE task_id=1;
            DELETE FROM coverage_ledger WHERE task_id=1;
            DELETE FROM task_credentials WHERE task_id=1;
            DELETE FROM task_scope WHERE task_id=1;
            DELETE FROM exploration_nodes WHERE exploration_id=101;
            DELETE FROM assets WHERE id IN (42,43,44);
            DELETE FROM tasks WHERE id=1;
            INSERT INTO tasks(id,exploration_id,task_mode,coverage_risk_classes)
                VALUES (1,101,'coverage','["route_discovery","idor_bola","injection"]');
            INSERT INTO exploration_nodes VALUES (101,'goal','{"vulnclass":" Business_Logic "}');
            INSERT INTO assets(id,url,domain,root_domain,ip) VALUES
                (42,'https://api.example.test/v1/orders','api.example.test','example.test','192.0.2.10'),
                (43,'https://elsewhere.test','elsewhere.test','elsewhere.test','198.51.100.1'),
                (44,'https://other.example.test','other.example.test','example.test','192.0.2.11');
            INSERT INTO task_scope(task_id,source,kind,domain,net) VALUES
                (1,'operator','subdomain','api.example.test',NULL),
                (1,'operator','cidr',NULL,'192.0.2.0/24'),
                (1,'auto','subdomain','elsewhere.test',NULL);
        "#).execute(pool).await.unwrap();
        let surface = "https://api.example.test/v1/orders";
        assert_eq!(
            seed_frontier_assets_in_declared_scope(pool, 1, &[43, -1])
                .await
                .unwrap(),
            (0, false)
        );
        assert_eq!(
            seed_frontier_assets_in_declared_scope(pool, 1, &[44, 44])
                .await
                .unwrap(),
            (4, false)
        );
        assert_eq!(
            refresh_frontier_from_task_assets(pool, 1).await.unwrap(),
            (4, false)
        );
        let mut clean_actor = entry(surface, "idor_bola", OUTCOME_NO_ISSUE_FOUND, "fact#101", "");
        clean_actor.actor = "anon".into();
        record_coverage(pool, 1, clean_actor).await.unwrap();
        let rep = coverage_frontier_summary(pool, 1, 20).await.unwrap();
        let has_open_agnostic = |rep: CoverageFrontierReport| {
            rep.top_uncovered.iter().any(|c| {
                c.surface == surface
                    && c.risk_area == "idor_bola"
                    && c.actor.is_empty()
                    && c.state == FRONTIER_STATE_UNTESTED
            })
        };
        assert!(has_open_agnostic(rep));
        sqlx::raw_sql("INSERT INTO task_credentials VALUES (1,'alice','fixture-password'),(1,'bob','fixture-password')").execute(pool).await.unwrap();
        refresh_frontier_from_task_assets(pool, 1).await.unwrap();
        let rep = coverage_frontier_summary(pool, 1, 50).await.unwrap();
        for actor in ["alice", "bob"] {
            assert!(rep
                .top_uncovered
                .iter()
                .any(|c| c.risk_area == "idor_bola" && c.actor == actor));
        }
        assert!(rep
            .top_uncovered
            .iter()
            .all(|c| !c.actor.contains("fixture-password")
                && (c.risk_area != "injection" || c.actor.is_empty())));
        let marked = mark_frontier_cells_running(
            pool,
            1,
            70,
            &[42],
            &strings(&[" https://other.example.test "]),
        )
        .await
        .unwrap();
        assert!(marked > 0);
        assert_eq!(
            coverage_frontier_summary(pool, 1, 50)
                .await
                .unwrap()
                .counts_by_state[FRONTIER_STATE_RUNNING],
            marked
        );
        let mut closed = entry(surface, "injection", OUTCOME_NO_ISSUE_FOUND, "fact#202", "");
        closed.intent_id = 70;
        record_coverage(pool, 1, closed).await.unwrap();
        assert_eq!(
            release_frontier_cells_running(pool, 1, 70).await.unwrap(),
            marked - 1
        );
        let rep = coverage_frontier_summary(pool, 1, 50).await.unwrap();
        assert!(!rep.counts_by_state.contains_key(FRONTIER_STATE_RUNNING));
        assert_eq!(rep.counts_by_state[FRONTIER_STATE_VERIFIED_CLEAN], 2);
        let mut reported = entry(surface, "idor_bola", OUTCOME_REPORTED, "finding#9", "");
        reported.actor = "charlie".into();
        record_coverage(pool, 1, reported).await.unwrap();
        let rep = coverage_frontier_summary(pool, 1, 50).await.unwrap();
        assert_eq!(rep.counts_by_state[FRONTIER_STATE_VULNERABLE], 1);
        assert!(!has_open_agnostic(rep));
    }

    #[tokio::test]
    async fn actor_and_running_lifecycle_sqlite() {
        actor_and_running_lifecycle(&sqlite_fixture().await).await;
    }

    #[tokio::test]
    async fn coverage_postgres() {
        const DATABASE: &str = "artex_p1_coverage";
        let source = std::env::var("ARTEX_PG_TEST_DSN").unwrap_or_else(|_| {
            "postgres://postgres:postgres@127.0.0.1:5433/artex_p1_coverage".into()
        });
        let (base, params) = source.split_once('?').unwrap_or((&source, ""));
        let Some((root, _)) = base.rsplit_once('/') else {
            eprintln!("PG-SKIP: invalid coverage test DSN");
            return;
        };
        let dsn = if params.is_empty() {
            format!("{root}/{DATABASE}")
        } else {
            format!("{root}/{DATABASE}?{params}")
        };
        if let Err(e) = ensure_database(&dsn).await {
            eprintln!("PG-SKIP: coverage test database unavailable: {e}");
            return;
        }
        let pool = match open_postgres(&dsn).await {
            Ok(pool) => pool,
            Err(e) => {
                eprintln!("PG-SKIP: coverage test database unreachable: {e}");
                return;
            }
        };
        fixture_schema(&pool, true).await;
        actor_and_running_lifecycle(&pool).await;
        ledger_upsert_history(&pool).await;
        pool.close().await;
        eprintln!("PG-PASS: {DATABASE} frontier lifecycle and ledger history");
    }

    #[tokio::test]
    async fn generic_actor_convergence_sanitization_and_waiver() {
        let pool = sqlite_fixture().await;
        sqlx::raw_sql(r#"INSERT INTO tasks(id,task_mode,coverage_risk_classes) VALUES (1,'coverage','["injection","idor_bola"]')"#).execute(&pool).await.unwrap();
        let surface = "https://api.example.test/search";
        let assets = [
            "https://alice:fixture-secret@API.example.test/search",
            surface,
        ]
        .map(|url| FrontierAsset {
            id: 1,
            url: url.into(),
            ..Default::default()
        });
        assert_eq!(
            seed_frontier_surfaces(&pool, 1, &assets).await.unwrap(),
            (2, false)
        );
        assert!(coverage_frontier_summary(&pool, 1, 20)
            .await
            .unwrap()
            .top_uncovered
            .iter()
            .all(|c| c.surface == surface));
        let mut generic = entry(surface, "injection", OUTCOME_NO_ISSUE_FOUND, "fact#501", "");
        generic.actor = "alice".into();
        record_coverage(&pool, 1, generic).await.unwrap();
        let rep = coverage_frontier_summary(&pool, 1, 20).await.unwrap();
        assert_eq!((rep.total_count, rep.open_count), (2, 1));
        assert_eq!(rep.top_uncovered[0].risk_area, "idor_bola");
        let mut scoped = entry(surface, "idor_bola", OUTCOME_NO_ISSUE_FOUND, "fact#502", "");
        scoped.actor = "bob".into();
        record_coverage(&pool, 1, scoped).await.unwrap();
        let rep = coverage_frontier_summary(&pool, 1, 20).await.unwrap();
        assert_eq!(rep.top_uncovered[0].actor, "");
        let key = FrontierKey {
            surface: surface.into(),
            risk_area: " IDOR_BOLA ".into(),
            actor: String::new(),
        };
        assert!(
            waive_frontier_cells(&pool, 1, std::slice::from_ref(&key), "\n", "operator")
                .await
                .is_err()
        );
        assert_eq!(
            waive_frontier_cells(
                &pool,
                1,
                std::slice::from_ref(&key),
                " accepted\nrisk ",
                "operator"
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(
            waive_frontier_cells(&pool, 1, &[key], "reason", "operator")
                .await
                .unwrap(),
            0
        );
        record_coverage(
            &pool,
            1,
            entry(surface, "idor_bola", OUTCOME_NO_ISSUE_FOUND, "evidence", ""),
        )
        .await
        .unwrap();
        assert_eq!(
            coverage_frontier_summary(&pool, 1, 20)
                .await
                .unwrap()
                .counts_by_state[FRONTIER_STATE_WAIVED],
            1
        );
        record_coverage(
            &pool,
            1,
            entry(surface, "idor_bola", OUTCOME_REPORTED, "finding", ""),
        )
        .await
        .unwrap();
        assert_eq!(
            coverage_frontier_summary(&pool, 1, 20)
                .await
                .unwrap()
                .counts_by_state[FRONTIER_STATE_VULNERABLE],
            1
        );
    }

    async fn ledger_upsert_history(pool: &DbPool) {
        sqlx::raw_sql(r#"
            DELETE FROM coverage_ledger_history WHERE task_id=2;
            DELETE FROM coverage_ledger WHERE task_id=2;
            DELETE FROM findings WHERE task_id=2;
            DELETE FROM exploration_nodes WHERE exploration_id=102;
            DELETE FROM tasks WHERE id=2;
            INSERT INTO tasks(id,exploration_id) VALUES (2,102);
            INSERT INTO exploration_nodes VALUES (102,'goal','{"vulnclass":"SQLi"}'),(102,'goal','{"vulnclass":"XSS"}');
            INSERT INTO findings VALUES (2,' XSS '),(2,'XSS'),(2,'');
        "#).execute(pool).await.unwrap();
        record_coverage(
            pool,
            2,
            entry("/q", "SQLi", OUTCOME_NEEDS_FOLLOW_UP, "", ""),
        )
        .await
        .unwrap();
        record_coverage(
            pool,
            2,
            entry("/q", "sqli", OUTCOME_NO_ISSUE_FOUND, "fact 7", ""),
        )
        .await
        .unwrap();
        assert!(record_coverage(pool, 2, entry("/q", "x", "clean", "", ""))
            .await
            .is_err());
        assert_eq!(coverage_entry_count(pool, 2).await.unwrap(), 1);
        assert_eq!(
            query_count(
                pool,
                "SELECT COUNT(*) FROM coverage_ledger_history WHERE task_id=$1",
                2
            )
            .await
            .unwrap(),
            2
        );
        let ledger = coverage_ledger(pool, 2).await.unwrap();
        assert_eq!(ledger.entries[0].outcome, OUTCOME_NO_ISSUE_FOUND);
        assert_eq!(ledger.gaps.len(), 1);
        assert_eq!(ledger.gaps[0].to_string(), "unrecorded_risk_class xss");
        assert_eq!(ledger.findings_by_class["xss"], 2);
        assert_eq!(ledger.completeness.state, "in_progress");
        sqlx::query("UPDATE tasks SET status='done',end_reason='budget' WHERE id=$1")
            .bind(2_i64)
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(
            coverage_ledger(pool, 2).await.unwrap().completeness.state,
            "budget"
        );
    }

    async fn query_count(pool: &DbPool, sql: &str, task: i64) -> Result<i64, DbError> {
        Ok(sqlx::query(sql)
            .bind(task)
            .fetch_one(pool)
            .await?
            .try_get(0)?)
    }

    #[tokio::test]
    async fn ledger_history_budget_and_revive_sqlite() {
        let pool = sqlite_fixture().await;
        ledger_upsert_history(&pool).await;
        // Tasks-core owns guarded status writes/revives and activity. Supply the
        // resulting task row and unrelated old activity to test the ledger read.
        sqlx::raw_sql(
            r#"UPDATE tasks SET status='running',end_reason='' WHERE id=2;
            INSERT INTO exploration_nodes VALUES (102,'activity','{"end_reason":"budget"}');"#,
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            coverage_ledger(&pool, 2).await.unwrap().completeness.state,
            "in_progress"
        );
        sqlx::query("UPDATE tasks SET status='done' WHERE id=2")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            coverage_ledger(&pool, 2).await.unwrap().completeness.state,
            "complete"
        );
        sqlx::query("UPDATE tasks SET deadline_at='2026-12-14 10:00:00', completed_at='2026-12-14 10:00:00.001' WHERE id=2").execute(&pool).await.unwrap();
        assert_eq!(
            coverage_ledger(&pool, 2).await.unwrap().completeness.state,
            "timeout"
        );
    }

    #[tokio::test]
    async fn record_coverage_row_cap_keeps_existing_updates() {
        let pool = sqlite_fixture().await;
        sqlx::raw_sql("INSERT INTO tasks(id) VALUES (1);")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<$1)
            INSERT INTO coverage_ledger(task_id,surface,risk_area,outcome) SELECT 1, '/s'||i,'xss','needs_follow_up' FROM n")
            .bind(MAX_COVERAGE_ROWS_PER_TASK).execute(&pool).await.unwrap();
        let err = record_coverage(
            &pool,
            1,
            entry("/new", "xss", OUTCOME_NEEDS_FOLLOW_UP, "", ""),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("max 2000"));
        record_coverage(
            &pool,
            1,
            entry("/s1", "xss", OUTCOME_RULED_OUT, "", "static page"),
        )
        .await
        .unwrap();
        assert_eq!(
            coverage_entry_count(&pool, 1).await.unwrap(),
            MAX_COVERAGE_ROWS_PER_TASK
        );
        assert_eq!(
            query_count(
                &pool,
                "SELECT COUNT(*) FROM coverage_ledger_history WHERE task_id=$1",
                1
            )
            .await
            .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn coverage_json_flattens_ledger() {
        #[derive(serde::Serialize)]
        struct AssetCoverageDocument {
            by_type: Vec<serde_json::Value>,
            #[serde(flatten)]
            ledger: CoverageLedger,
        }
        let doc = AssetCoverageDocument {
            by_type: vec![],
            ledger: build_coverage_ledger(
                vec![],
                &strings(&["sqli"]),
                coverage_completeness_for("timeout", false, false, true),
            ),
        };
        let json = serde_json::to_value(doc).unwrap();
        for key in ["entries", "gaps", "unexamined", "completeness", "by_type"] {
            assert!(json.get(key).is_some());
        }
        assert_eq!(json["gaps"][0]["kind"], GAP_UNRECORDED_RISK_CLASS);
    }
}
