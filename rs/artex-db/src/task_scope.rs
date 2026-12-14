//! Scope coverage and operator-approved scope are intentionally separate.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use artex_core::foundation::KIND_GOAL;
use artex_core::task_scope::*;
use chrono::{DateTime, Datelike, Utc};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sqlx::any::AnyRow;
use sqlx::{Acquire, AnyConnection, Row};

use crate::foundation::{detect_engine, parse_db_ts, DbError, DbPool};

fn validation(message: impl Into<String>) -> DbError { DbError::Validation(message.into()) }
fn invalid_data(e: impl std::fmt::Display) -> DbError { DbError::Migration(e.to_string()) }
fn decode_json<T: DeserializeOwned>(text: &str) -> Result<T, DbError> {
    serde_json::from_str(text).map_err(invalid_data)
}
fn timestamp(row: &AnyRow, i: usize) -> Result<DateTime<Utc>, DbError> {
    parse_db_ts(&row.try_get::<String, _>(i)?)
}
fn optional_timestamp(row: &AnyRow, i: usize) -> Result<Option<DateTime<Utc>>, DbError> {
    row.try_get::<Option<String>, _>(i)?.as_deref().map(parse_db_ts).transpose()
}

#[derive(Clone, Copy)]
struct Engine { pg: bool }
impl Engine {
    async fn detect(pool: &DbPool) -> Result<Self, DbError> {
        Ok(Self { pg: detect_engine(pool).await? == "postgres" })
    }
    fn lock(self) -> &'static str { if self.pg { " FOR UPDATE" } else { "" } }
    fn json(self, param: &str) -> String {
        if self.pg { format!("CAST(CAST({param} AS TEXT) AS JSONB)") } else { param.into() }
    }
    fn cidr(self) -> &'static str {
        if self.pg { "CAST(CAST($5 AS TEXT) AS CIDR)" } else { "$5" }
    }
    fn resolved_at(self) -> &'static str {
        if self.pg { "CAST(CAST($8 AS TEXT) AS TIMESTAMPTZ)" } else { "$8" }
    }
}

fn lower(s: &str) -> String {
    // Go unicode.ToLower is a simple, context-independent one-rune mapping.
    s.chars().map(|c| c.to_lowercase().next().unwrap_or(c)).collect()
}
fn strip_final_dot(s: &str) -> &str { s.strip_suffix('.').unwrap_or(s) }
fn domain_key(s: &str) -> String { strip_final_dot(&lower(s.trim())).into() }
fn domain_under(candidate: &str, root: &str) -> bool {
    candidate == root || candidate.strip_suffix(root).is_some_and(|prefix| prefix.ends_with('.'))
}
fn strip_host_port(value: &str) -> &str {
    let v = value.trim();
    if let Some(rest) = v.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            if !host.contains(['[', ']']) && !port.contains(['[', ']', ':']) { return host; }
        }
    } else if let Some((host, port)) = v.split_once(':') {
        if !host.contains(['[', ']']) && !port.contains(['[', ']', ':']) { return host; }
    }
    v
}

fn ip_to_host_cidr(value: &str) -> Option<String> {
    let addr = value.trim().parse::<IpAddr>().ok()?;
    Some(match addr {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => format!("{v4}/32"),
            None => format!("{v6}/128"),
        },
    })
}

#[derive(Clone, Copy)]
struct Network { addr: IpAddr, prefix: u32 }
impl Network {
    fn parse(v: &str) -> Option<Self> {
        let (ip, prefix) = v.split_once('/')?;
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) { return None; }
        let addr: IpAddr = ip.parse().ok()?;
        let prefix: u32 = prefix.parse().ok()?;
        (prefix <= if addr.is_ipv4() { 32 } else { 128 }).then_some(Self { addr, prefix })
    }
    fn masked(self) -> IpAddr {
        match self.addr {
            IpAddr::V4(ip) => Ipv4Addr::from(if self.prefix == 0 { 0 } else { u32::from(ip) & (u32::MAX << (32-self.prefix)) }).into(),
            IpAddr::V6(ip) => Ipv6Addr::from(if self.prefix == 0 { 0 } else { u128::from(ip) & (u128::MAX << (128-self.prefix)) }).into(),
        }
    }
    fn canonical(self) -> String {
        let net = self.masked();
        if let IpAddr::V6(v6) = net {
            if let Some(v4) = v6.to_ipv4_mapped() { return format!("{v4}/{}", self.prefix - 96); }
        }
        format!("{net}/{}", self.prefix)
    }
    // net.IPNet.Contains normalizes mapped IPv6 to IPv4, even though Mask.Size
    // (used by scopeRowCovers before calling Contains) still reports 128 bits.
    fn covers(self, other: Self) -> bool {
        if self.addr.is_ipv4() != other.addr.is_ipv4() || self.prefix > other.prefix { return false; }
        let mapped = |addr: IpAddr| match addr {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
            _ => addr,
        };
        let base = self.masked();
        let a = mapped(base);
        let b = mapped(other.addr);
        if a.is_ipv4() != b.is_ipv4() { return false; }
        let prefix = if base.is_ipv6() && a.is_ipv4() { self.prefix - 96 } else { self.prefix };
        a == Self { addr: b, prefix }.masked()
    }
}

// Go net/url preserves Unicode and the literal spelling of the host. WHATWG
// parsers would normalize IDNs and alternate IPv4 spellings, widening a grant.
fn url_host_port(raw: &str) -> Option<(String, i64)> {
    let (scheme, rest) = if raw.starts_with("//") { ("", raw) } else {
        let (scheme, rest) = raw.split_once(':')?;
        if !scheme.as_bytes().first()?.is_ascii_alphabetic()
            || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b)) { return None; }
        (scheme, rest)
    };
    if raw.bytes().any(|b| b < 32 || b == 127) { return None; }
    let rest = rest.strip_prefix("//")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (user, host_port) = authority.rsplit_once('@').unwrap_or(("", authority));
    if user.bytes().any(|b| !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:%@".contains(&b)) { return None; }
    let (host, port) = if host_port.starts_with('[') {
        let end = host_port.rfind(']')?;
        let p = &host_port[end+1..];
        (&host_port[1..end], if p.is_empty() { "" } else { p.strip_prefix(':')? })
    } else if let Some((h,p)) = host_port.rsplit_once(':') { (h,p) } else { (host_port, "") };
    if host.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let in_brackets = host_port.starts_with('[');
    let mut decoded = Vec::with_capacity(host.len());
    let mut bytes = host.bytes();
    let mut zone = false;
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = (bytes.next()? as char).to_digit(16)?;
            let lo = (bytes.next()? as char).to_digit(16)?;
            let n = ((hi << 4) | lo) as u8;
            if n == b'%' && in_brackets { zone = true; }
            if n < 128 && !(n == b'%' || (zone && (n == b' ' || host_url_byte(n)))) { return None; }
            decoded.push(n);
        } else if host_url_byte(b) || b >= 128 { decoded.push(b); } else { return None; }
    }
    // url.Parse unescapes the path and fragment but not the query.
    let tail = &rest[authority.len()..];
    let (path_query, fragment) = tail.split_once('#').unwrap_or((tail, ""));
    for field in [user, path_query.split_once('?').map_or(path_query, |(p,_)| p), fragment] {
        if field.as_bytes().iter().enumerate().any(|(i,b)| *b == b'%' && !field.as_bytes().get(i+1..i+3).is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))) { return None; }
    }
    let port = port.parse().unwrap_or_else(|_| if scheme.eq_ignore_ascii_case("https") { 443 } else if scheme.eq_ignore_ascii_case("http") { 80 } else { 0 });
    Some((String::from_utf8(decoded).ok()?, port))
}
fn host_url_byte(b: u8) -> bool { b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:[]<>\"".contains(&b) }

const SCOPE_INDEX: &str = "(task_id, kind, COALESCE(domain,''), COALESCE(CAST(net AS TEXT),''), COALESCE(company_id,0), COALESCE(value,''))";

async fn upsert_scope(conn: &mut AnyConnection, engine: Engine, ts: &TaskScope) -> Result<bool, DbError> {
    if ts.task_id <= 0 || ts.kind.is_empty() { return Ok(false); }
    let conflict = if ts.approved_by_operator {
        format!("ON CONFLICT {SCOPE_INDEX} DO UPDATE SET approved_by_operator=TRUE, source='manual', expanded=FALSE")
    } else { "ON CONFLICT DO NOTHING".into() };
    let sql = format!("INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason, expanded, approved_by_operator)
         VALUES ($1,$2,$3,NULLIF($4,''),{},NULLIF($6,''),$7,NULLIF($8,''),$9,$10) {conflict}", engine.cidr());
    let result = sqlx::query(&sql).bind(ts.task_id).bind(&ts.kind)
        .bind(ts.company_id.filter(|&id| id>0)).bind(&ts.domain).bind((!ts.net.is_empty()).then_some(ts.net.as_str()))
        .bind(&ts.value).bind(if ts.source.is_empty() { "auto" } else { &ts.source })
        .bind(&ts.reason).bind(!ts.approved_by_operator && ts.expanded).bind(ts.approved_by_operator)
        .execute(conn).await?;
    Ok(result.rows_affected() > 0)
}

/// Record conservative coverage implied by one explicitly inserted asset.
pub async fn add_auto_scope(pool: &DbPool, task_id: i64, asset_type: &str, domain: &str, raw_url: &str, ip: &str) -> Result<(), DbError> {
    if task_id <= 0 { return Ok(()); }
    let mut ts = TaskScope { task_id, ..Default::default() };
    match asset_type {
        "root_domain" | "subdomain" => { ts.domain = domain_key(domain); ts.kind = asset_type.into(); }
        "service" | "endpoint" => {
            let host = if domain.is_empty() { url_host_port(raw_url).map_or_else(String::new, |(h,_)| h) } else { domain.into() };
            let host = domain_key(&host);
            if !host.is_empty() && host.parse::<IpAddr>().is_err() { ts.domain = host; ts.kind = "subdomain".into(); }
            else if let Some(net) = ip_to_host_cidr(ip) { ts.net = net; ts.kind = "ip".into(); }
        }
        "ip" => if let Some(net) = ip_to_host_cidr(ip) { ts.net = net; ts.kind = "ip".into(); },
        _ => (),
    }
    if !ts.domain.is_empty() || !ts.net.is_empty() {
        let engine = Engine::detect(pool).await?;
        upsert_scope(&mut *pool.acquire().await?, engine, &ts).await?;
    }
    Ok(())
}

/// Approve scope and snapshot the company's approved inventory atomically.
pub async fn add_operator_scope(pool: &DbPool, task_id: i64, kind: &str, value: &str, reason: &str) -> Result<TaskScope, DbError> {
    let engine = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let ts = add_scope_internal(&mut tx, engine, TaskScope { task_id, kind: kind.into(), reason: reason.into(), source: "manual".into(), approved_by_operator: true, ..Default::default() }, value).await?;
    tx.commit().await?;
    Ok(ts)
}

/// Add coverage only. The source string never controls approval.
pub async fn add_agent_scope(pool: &DbPool, task_id: i64, kind: &str, value: &str, reason: &str, source: &str) -> Result<TaskScope, DbError> {
    let engine = Engine::detect(pool).await?;
    let mut conn = pool.acquire().await?;
    add_scope_internal(&mut conn, engine, TaskScope { task_id, kind: kind.into(), reason: reason.into(), source: if source.is_empty() { "agent" } else { source }.into(), ..Default::default() }, value).await
}

async fn add_scope_internal(conn: &mut AnyConnection, engine: Engine, mut ts: TaskScope, value: &str) -> Result<TaskScope, DbError> {
    if ts.task_id <= 0 { return Err(validation("task_id is required")); }
    let value = value.trim();
    if value.is_empty() { return Err(validation("value must not be empty")); }
    match ts.kind.as_str() {
        "company" => {
            let row = if let Ok(id) = value.parse::<i64>() {
                sqlx::query("SELECT id FROM companies WHERE id=$1").bind(id).fetch_optional(&mut *conn).await?
            } else {
                sqlx::query("SELECT id FROM companies WHERE nkey=$1").bind(normalize_keyword(value)).fetch_optional(&mut *conn).await?
            };
            ts.company_id = Some(row.ok_or_else(|| validation(format!("company does not exist: {value} (confirm with list_companies first, or create the company)")))?.try_get(0)?);
        }
        "root_domain" | "subdomain" => {
            let domain = domain_key(strip_host_port(value));
            ts.domain = if ts.kind == "root_domain" { registrable_domain(&domain)? } else { domain };
            if ts.domain.is_empty() { return Err(validation(format!("invalid {}: {value}", ts.kind.replace('_', " ")))); }
        }
        "ip" | "cidr" => {
            let net = if value.contains('/') { ts.kind = "cidr".into(); Network::parse(value) } else {
                ts.kind = "ip".into(); ip_to_host_cidr(strip_host_port(value)).as_deref().and_then(Network::parse)
            };
            ts.net = net.ok_or_else(|| validation(format!("invalid ip/cidr: {value}")))?.canonical();
        }
        "icp" => {
            ts.value = normalize_icp(value);
            if ts.value.is_empty() { return Err(validation("ICP must not be empty")); }
        }
        "keyword" => {
            ts.value = normalize_keyword(value);
            if ts.value.is_empty() { return Err(validation("company keyword must not be empty")); }
        }
        kind => return Err(validation(format!("unsupported kind: {kind} (company/root_domain/subdomain/ip/cidr/icp/keyword)"))),
    }
    if ts.source == "agent" { ts.expanded = is_scope_expansion(conn, &ts).await.unwrap_or(true); }
    upsert_scope(&mut *conn, engine, &ts).await?;
    if ts.approved_by_operator && ts.kind == "company" {
        if let Some(id) = ts.company_id { snapshot_company_egress(conn, ts.task_id, &[id]).await?; }
    }
    Ok(ts)
}

fn normalize_icp(s: &str) -> String { s.chars().filter(|c| !c.is_whitespace()).map(|c| c.to_lowercase().next().unwrap_or(c)).collect() }
fn normalize_keyword(s: &str) -> String { lower(&s.split_whitespace().collect::<Vec<_>>().join(" ")) }

async fn is_scope_expansion(conn: &mut AnyConnection, cand: &TaskScope) -> Result<bool, DbError> {
    let existing = scope_rows(&mut *conn, cand.task_id).await?;
    let mut declared = existing.iter().filter(|ts| ts.source != "auto").peekable();
    if declared.peek().is_none() { return Ok(false); }
    for ts in declared {
        if scope_row_covers(ts, cand) { return Ok(false); }
        if !cand.domain.is_empty() && ts.kind == "company" {
            if let Some(id) = ts.company_id.filter(|&id| id>0) {
                let rows = sqlx::query_scalar::<_, String>("SELECT domain FROM company_scope WHERE company_id=$1 AND kind='domain' AND domain IS NOT NULL")
                    .bind(id).fetch_all(&mut *conn).await;
                if rows.is_ok_and(|rows| rows.iter().any(|d| domain_under(&cand.domain, d))) { return Ok(false); }
            }
        }
    }
    Ok(true)
}
fn scope_row_covers(existing: &TaskScope, cand: &TaskScope) -> bool {
    match cand.kind.as_str() {
        "root_domain" | "subdomain" if !existing.domain.is_empty() && !cand.domain.is_empty() => match existing.kind.as_str() {
            "root_domain" => domain_under(&cand.domain, &existing.domain),
            "subdomain" => cand.domain == existing.domain,
            _ => false,
        },
        "ip" | "cidr" => Network::parse(&existing.net).zip(Network::parse(&cand.net)).is_some_and(|(e,c)| e.covers(c)),
        "company" => existing.kind == "company" && existing.company_id.is_some() && existing.company_id == cand.company_id,
        "icp" | "keyword" => existing.kind == cand.kind && equal_fold(&existing.value, &cand.value),
        _ => false,
    }
}

/// Remove the scope row and revoke its associated frozen company grants.
pub async fn delete_task_scope(pool: &DbPool, task_id: i64, scope_id: i64) -> Result<bool, DbError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let row = sqlx::query("DELETE FROM task_scope WHERE id=$1 AND task_id=$2 RETURNING kind, company_id")
        .bind(scope_id).bind(task_id).fetch_optional(&mut *tx).await?;
    let Some(row) = row else { return Ok(false); };
    if row.try_get::<String,_>(0)? == "company" {
        if let Some(id) = row.try_get::<Option<i64>,_>(1)? {
            sqlx::query("DELETE FROM task_scope_egress WHERE task_id=$1 AND company_id=$2")
                .bind(task_id).bind(id).execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    Ok(true)
}

pub async fn list_task_scope(pool: &DbPool, task_id: i64) -> Result<Vec<TaskScope>, DbError> { scope_rows(pool, task_id).await }
async fn scope_rows<'e>(ex: impl sqlx::Executor<'e, Database=sqlx::Any>, task_id: i64) -> Result<Vec<TaskScope>, DbError> {
    sqlx::query("SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
        COALESCE(CAST(ts.net AS TEXT),''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,''),
        CASE WHEN ts.expanded THEN 1 ELSE 0 END, CASE WHEN ts.approved_by_operator THEN 1 ELSE 0 END
        FROM task_scope ts LEFT JOIN companies c ON c.id=ts.company_id WHERE ts.task_id=$1 ORDER BY ts.id")
        .bind(task_id).fetch_all(ex).await?.iter().map(|r| {
            let company_id: i64 = r.try_get(2)?;
            Ok(TaskScope { id:r.try_get(0)?, task_id, kind:r.try_get(1)?, company_id:(company_id>0).then_some(company_id),
                company_name:r.try_get(3)?,domain:r.try_get(4)?,net:r.try_get(5)?,value:r.try_get(6)?,
                source:r.try_get(7)?,reason:r.try_get(8)?,expanded:r.try_get::<i64,_>(9)?!=0,approved_by_operator:r.try_get::<i64,_>(10)?!=0 })
        }).collect()
}

/// Non-positive and missing IDs keep coverage enabled. A failed query returns
/// an error; the caller retains Go's enabled-on-error behavior via `unwrap_or(true)`.
pub async fn coverage_enabled(pool: &DbPool, task_id: i64) -> Result<bool, DbError> {
    if task_id <= 0 { return Ok(true); }
    Ok(sqlx::query_scalar::<_,i64>("SELECT CASE WHEN COALESCE(coverage_enabled,TRUE) THEN 1 ELSE 0 END FROM tasks WHERE id=$1")
        .bind(task_id).fetch_optional(pool).await?.unwrap_or(1) != 0)
}

/// Internal operator-only inventory snapshot. Supply the transaction that
/// writes the company approvals (including the task-create path).
pub(crate) async fn snapshot_company_egress(conn: &mut AnyConnection, task_id: i64, ids: &[i64]) -> Result<(), DbError> {
    if task_id <= 0 || ids.is_empty() { return Ok(()); }
    let args = crate::foundation::in_list_args(ids.len());
    let sql = format!("INSERT INTO task_scope_egress(task_id, kind, value, company_id)
        SELECT $1, e.kind, e.value, e.company_id FROM (
          SELECT 'domain' AS kind, lower(trim(domain)) AS value, company_id FROM company_scope
          WHERE company_id IN ({args}) AND kind='domain' AND COALESCE(domain,'')<>'' AND approved_by_operator=TRUE
          UNION ALL
          SELECT 'cidr', CAST(net AS TEXT), company_id FROM company_scope
          WHERE company_id IN ({args}) AND kind IN ('ip','cidr') AND net IS NOT NULL AND approved_by_operator=TRUE
        ) e WHERE e.value<>'' ON CONFLICT DO NOTHING");
    let mut q = sqlx::query(&sql).bind(task_id);
    for id in ids { q = q.bind(id); }
    q.execute(conn).await?;
    Ok(())
}

pub async fn company_egress_for_task(pool: &DbPool, task_id: i64, company_id: i64) -> Result<Vec<ScopeEgress>, DbError> {
    sqlx::query("SELECT kind, value FROM task_scope_egress WHERE task_id=$1 AND company_id=$2 ORDER BY kind, value")
        .bind(task_id).bind(company_id).fetch_all(pool).await?.iter()
        .map(|r| Ok(ScopeEgress {kind:r.try_get(0)?, value:r.try_get(1)?})).collect()
}

/// Only approved, unexpanded scope and approved company snapshots grant egress.
pub async fn task_egress_grants(pool: &DbPool, task_id: i64) -> Result<Vec<ScopeEgress>, DbError> {
    if task_id <= 0 { return Ok(Vec::new()); }
    let rows = sqlx::query("SELECT kind, COALESCE(domain,''), COALESCE(CAST(net AS TEXT),''), COALESCE(value,''), COALESCE(company_id,0)
        FROM task_scope WHERE task_id=$1 AND approved_by_operator=TRUE AND COALESCE(expanded,FALSE)=FALSE")
        .bind(task_id).fetch_all(pool).await?;
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    let mut add = |kind: &str, value: &str| {
        let value = if kind == "domain" {
            let v = lower(value.trim());
            let v = v.strip_prefix("*.").unwrap_or(&v);
            v.strip_prefix('.').unwrap_or(v).into()
        } else { value.trim().to_owned() };
        if !value.is_empty() && seen.insert((kind=="domain", value.clone())) { out.push(ScopeEgress { kind:kind.into(), value }); }
    };
    let (mut companies, mut seen_company) = (Vec::new(), HashSet::new());
    for r in rows {
        let fields = (|| -> Result<_,sqlx::Error> { Ok((r.try_get::<String,_>(0)?, r.try_get::<String,_>(1)?, r.try_get::<String,_>(2)?, r.try_get::<String,_>(3)?, r.try_get::<i64,_>(4)?)) })();
        let Ok((kind, dom, net, val, id)) = fields else { continue; };
        match kind.as_str() {
            "company" if id > 0 && seen_company.insert(id) => companies.push(id),
            "domain" | "root_domain" | "subdomain" => add("domain", if dom.is_empty() { &val } else { &dom }),
            "cidr" | "ip" | "ip_range" => add("cidr", if net.is_empty() { &val } else { &net }),
            _ => (),
        }
    }
    for company in companies {
        for e in company_egress_for_task(pool, task_id, company).await? { add(&e.kind, &e.value); }
    }
    Ok(out)
}

// The coverage queries use PostgreSQL inet/cidr containment and the repository's
// try_inet() helper. Keep that predicate identical to the production Go query.
const DECLARED_SCOPE: &str = "(ts.source <> 'auto' OR EXISTS (
    SELECT 1 FROM task_scope d WHERE d.task_id = ts.task_id AND d.source <> 'auto' AND (
         (d.kind IN ('root_domain','subdomain') AND ts.domain IS NOT NULL
          AND (ts.domain = d.domain OR right(ts.domain, length(d.domain)+1) = '.' || d.domain))
      OR (d.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.net <<= d.net))))";
const ASSET_SCOPE: &str = "(
       (ts.kind='company' AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain' AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value)))";
const ASSET_LABEL: &str = "COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '')";
fn coverage_cte() -> String {
    format!("WITH target AS (
        SELECT DISTINCT a.id, a.type, {ASSET_LABEL} AS label FROM assets a
        JOIN task_scope ts ON ts.task_id=$1 AND {ASSET_SCOPE} AND {DECLARED_SCOPE}
    ), tested AS (
        SELECT DISTINCT ea.asset_id FROM exploration_anchors ea
        JOIN exploration_nodes en ON en.id=ea.node_id WHERE en.exploration_id=$2 AND en.kind='fact')")
}
fn context_coverage_cte() -> String {
    format!("WITH context_tasks AS (
        SELECT id AS task_id, exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL
        UNION ALL
        SELECT source.id, source.exploration_id FROM task_relations relation
        JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
        WHERE relation.task_id=$1
    ), tested AS (
        SELECT DISTINCT ea.asset_id FROM exploration_anchors ea
        JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
        JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
    ), target AS (
        SELECT DISTINCT a.id FROM assets a JOIN task_scope ts ON {ASSET_SCOPE}
        JOIN context_tasks ctx ON ctx.task_id=ts.task_id WHERE {DECLARED_SCOPE}
        UNION SELECT asset_id FROM tested)")
}

pub async fn task_coverage(pool: &DbPool, task_id: i64, exp_id: i64) -> Result<Coverage, DbError> {
    let mut coverage = Coverage {
        scope_rows: sqlx::query_scalar("SELECT count(*) FROM task_scope WHERE task_id=$1")
            .bind(task_id).fetch_one(pool).await.unwrap_or_default(),
        ..Default::default()
    };
    let sql = format!("{} SELECT t.type,count(*),count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) FROM target t GROUP BY t.type ORDER BY t.type", coverage_cte());
    for r in sqlx::query(&sql).bind(task_id).bind(exp_id).fetch_all(pool).await? {
        let counts = CoverageByType { asset_type:r.try_get(0)?,total:r.try_get(1)?,tested:r.try_get(2)? };
        coverage.denominator += counts.total;
        coverage.tested += counts.tested;
        coverage.by_type.push(counts);
    }
    if coverage.denominator > 0 { coverage.pct = Some(coverage.tested as f64 / coverage.denominator as f64); }
    Ok(coverage)
}

pub async fn list_untested_assets(pool: &DbPool, task_id: i64, exp_id: i64, asset_type: &str, limit: i64, offset: i64) -> Result<(Vec<CoverageAsset>, i64), DbError> {
    let cte = coverage_cte();
    let predicate = "t.id NOT IN (SELECT asset_id FROM tested)";
    let (filter, lim, off) = if asset_type.is_empty() { ("", 3, 4) } else { (" AND t.type=$3", 4, 5) };
    let sql = format!("{cte} SELECT count(*) FROM target t WHERE {predicate}{filter}");
    let mut count_query = sqlx::query_scalar(&sql).bind(task_id).bind(exp_id);
    if !asset_type.is_empty() { count_query = count_query.bind(asset_type); }
    let total = count_query.fetch_one(pool).await.unwrap_or_default();
    let sql = format!("{cte} SELECT t.id,t.type,t.label FROM target t WHERE {predicate}{filter} ORDER BY t.id LIMIT ${lim} OFFSET ${off}");
    let mut query = sqlx::query(&sql).bind(task_id).bind(exp_id);
    if !asset_type.is_empty() { query = query.bind(asset_type); }
    let rows = query.bind(if limit<=0 {10} else {limit}).bind(offset.max(0)).fetch_all(pool).await?;
    let rows = rows.iter().map(|r| Ok(CoverageAsset { id:r.try_get(0)?,asset_type:r.try_get(1)?,label:r.try_get(2)? })).collect::<Result<Vec<_>,DbError>>()?;
    Ok((rows,total))
}

fn host_port_of(node: &CoverageGraphNode) -> (String, i64) {
    let (mut host, mut port) = (node.domain.clone(), node.port);
    if host.is_empty() && !node.url.is_empty() {
        if let Some((h,p)) = url_host_port(&node.url) { host=lower(&h); if port==0 { port=p; } }
    }
    if host.is_empty() { host.clone_from(&node.ip); }
    (host,port)
}
fn coverage_node_label(n: &CoverageGraphNode) -> String {
    if n.kind == "app" && !n.app_name.is_empty() { return n.app_name.clone(); }
    [&n.url,&n.domain,&n.ip,&n.app_name,&n.root_domain].into_iter().find(|s| !s.is_empty()).unwrap_or(&n.key).clone()
}
fn placeholders(start: usize, count: usize) -> String {
    (start..start+count).map(|i| format!("${i}")).collect::<Vec<_>>().join(",")
}

/// Current task plus direct source context; the legacy exploration ID is unused.
pub async fn build_coverage_graph(pool: &DbPool, task_id: i64, _exp_id: i64) -> Result<CoverageGraphData, DbError> {
    let mut g = CoverageGraphData::default();
    if task_id <= 0 { return Ok(g); }
    let sql = format!("{} SELECT a.id,a.type,COALESCE(a.company_id,0),COALESCE(a.domain,''),
        COALESCE(a.root_domain,''),COALESCE(a.ip,''),COALESCE(a.url,''),COALESCE(a.port,0),
        COALESCE(a.service_type,''),COALESCE(a.app_name,''),COALESCE(a.page_title,''),COALESCE(a.status_code,0),
        CASE WHEN a.id IN (SELECT asset_id FROM tested) THEN 1 ELSE 0 END
        FROM assets a JOIN target t ON t.id=a.id ORDER BY a.id", context_coverage_cte());
    let rows = sqlx::query(&sql).bind(task_id).fetch_all(pool).await?;
    let (mut roots,mut subs,mut ips,mut services,mut svc_ports) = (HashMap::new(),HashMap::new(),HashMap::new(),HashMap::new(),HashMap::new());
    let (mut by_key,mut companies) = (HashSet::new(),BTreeSet::new());
    for r in rows {
        let id: i64 = r.try_get(0)?;
        let mut n = CoverageGraphNode { key:format!("a:{id}"),kind:r.try_get(1)?,asset_id:id,company_id:r.try_get(2)?,
            domain:r.try_get(3)?,root_domain:r.try_get(4)?,ip:r.try_get(5)?,url:r.try_get(6)?,port:r.try_get(7)?,
            service_type:r.try_get(8)?,app_name:r.try_get(9)?,page_title:r.try_get(10)?,status_code:r.try_get(11)?,
            tested:r.try_get::<i64,_>(12)?!=0,in_scope:true,..Default::default() };
        n.label = coverage_node_label(&n);
        match n.kind.as_str() {
            "root_domain" if !n.domain.is_empty() => { roots.insert(n.domain.clone(),n.key.clone()); }
            "subdomain" if !n.domain.is_empty() => { subs.insert(n.domain.clone(),n.key.clone()); }
            "ip" if !n.ip.is_empty() => { ips.insert(n.ip.clone(),n.key.clone()); }
            "service" => {
                let (host,port)=host_port_of(&n);
                if !host.is_empty() { svc_ports.insert((host.clone(),port),n.key.clone()); services.insert(host,n.key.clone()); }
            }
            _ => (),
        }
        if n.company_id > 0 { companies.insert(n.company_id); }
        by_key.insert(n.key.clone());
        g.nodes.push(n);
    }
    let missing: BTreeSet<_> = g.nodes.iter().filter(|n| n.kind=="subdomain" && !n.root_domain.is_empty() && !roots.contains_key(&n.root_domain)).map(|n| n.root_domain.clone()).collect();
    let mut root_rows = HashMap::new();
    if !missing.is_empty() {
        let sql=format!("SELECT domain,id,COALESCE(company_id,0) FROM assets WHERE type='root_domain' AND domain IN ({}) ORDER BY id", placeholders(1,missing.len()));
        let mut q=sqlx::query(&sql);
        for domain in &missing { q=q.bind(domain); }
        for r in q.fetch_all(pool).await? { root_rows.entry(r.try_get::<String,_>(0)?).or_insert((r.try_get::<i64,_>(1)?,r.try_get::<i64,_>(2)?)); }
    }
    for domain in missing {
        let (key,asset_id,company_id) = match root_rows.get(&domain) {
            Some(&(id,company)) if id>0 => (format!("a:{id}"),id,company),
            _ => (format!("r:{domain}"),0,0),
        };
        if company_id>0 { companies.insert(company_id); }
        roots.insert(domain.clone(),key.clone());
        if by_key.insert(key.clone()) { g.nodes.push(CoverageGraphNode { key,kind:"root_domain".into(),label:domain.clone(),domain,asset_id,company_id,..Default::default() }); }
    }
    if !companies.is_empty() {
        let sql=format!("SELECT id,name FROM companies WHERE id IN ({}) ORDER BY id", placeholders(1,companies.len()));
        let mut q=sqlx::query(&sql);
        for id in companies { q=q.bind(id); }
        for r in q.fetch_all(pool).await? {
            let id: i64=r.try_get(0)?;
            let key=format!("c:{id}");
            if by_key.insert(key.clone()) { g.nodes.push(CoverageGraphNode { key,kind:"company".into(),company_id:id,label:r.try_get(1)?,..Default::default() }); }
        }
    }
    for n in &g.nodes {
        let company_key = format!("c:{}",n.company_id);
        let parent = match n.kind.as_str() {
            "subdomain" => roots.get(&n.root_domain),
            "root_domain" | "app" | "ip" if n.company_id>0 && by_key.contains(&company_key) => Some(&company_key),
            "service" => subs.get(&n.domain).or_else(|| ips.get(&n.ip)).or_else(|| roots.get(&n.root_domain)),
            "endpoint" => {
                let (host,port)=host_port_of(n);
                svc_ports.get(&(host.clone(),port)).or_else(|| services.get(&host)).or_else(|| subs.get(&host))
                    .or_else(|| subs.get(&n.domain)).or_else(|| ips.get(&host)).or_else(|| ips.get(&n.ip)).or_else(|| roots.get(&n.root_domain))
            }
            _ => None,
        };
        if let Some(p)=parent.filter(|p| **p != n.key) { g.edges.push(CoverageGraphEdge { src:n.key.clone(),dst:p.clone() }); }
    }
    Ok(g)
}

const PIN_SCOPE: &str = "COALESCE(task_id,0)=$1 AND COALESCE(conversation_id,0)=$2";
const PENDING_SCOPE: &str = "COALESCE(task_id,'')=$1 AND COALESCE(conversation_id,0)=$2";
const OPEN_TARGET: &str = "status='pending' AND target_key IS NOT NULL";
const TURBO_NOT_APPLIED: &str = "turbo does not decide this request";

fn validate_scope(s: TargetScopeRef) -> Result<(), DbError> {
    if (s.task_id>0)==(s.conversation_id>0) {
        return Err(validation(format!("target scope must name one task or one conversation, got task {} and conversation {}", s.task_id,s.conversation_id)));
    }
    Ok(())
}
fn pending_scope(s: TargetScopeRef) -> (Option<String>,Option<i64>) {
    if s.task_id>0 { (Some(s.task_id.to_string()),None) } else { (None,Some(s.conversation_id)) }
}
fn pin_columns(engine: Engine) -> String {
    let ips = if engine.pg { "CAST(array_to_json(pinned_ips) AS TEXT)" } else { "pinned_ips" };
    format!("id, task_id, conversation_id, host, CAST(port AS BIGINT), CAST(version AS BIGINT), {ips}, resolver,
        CAST(resolved_at AS TEXT), status, intercept_id, decided_by, decided_from,
        CASE WHEN name_only_effective THEN 1 ELSE 0 END, CAST(revoked_at AS TEXT), revoked_reason, CAST(created_at AS TEXT)")
}
fn scan_pin(r: &AnyRow) -> Result<TargetPin, DbError> {
    Ok(TargetPin { id:r.try_get(0)?,task_id:r.try_get(1)?,conversation_id:r.try_get(2)?,host:r.try_get(3)?,port:r.try_get(4)?,version:r.try_get(5)?,
        pinned_ips:decode_json(&r.try_get::<String,_>(6)?)?,resolver:r.try_get(7)?,resolved_at:timestamp(r,8)?,status:r.try_get(9)?,
        intercept_id:r.try_get(10)?,decided_by:r.try_get(11)?,decided_from:r.try_get(12)?,name_only_effective:r.try_get::<i64,_>(13)?!=0,
        revoked_at:optional_timestamp(r,14)?,revoked_reason:r.try_get(15)?,created_at:timestamp(r,16)? })
}

/// Exact port first, then the host's port-zero pin. The address sets are not merged.
pub async fn active_target_pins(pool: &DbPool, scope: TargetScopeRef, host: &str, port: i64) -> Result<Vec<TargetPin>, DbError> {
    validate_scope(scope)?;
    let columns=pin_columns(Engine::detect(pool).await?);
    sqlx::query(&format!("SELECT {columns} FROM target_pins WHERE {PIN_SCOPE} AND host=$3 AND port IN ($4,0) AND status='active' ORDER BY port DESC"))
        .bind(scope.task_id).bind(scope.conversation_id).bind(host).bind(port).fetch_all(pool).await?.iter().map(scan_pin).collect()
}

pub async fn list_target_pins(pool: &DbPool, scope: TargetScopeRef) -> Result<Vec<TargetPin>, DbError> {
    validate_scope(scope)?;
    let columns=pin_columns(Engine::detect(pool).await?);
    sqlx::query(&format!("SELECT {columns} FROM target_pins WHERE {PIN_SCOPE} ORDER BY id DESC"))
        .bind(scope.task_id).bind(scope.conversation_id).fetch_all(pool).await?.iter().map(scan_pin).collect()
}

pub async fn revoke_target_pin(pool: &DbPool, scope: TargetScopeRef, pin_id: i64) -> Result<Option<TargetPin>, DbError> {
    validate_scope(scope)?;
    let columns=pin_columns(Engine::detect(pool).await?);
    sqlx::query(&format!("UPDATE target_pins SET status='revoked',revoked_at=CURRENT_TIMESTAMP,revoked_reason=$4 WHERE {PIN_SCOPE} AND id=$3 AND status='active'"))
        .bind(scope.task_id).bind(scope.conversation_id).bind(pin_id).bind(TARGET_PIN_REVOKED_BY_OPERATOR).execute(pool).await?;
    sqlx::query(&format!("SELECT {columns} FROM target_pins WHERE {PIN_SCOPE} AND id=$3"))
        .bind(scope.task_id).bind(scope.conversation_id).bind(pin_id).fetch_optional(pool).await?.as_ref().map(scan_pin).transpose()
}

/// Call inside the task deletion transaction.
pub async fn revoke_task_pins(conn: &mut AnyConnection, task_id: i64) -> Result<(),DbError> {
    sqlx::query("UPDATE target_pins SET status='revoked',revoked_at=CURRENT_TIMESTAMP,revoked_reason=$2 WHERE task_id=$1 AND status='active'")
        .bind(task_id).bind(TARGET_PIN_REVOKED_TASK_DELETED).execute(conn).await?;
    Ok(())
}

/// Call inside the conversation deletion transaction.
pub async fn revoke_conversation_pins(conn: &mut AnyConnection, ids: &[i64]) -> Result<(),DbError> {
    if ids.is_empty() { return Ok(()); }
    let sql=format!("UPDATE target_pins SET status='revoked',revoked_at=CURRENT_TIMESTAMP,revoked_reason=$1 WHERE conversation_id IN ({}) AND status='active'", placeholders(2,ids.len()));
    let mut q=sqlx::query(&sql).bind(TARGET_PIN_REVOKED_CONVERSATION_DELETE);
    for id in ids { q=q.bind(id); }
    q.execute(conn).await?;
    Ok(())
}

fn decision_patch(action: &str, reason: &str, execution: &str) -> Value {
    json!({"effective_action":action,"decision_reason":reason,"execution_status":execution})
}
fn json_concat(mut old: Value, patch: Value) -> Value {
    if let (Some(old_obj),Some(new_obj)) = (old.as_object_mut(),patch.as_object()) {
        old_obj.extend(new_obj.clone());
        old
    } else if let Value::Array(mut arr) = old {
        arr.push(patch);
        Value::Array(arr)
    } else { json!([old,patch]) }
}

async fn deny_locked_target(conn: &mut AnyConnection, engine: Engine, id: i64, raw: Option<&str>, reason: &str, gate_close: bool) -> Result<(),DbError> {
    let audit = if let Some(raw) = raw {
        let mut old: Value=decode_json(raw)?;
        let mut patch=decision_patch("deny",reason,"not_executed");
        if gate_close {
            let mut targets = match old.get("targets") {
                None => Vec::new(), Some(Value::Array(v)) => v.clone(), Some(_) => return Err(invalid_data("audit targets are not an array")),
            };
            for t in &mut targets { *t=json_concat(std::mem::take(t),json!({"outcome":"denied"})); }
            patch["targets"]=Value::Array(targets);
            if let Some(obj)=old.as_object_mut() { obj.remove("approver"); obj.remove("approver_addr"); }
            if let Some(items)=old.as_array_mut() { items.retain(|v| v != "approver" && v != "approver_addr"); }
        }
        Some(json_concat(old,patch).to_string())
    } else { None };
    let sql=format!("UPDATE intercept_pending SET status='denied', decided_at=CURRENT_TIMESTAMP, decided_by='system', audit={} WHERE id=$1 AND {OPEN_TARGET}",engine.json("$2"));
    sqlx::query(&sql).bind(id).bind(audit).execute(conn).await?;
    Ok(())
}

/// Deleting a task denies only its open target requests. Caller holds the task
/// row lock and supplies its transaction, in the same order as approval.
pub async fn settle_task_target_requests(pool: &DbPool, conn: &mut AnyConnection, task_id: i64) -> Result<(), DbError> {
    // Determine backend on the existing connection without checkout or an
    // erroring catalog query that would abort the caller's PG transaction.
    let engine = Engine { pg: conn.backend_name() == "PostgreSQL" };
    let _ = pool;
    let sql=format!("SELECT id, CAST(audit AS TEXT) FROM intercept_pending WHERE COALESCE(task_id,'')=$1 AND {OPEN_TARGET} ORDER BY id{}",engine.lock());
    for r in sqlx::query(&sql).bind(task_id.to_string()).fetch_all(&mut *conn).await? {
        let audit: Option<String>=r.try_get(1)?;
        deny_locked_target(conn,engine,r.try_get(0)?,audit.as_deref(),"task deleted",false).await?;
    }
    Ok(())
}

/// Settle only open target requests in this scope; classic asks stay pending.
pub async fn close_target_requests(pool: &DbPool, scope: TargetScopeRef, reason: &str) -> Result<Vec<i64>, DbError> {
    validate_scope(scope)?;
    let engine=Engine::detect(pool).await?;
    let mut conn=pool.acquire().await?;
    let mut tx=conn.begin().await?;
    let sql=format!("SELECT id, CAST(audit AS TEXT) FROM intercept_pending WHERE {PENDING_SCOPE} AND {OPEN_TARGET} ORDER BY id{}",engine.lock());
    let rows=sqlx::query(&sql).bind(pending_scope(scope).0.unwrap_or_default()).bind(scope.conversation_id).fetch_all(&mut *tx).await?;
    let mut ids=Vec::with_capacity(rows.len());
    for r in rows {
        let id=r.try_get(0)?;
        let audit: Option<String>=r.try_get(1)?;
        deny_locked_target(&mut tx,engine,id,audit.as_deref(),reason,true).await?;
        ids.push(id);
    }
    tx.commit().await?;
    Ok(ids)
}

fn tool_input(input: &[u8]) -> Result<&str,DbError> {
    if input.is_empty() { return Ok("{}"); }
    let text=std::str::from_utf8(input).map_err(invalid_data)?;
    decode_json::<Value>(text)?;
    Ok(text)
}
fn audit_json(audit: Option<&InterceptAudit>) -> Result<Option<String>,DbError> {
    audit.map(serde_json::to_string).transpose().map_err(invalid_data)
}

/// Returns (id, created). ID zero means the conflicting request was decided
/// before the readback; retry from pin lookup.
pub async fn find_or_create_target_request(pool: &DbPool, r: &TargetRequest) -> Result<(i64,bool),DbError> {
    validate_scope(r.scope)?;
    let engine=Engine::detect(pool).await?;
    let (task,conv)=pending_scope(r.scope);
    let key=target_key(&r.host,r.port);
    let sql=format!("INSERT INTO intercept_pending(rule_id,conversation_id,task_id,agent_name,tool_name,tool_input,reason,decision_source,audit,target_key)
        VALUES ($1,$2,$3,$4,$5,{},$7,'target',{},$9)
        ON CONFLICT (COALESCE(task_id,''),COALESCE(conversation_id,0),target_key) WHERE {OPEN_TARGET} DO NOTHING RETURNING id",engine.json("$6"),engine.json("$8"));
    let row=sqlx::query_scalar(&sql).bind((r.rule_id!=0).then_some(r.rule_id)).bind(conv).bind(task.as_deref()).bind(&r.agent_name).bind(&r.tool_name)
        .bind(tool_input(&r.tool_input)?).bind(&r.reason).bind(audit_json(r.audit.as_ref())?).bind(&key).fetch_optional(pool).await?;
    if let Some(id)=row { return Ok((id,true)); }
    let sql=format!("SELECT id FROM intercept_pending WHERE {PENDING_SCOPE} AND target_key=$3 AND status='pending'");
    let id=sqlx::query_scalar(&sql).bind(task.unwrap_or_default()).bind(r.scope.conversation_id).bind(key).fetch_optional(pool).await?.unwrap_or_default();
    Ok((id,false))
}

pub async fn target_request_key(pool: &DbPool, id: i64) -> Result<String,DbError> {
    Ok(sqlx::query_scalar("SELECT COALESCE(target_key,'') FROM intercept_pending WHERE id=$1").bind(id).fetch_optional(pool).await?.unwrap_or_default())
}

pub async fn resolve_target_request(pool: &DbPool, id: i64, allowed: bool, approver: &str, remote_addr: &str) -> Result<(Option<TargetPin>,bool),DbError> {
    resolve_target_request_with(pool,id,allowed,approver,remote_addr,None).await
}

/// Approval may use addresses resolved after a name-only approval. Displayed
/// addresses take precedence. An empty list never becomes an active pin.
pub async fn resolve_target_request_with(pool: &DbPool, id: i64, allowed: bool, approver: &str, remote_addr: &str, resolved: Option<&TargetAddresses>) -> Result<(Option<TargetPin>,bool),DbError> {
    resolve_target(pool,id,allowed,DecisionActor::Human{approver,remote_addr},resolved).await
}

/// Turbo can only allow its own task's non-human-only request while still on.
pub async fn resolve_target_request_turbo(pool: &DbPool, id: i64, resolved: Option<&TargetAddresses>) -> Result<(Option<TargetPin>,bool),DbError> {
    resolve_target(pool,id,true,DecisionActor::Turbo,resolved).await
}

enum DecisionActor<'a> { Human { approver: &'a str, remote_addr: &'a str }, Turbo }
fn request_task_id(id: i64, task: &str) -> Result<i64,DbError> {
    task.parse().map_err(|e| validation(format!("target request {id}: task id {task:?}: {e}")))
}

async fn resolve_target(pool: &DbPool, id: i64, allowed: bool, by: DecisionActor<'_>, resolved: Option<&TargetAddresses>) -> Result<(Option<TargetPin>,bool),DbError> {
    let turbo=matches!(by,DecisionActor::Turbo);
    let engine=Engine::detect(pool).await?;
    let mut conn=pool.acquire().await?;
    let mut tx=conn.begin().await?;
    let Some(initial_task)=sqlx::query_scalar::<_,Option<String>>(&format!("SELECT task_id FROM intercept_pending WHERE id=$1 AND {OPEN_TARGET}"))
        .bind(id).fetch_optional(&mut *tx).await? else { return Ok((None,false)); };
    if turbo && initial_task.is_none() { return Err(validation(TURBO_NOT_APPLIED)); }
    let (mut task_gate,mut task_turbo)=(true,false);
    if allowed {
        if let Some(task)=initial_task.as_deref() {
            // Lock the task before the pending row, matching task deletion.
            let sql=format!("SELECT CASE WHEN target_gate THEN 1 ELSE 0 END,CASE WHEN turbo THEN 1 ELSE 0 END FROM tasks WHERE id=$1 AND deleted_at IS NULL{}",engine.lock());
            let row=sqlx::query(&sql).bind(request_task_id(id,task)?).fetch_optional(&mut *tx).await?;
            (task_gate,task_turbo)=match row { Some(r)=>(r.try_get::<i64,_>(0)?!=0,r.try_get::<i64,_>(1)?!=0),None=>(false,false) };
        }
    }
    let sql=format!("SELECT task_id, conversation_id, CAST(audit AS TEXT) FROM intercept_pending WHERE id=$1 AND {OPEN_TARGET}{}",engine.lock());
    let Some(row)=sqlx::query(&sql).bind(id).fetch_optional(&mut *tx).await? else { return Ok((None,false)); };
    let task: Option<String>=row.try_get(0)?;
    let conversation: Option<i64>=row.try_get(1)?;
    let raw: Option<String>=row.try_get(2)?;
    if turbo && !(task.is_some() && task_turbo) { return Err(validation(TURBO_NOT_APPLIED)); }
    if allowed && task.is_some() && !task_gate {
        deny_locked_target(&mut tx,engine,id,raw.as_deref(),TARGET_GATE_DISABLED_REASON,true).await?;
        tx.commit().await?;
        return Err(validation(ERR_TARGET_GATE_DISABLED));
    }
    let mut audit: InterceptAudit=raw.as_deref().map(decode_json::<Option<InterceptAudit>>).transpose()?.flatten().unwrap_or_default();
    if turbo && audit.human_only { return Err(validation(TURBO_NOT_APPLIED)); }
    let (actor,who,pin_approver,approver,remote)=match by {
        DecisionActor::Human{approver,remote_addr}=>("human","user",approver,approver,remote_addr),
        DecisionActor::Turbo=>("turbo","Turbo","turbo","",""),
    };
    let mut pin=None;
    let (status,action,reason,execution)=if allowed {
        let targets=audit.targets.as_mut().map(Vec::as_mut_slice).unwrap_or_default();
        let [target]=targets else { return Err(validation(format!("target request {id} records {} targets, want 1",targets.len()))); };
        let reason=if target.resolved_ips.as_ref().is_none_or(Vec::is_empty) && resolved.is_some() {
            if let Some(r)=resolved { target.resolved_ips=Some(r.ips.clone()); target.resolver.clone_from(&r.resolver); target.resolved_at=Some(r.resolved_at); }
            format!("{who} approved the target by name; the addresses it resolved to after the approval were pinned")
        } else { format!("{who} approved the target; the displayed addresses were pinned") };
        let scope=TargetScopeRef { task_id:task.as_deref().map(|t|request_task_id(id,t)).transpose()?.unwrap_or_default(),conversation_id:conversation.unwrap_or_default() };
        pin=Some(write_target_pin(&mut tx,engine,scope,id,target,(pin_approver,remote)).await?);
        ("allowed","allow",reason,if audit.merged_ask && audit.correlation=="exact" {"awaiting_result"} else {"unknown"})
    } else {
        if let Some([target])=audit.targets.as_deref_mut() { target.outcome="denied".into(); }
        ("denied","deny","user rejected the target; nothing was pinned".into(),"not_executed")
    };
    let mut patch=decision_patch(action,&reason,execution);
    patch["targets"]=json!(audit.targets);
    if !approver.is_empty() { patch["approver"]=json!(approver); }
    if !remote.is_empty() { patch["approver_addr"]=json!(remote); }
    let old=raw.as_deref().map(decode_json).transpose()?.unwrap_or_else(||json!({}));
    let sql=format!("UPDATE intercept_pending SET status=$2,decided_at=CURRENT_TIMESTAMP,decided_by=$4,audit={} WHERE id=$1",engine.json("$3"));
    sqlx::query(&sql).bind(id).bind(status).bind(json_concat(old,patch).to_string()).bind(actor).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((pin,true))
}

async fn write_target_pin(conn: &mut AnyConnection, engine: Engine, scope: TargetScopeRef, id: i64, t: &mut InterceptTarget, by: (&str,&str)) -> Result<TargetPin,DbError> {
    validate_scope(scope)?;
    let version: i64=sqlx::query_scalar(&format!("SELECT CAST(COALESCE(max(version),0) AS BIGINT)+1 FROM target_pins WHERE {PIN_SCOPE} AND host=$3 AND port=$4"))
        .bind(scope.task_id).bind(scope.conversation_id).bind(&t.host).bind(t.port).fetch_one(&mut *conn).await?;
    let mut ips:BTreeSet<String>=t.resolved_ips.iter().flatten().filter(|ip| !ip.is_empty()).cloned().collect();
    if ips.is_empty() { return Err(validation(ERR_TARGET_PIN_EMPTY)); }
    let columns=pin_columns(engine);
    let sql=format!("SELECT {columns} FROM target_pins WHERE {PIN_SCOPE} AND host=$3 AND port=$4 AND status='active'{}",engine.lock());
    if let Some(row)=sqlx::query(&sql).bind(scope.task_id).bind(scope.conversation_id).bind(&t.host).bind(t.port).fetch_optional(&mut *conn).await? {
        let prev=scan_pin(&row)?;
        ips.extend(prev.pinned_ips);
        sqlx::query("UPDATE target_pins SET status='superseded' WHERE id=$1").bind(prev.id).execute(&mut *conn).await?;
    }
    let ips=serde_json::to_string(&ips).map_err(invalid_data)?;
    let ips_expr=if engine.pg { "ARRAY(SELECT jsonb_array_elements_text(CAST(CAST($6 AS TEXT) AS JSONB)))" } else { "$6" };
    let resolved=t.resolved_at.filter(|dt| !(dt.year()==1 && dt.timestamp()==-62_135_596_800 && dt.timestamp_subsec_nanos()==0)).unwrap_or_else(Utc::now);
    let resolved=resolved.format("%Y-%m-%d %H:%M:%S%.f").to_string();
    let sql=format!("INSERT INTO target_pins(task_id,conversation_id,host,port,version,pinned_ips,resolver,resolved_at,intercept_id,decided_by,decided_from,name_only_effective)
        VALUES ($1,$2,$3,$4,$5,{ips_expr},$7,{},$9,$10,$11,$12) RETURNING {columns}",engine.resolved_at());
    let pin=scan_pin(&sqlx::query(&sql).bind((scope.task_id>0).then_some(scope.task_id)).bind((scope.task_id<=0).then_some(scope.conversation_id))
        .bind(&t.host).bind(t.port).bind(version).bind(ips).bind(&t.resolver).bind(resolved).bind(id).bind(by.0).bind(by.1)
        .bind(t.name_only_effective).fetch_one(conn).await?)?;
    t.outcome="pinned".into();
    t.pin_id=pin.id;
    t.pin_version=pin.version;
    t.pinned_ips.clone_from(&pin.pinned_ips);
    Ok(pin)
}

/// Record an already-decided system row without opening an ask or writing a pin.
pub async fn log_target_decision(pool: &DbPool, r: &TargetDecision) -> Result<i64,DbError> {
    validate_scope(r.scope)?;
    let engine=Engine::detect(pool).await?;
    let (task,conv)=pending_scope(r.scope);
    let sql=format!("INSERT INTO intercept_pending(conversation_id,task_id,agent_name,tool_name,tool_input,status,reason,decided_at,decision_source,audit,decided_by)
        VALUES ($1,$2,$3,$4,{},$6,$7,CURRENT_TIMESTAMP,'target',{},'system') RETURNING id",engine.json("$5"),engine.json("$8"));
    Ok(sqlx::query_scalar(&sql).bind(conv).bind(task).bind(&r.agent_name).bind(&r.tool_name).bind(tool_input(&r.tool_input)?)
        .bind(&r.status).bind(&r.reason).bind(audit_json(r.audit.as_ref())?).fetch_one(pool).await?)
}

pub async fn target_exemptions(pool: &DbPool) -> Result<(Vec<TargetExemption>,String),DbError> {
    let raw=sqlx::query_scalar::<_,String>("SELECT value FROM settings WHERE key=$1").bind(SETTING_TARGET_EXEMPT_HOSTS).fetch_optional(pool).await?;
    match raw {
        None=>Ok((Vec::new(),String::new())),
        Some(raw)=>{
            let list:Option<Vec<TargetExemption>>=serde_json::from_str(&raw).map_err(|e| invalid_data(format!("stored target-gate exemption list: {e}")))?;
            Ok((list.unwrap_or_default(),raw))
        }
    }
}

pub async fn replace_target_exemptions(pool: &DbPool, list: &[TargetExemption], changed_by: &str, digest: &str) -> Result<(),DbError> {
    let engine=Engine::detect(pool).await?;
    let after=serde_json::to_string(list).map_err(invalid_data)?;
    let mut conn=pool.acquire().await?;
    let mut tx=conn.begin().await?;
    let before=sqlx::query_scalar::<_,String>(&format!("SELECT value FROM settings WHERE key=$1{}",engine.lock()))
        .bind(SETTING_TARGET_EXEMPT_HOSTS).fetch_optional(&mut *tx).await?.filter(|s| serde_json::from_str::<Value>(s).is_ok());
    sqlx::query("INSERT INTO settings(key,value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value,updated_at=CURRENT_TIMESTAMP")
        .bind(SETTING_TARGET_EXEMPT_HOSTS).bind(&after).execute(&mut *tx).await?;
    let sql=format!("INSERT INTO target_gate_exemption_log(changed_by,before,after,digest) VALUES ($1,{},{},$4)",engine.json("$2"),engine.json("$3"));
    sqlx::query(&sql).bind(changed_by).bind(before).bind(after).bind(digest).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn list_target_exemption_log(pool: &DbPool, limit: i64) -> Result<Vec<TargetExemptionChange>,DbError> {
    sqlx::query("SELECT id,CAST(changed_at AS TEXT),changed_by,CAST(before AS TEXT),CAST(after AS TEXT),digest FROM target_gate_exemption_log ORDER BY id DESC LIMIT $1")
        .bind(limit).fetch_all(pool).await?.iter().map(|r| {
            let parse = |i| -> Result<Option<Value>,DbError> { r.try_get::<Option<String>,usize>(i)?.as_deref().map(decode_json).transpose() };
            Ok(TargetExemptionChange { id:r.try_get(0)?,changed_at:timestamp(r,1)?,changed_by:r.try_get(2)?,before:parse(3)?,after:parse(4)?,digest:r.try_get(5)? })
        }).collect()
}

/// Startup seed. Never changes an existing operator-owned value.
pub async fn seed_target_gate_exemptions(pool: &DbPool) -> Result<(),DbError> {
    const FLAG:&str="target_gate_exempt_seed_v1";
    if sqlx::query_scalar::<_,String>("SELECT value FROM settings WHERE key=$1").bind(FLAG).fetch_optional(pool).await?.as_deref()==Some("done") {return Ok(());}
    let items=[("pypi.org",443,"[built-in] Python package index"),("files.pythonhosted.org",443,"[built-in] Python package files"),
        ("registry.npmjs.org",443,"[built-in] npm registry"),("deb.debian.org",80,"[built-in] Debian packages"),("deb.debian.org",443,"[built-in] Debian packages")];
    let raw=serde_json::to_string(&items.map(|(h,p,n)|TargetExemption { host:h.into(),port:p,note:n.into() })).map_err(invalid_data)?;
    sqlx::query("INSERT INTO settings(key,value) VALUES ($1,$2) ON CONFLICT (key) DO NOTHING").bind(SETTING_TARGET_EXEMPT_HOSTS).bind(raw).execute(pool).await?;
    sqlx::query("INSERT INTO settings(key,value) VALUES ($1,'done') ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value,updated_at=CURRENT_TIMESTAMP")
        .bind(FLAG).execute(pool).await?;
    Ok(())
}

pub async fn get_target_gate_posture(pool: &DbPool) -> Result<TargetGatePosture, DbError> {
    let r = sqlx::query("SELECT COUNT(*) FILTER (WHERE target_gate=FALSE),
        COUNT(*) FILTER (WHERE target_gate=FALSE AND target_gate_opt_out), COUNT(*) FILTER (WHERE turbo),
        CAST(CURRENT_TIMESTAMP AS TEXT) FROM tasks WHERE deleted_at IS NULL AND status NOT IN ('done','failed','timeout')")
        .fetch_one(pool).await?;
    Ok(TargetGatePosture { ungated_unfinished_tasks:r.try_get(0)?, explicit_opt_out_tasks:r.try_get(1)?, turbo_unfinished_tasks:r.try_get(2)?, observed_at:timestamp(&r,3)? })
}
