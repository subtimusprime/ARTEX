//! Standalone findings, asset hierarchy, cross-task dedup pool and manual retests.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use artex_core::findings::*;
use artex_core::foundation::REL_DERIVED_FROM;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::any::{AnyArguments, AnyRow};
use sqlx::query::Query;
use sqlx::{Acquire, Any, AnyConnection, Row};

use crate::foundation::{detect_engine, parse_db_ts, DbError, DbPool};

type Result<T> = std::result::Result<T, DbError>;

#[derive(Clone, Copy)]
struct Dialect {
    pg: bool,
}
impl Dialect {
    async fn of(pool: &DbPool) -> Result<Self> {
        Ok(Self {
            pg: detect_engine(pool).await? == "postgres",
        })
    }
    fn json(self, param: &str) -> String {
        if self.pg {
            format!("CAST({param} AS JSONB)")
        } else {
            param.into()
        }
    }
    fn lock(self) -> &'static str {
        if self.pg {
            " FOR UPDATE"
        } else {
            ""
        }
    }
}

fn ts(row: &AnyRow, i: usize) -> Result<DateTime<Utc>> {
    parse_db_ts(&row.try_get::<String, _>(i)?)
}
fn optional_ts(row: &AnyRow, i: usize) -> Result<Option<DateTime<Utc>>> {
    row.try_get::<Option<String>, _>(i)?
        .as_deref()
        .map(parse_db_ts)
        .transpose()
}
fn parse_json<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| DbError::Migration(format!("findings JSON: {e}")))
}
fn decode_ids(row: &AnyRow, i: usize) -> Result<Vec<i64>> {
    Ok(serde_json::from_str(&row.try_get::<String, _>(i)?).unwrap_or_default())
}

#[derive(Clone)]
enum Param {
    Int(i64),
    Text(String),
}
#[derive(Default, Clone)]
struct Params(Vec<Param>);
impl Params {
    fn push(&mut self, value: Param) -> String {
        self.0.push(value);
        format!("${}", self.0.len())
    }
    fn int(&mut self, value: i64) -> String {
        self.push(Param::Int(value))
    }
    fn text(&mut self, value: impl Into<String>) -> String {
        self.push(Param::Text(value.into()))
    }
    fn query<'a>(&self, sql: &'a str) -> Query<'a, Any, AnyArguments<'a>> {
        self.0
            .iter()
            .fold(sqlx::query(sql), |query, arg| match arg {
                Param::Int(v) => query.bind(*v),
                Param::Text(v) => query.bind(v.clone()),
            })
    }
}

const FINDING_FROM: &str = " FROM findings f LEFT JOIN tasks t ON f.task_id=t.id";
const SEVERITY_ORDER: &str = "CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";
const FINDING_COLS: &str = "f.id,f.task_id,f.node_id,f.vulnclass,COALESCE(f.name,''),f.severity,f.summary,
    f.evidence,f.worker,CAST(f.asset_ids AS TEXT),COALESCE(f.status,'pending'),COALESCE(f.report_state,'none'),
    CAST(f.created_at AS TEXT),COALESCE(t.description,''),f.evidence_version,f.report_evidence_version,
    CAST(f.poe_level AS BIGINT),COALESCE(f.verification_status,'unverified'),COALESCE(f.verification_note,''),
    f.counterevidence,f.confidence_rationale,(SELECT COUNT(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id)";
const REPORT_COL: &str = ",COALESCE(f.report,'')";

fn finding(row: &AnyRow, include_report: bool) -> Result<DbFinding> {
    Ok(DbFinding {
        id: row.try_get(0)?,
        task_id: row.try_get(1)?,
        node_id: row.try_get(2)?,
        vuln_class: row.try_get(3)?,
        name: row.try_get(4)?,
        severity: row.try_get(5)?,
        summary: row.try_get(6)?,
        evidence: row.try_get(7)?,
        worker: row.try_get(8)?,
        asset_ids: decode_ids(row, 9)?,
        status: row.try_get(10)?,
        report_state: row.try_get(11)?,
        created_at: ts(row, 12)?,
        task_description: row.try_get(13)?,
        evidence_version: row.try_get(14)?,
        report_evidence_version: row.try_get(15)?,
        poe_level: row.try_get(16)?,
        verification_status: row.try_get(17)?,
        verification_note: row.try_get(18)?,
        counterevidence: row.try_get(19)?,
        confidence_rationale: row.try_get(20)?,
        traffic_count: row.try_get(21)?,
        report: if include_report {
            row.try_get(22)?
        } else {
            String::new()
        },
        traffic_bindings: Vec::new(),
    })
}

/// Insert a standalone finding. Nonpositive task/node IDs are stored as NULL.
#[allow(clippy::too_many_arguments)] // Keep the Go input contract for this port.
pub async fn add_finding(
    pool: &DbPool,
    task_id: i64,
    node_id: i64,
    vuln_class: &str,
    name: &str,
    severity: &str,
    summary: &str,
    evidence: &str,
    worker: &str,
    asset_ids: &[i64],
) -> Result<i64> {
    let json_param = Dialect::of(pool).await?.json("$9");
    let sql = format!("INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,{json_param}) RETURNING id");
    Ok(sqlx::query_scalar(&sql)
        .bind((task_id > 0).then_some(task_id))
        .bind((node_id > 0).then_some(node_id))
        .bind(vuln_class)
        .bind(name)
        .bind(severity)
        .bind(summary)
        .bind(evidence)
        .bind(worker)
        .bind(json!(asset_ids).to_string())
        .fetch_one(pool)
        .await?)
}

pub async fn get_finding(pool: &DbPool, id: i64) -> Result<Option<DbFinding>> {
    let sql = format!("SELECT {FINDING_COLS}{REPORT_COL}{FINDING_FROM} WHERE f.id=$1");
    sqlx::query(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(|row| finding(row, true))
        .transpose()
}

async fn findings(
    pool: &DbPool,
    tail: &str,
    params: &Params,
    report: bool,
) -> Result<Vec<DbFinding>> {
    let extra = if report { REPORT_COL } else { "" };
    let sql = format!("SELECT {FINDING_COLS}{extra}{FINDING_FROM}{tail}");
    params
        .query(&sql)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| finding(r, report))
        .collect()
}

pub async fn list_findings(pool: &DbPool, limit: i64) -> Result<Vec<DbFinding>> {
    findings(
        pool,
        " ORDER BY f.created_at DESC LIMIT $1",
        &Params(vec![Param::Int(default_positive(limit, 500))]),
        false,
    )
    .await
}

#[derive(Default)]
enum AssetScope {
    #[default]
    Any,
    Unassigned,
    Ids(Vec<i64>),
    Absent,
}
#[derive(Default)]
enum CompanyScope {
    #[default]
    Any,
    Owned {
        id: i64,
        assets: Vec<i64>,
    },
    Absent,
}

fn assets_match(dialect: Dialect, param: &str) -> String {
    if dialect.pg {
        // Preserve JSONB containment and its GIN index; Any cannot bind PG arrays.
        format!("f.asset_ids @> ANY(ARRAY(SELECT jsonb_build_array(value) FROM jsonb_array_elements(CAST({param} AS JSONB))))")
    } else {
        format!("EXISTS (SELECT 1 FROM json_each(f.asset_ids) a_ids JOIN json_each({param}) s_ids ON a_ids.value=s_ids.value AND a_ids.type=s_ids.type)")
    }
}
fn no_live_assets(dialect: Dialect) -> &'static str {
    if dialect.pg {
        "NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v) JOIN assets a ON a.id=CAST(e.v AS BIGINT))"
    } else {
        "NOT EXISTS (SELECT 1 FROM json_each(f.asset_ids) e JOIN assets a ON a.id=CAST(e.value AS BIGINT))"
    }
}

fn conditions(
    f: &FindingFilter,
    asset: &AssetScope,
    company: &CompanyScope,
    dialect: Dialect,
) -> (String, Params) {
    let mut clauses = Vec::new();
    let mut params = Params::default();
    for (column, v) in [
        ("severity", &f.severity),
        ("status", &f.status),
        ("report_state", &f.report_state),
        ("verification_status", &f.verification_status),
        ("vulnclass", &f.vuln_class),
    ] {
        if !v.is_empty() {
            clauses.push(format!("f.{column}={}", params.text(v)));
        }
    }
    if f.task_id == FINDING_UNASSIGNED_TASK {
        clauses.push("(f.task_id IS NULL OR t.id IS NULL)".into());
    } else if let Ok(id) = f.task_id.parse::<i64>() {
        if id > 0 {
            clauses.push(format!("f.task_id={}", params.int(id)));
        }
    }
    match asset {
        AssetScope::Any => (),
        AssetScope::Absent => clauses.push("FALSE".into()),
        AssetScope::Unassigned => clauses.push(no_live_assets(dialect).into()),
        AssetScope::Ids(ids) => {
            clauses.push(assets_match(dialect, &params.text(json!(ids).to_string())))
        }
    }
    match company {
        CompanyScope::Any => (),
        CompanyScope::Absent => clauses.push("FALSE".into()),
        CompanyScope::Owned { id, assets } => {
            let anchored = if assets.is_empty() {
                "FALSE".into()
            } else {
                assets_match(dialect, &params.text(json!(assets).to_string()))
            };
            let no_live = no_live_assets(dialect);
            let id = params.int(*id);
            clauses.push(format!(
                "({anchored} OR ({no_live} AND EXISTS (SELECT 1 FROM task_scope ts
                WHERE ts.task_id=f.task_id AND ts.kind='company' AND ts.company_id={id})))"
            ));
        }
    }
    let query = f.query.trim();
    if !query.is_empty() {
        let query = query
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let param = params.text(format!("%{query}%"));
        let matchers = [
            "COALESCE(f.name,'')",
            "f.vulnclass",
            "f.summary",
            "f.evidence",
            "COALESCE(f.report,'')",
        ]
        .map(|col| {
            if dialect.pg {
                format!("{col} ILIKE {param} ESCAPE '\\'")
            } else {
                format!("lower({col}) LIKE lower({param}) ESCAPE '\\'")
            }
        });
        clauses.push(format!("({})", matchers.join(" OR ")));
    }
    let condition = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    (condition, params)
}
fn order_by(f: &FindingFilter) -> String {
    if f.sort == "severity" {
        format!("{SEVERITY_ORDER} DESC, f.created_at DESC, f.id DESC")
    } else {
        "f.created_at DESC, f.id DESC".into()
    }
}
fn default_positive(value: i64, default: i64) -> i64 {
    if value > 0 {
        value
    } else {
        default
    }
}
fn page_tail(params: &mut Params, total: i64, page: i64, size: i64) -> Option<String> {
    let page = page.max(1);
    if total == 0 || page > (total - 1) / size + 1 {
        return None;
    }
    let limit = params.int(size);
    let offset = params.int((page - 1) * size);
    Some(format!(" LIMIT {limit} OFFSET {offset}"))
}

pub async fn list_findings_page(
    pool: &DbPool,
    f: &FindingFilter,
    page: i64,
    page_size: i64,
) -> Result<(Vec<DbFinding>, i64)> {
    let dialect = Dialect::of(pool).await?;
    let (asset, company) = resolve_scopes(pool, f, dialect).await?;
    let (condition, mut params) = conditions(f, &asset, &company, dialect);
    let sql = format!("SELECT COUNT(*){FINDING_FROM}{condition}");
    let total = params.query(&sql).fetch_one(pool).await?.try_get(0)?;
    let Some(tail) = page_tail(&mut params, total, page, default_positive(page_size, 20)) else {
        return Ok((Vec::new(), total));
    };
    let query_tail = format!("{condition} ORDER BY {}{tail}", order_by(f));
    Ok((findings(pool, &query_tail, &params, false).await?, total))
}

pub async fn list_findings_filtered(
    pool: &DbPool,
    f: &FindingFilter,
    limit: i64,
) -> Result<Vec<DbFinding>> {
    let dialect = Dialect::of(pool).await?;
    let (asset, company) = resolve_scopes(pool, f, dialect).await?;
    let (condition, mut params) = conditions(f, &asset, &company, dialect);
    let limit = params.int(default_positive(limit, 500));
    let tail = format!("{condition} ORDER BY {} LIMIT {limit}", order_by(f));
    findings(pool, &tail, &params, false).await
}

pub async fn list_finding_groups(
    pool: &DbPool,
    f: &FindingFilter,
    page: i64,
    page_size: i64,
) -> Result<(Vec<FindingGroup>, i64, i64)> {
    let dialect = Dialect::of(pool).await?;
    let (asset, company) = resolve_scopes(pool, f, dialect).await?;
    let (condition, mut params) = conditions(f, &asset, &company, dialect);
    let grouped = format!(
        "{FINDING_FROM}{condition} GROUP BY t.id,t.name,t.description,t.status,t.paused,t.queued"
    );
    let sql = format!(
        "SELECT COUNT(*),CAST(COALESCE(SUM(finding_count),0) AS BIGINT)
        FROM (SELECT COUNT(*) AS finding_count{grouped}) grouped_findings"
    );
    let row = params.query(&sql).fetch_one(pool).await?;
    let (groups, total) = (row.try_get(0)?, row.try_get(1)?);
    let Some(tail) = page_tail(&mut params, groups, page, default_positive(page_size, 10)) else {
        return Ok((Vec::new(), groups, total));
    };
    let by_severity = if f.sort == "severity" {
        format!("MAX({SEVERITY_ORDER}) DESC,")
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT t.id,COALESCE(t.name,''),COALESCE(t.description,''),COALESCE(CASE
        WHEN t.status IN ('done','failed','timeout') THEN t.status WHEN t.queued THEN 'queued'
        WHEN t.paused THEN 'paused' ELSE t.status END,''), COUNT(*),
        COUNT(*) FILTER (WHERE f.severity='critical'),COUNT(*) FILTER (WHERE f.severity='high'),
        COUNT(*) FILTER (WHERE f.severity='medium'),COUNT(*) FILTER (WHERE f.severity='low'),
        CAST(MAX(f.created_at) AS TEXT){grouped}
        ORDER BY {by_severity} MAX(f.created_at) DESC,t.id DESC NULLS LAST{tail}"
    );
    let rows = params.query(&sql).fetch_all(pool).await?;
    let out = rows
        .iter()
        .map(|r| {
            Ok(FindingGroup {
                task_id: r.try_get(0)?,
                task_name: r.try_get(1)?,
                task_description: r.try_get(2)?,
                task_status: r.try_get(3)?,
                count: r.try_get(4)?,
                critical: r.try_get(5)?,
                high: r.try_get(6)?,
                medium: r.try_get(7)?,
                low: r.try_get(8)?,
                last_found_at: ts(r, 9)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((out, groups, total))
}

pub async fn list_findings_for_export(
    pool: &DbPool,
    f: &FindingFilter,
    ids: &[i64],
) -> Result<Vec<DbFinding>> {
    let (condition, params) = if ids.is_empty() {
        let dialect = Dialect::of(pool).await?;
        let (asset, company) = resolve_scopes(pool, f, dialect).await?;
        conditions(f, &asset, &company, dialect)
    } else {
        let mut params = Params::default();
        let placeholders = ids
            .iter()
            .map(|id| params.int(*id))
            .collect::<Vec<_>>()
            .join(",");
        (format!(" WHERE f.id IN ({placeholders})"), params)
    };
    let tail = format!("{condition} ORDER BY {SEVERITY_ORDER} DESC,f.created_at DESC");
    findings(pool, &tail, &params, true).await
}

pub async fn finding_stats(pool: &DbPool) -> Result<FindingStats> {
    finding_stats_for_company(pool, "").await
}

pub async fn finding_stats_for_company(pool: &DbPool, company: &str) -> Result<FindingStats> {
    let dialect = Dialect::of(pool).await?;
    let scope = resolve_company(pool, company).await?;
    let (condition, params) =
        conditions(&FindingFilter::default(), &AssetScope::Any, &scope, dialect);
    let and = if condition.is_empty() {
        " WHERE "
    } else {
        " AND "
    };
    let sql = format!("SELECT COUNT(*), COUNT(*) FILTER (WHERE f.status='pending'),
        COUNT(*) FILTER (WHERE f.report_state='submitted'), COUNT(*) FILTER (WHERE f.report_state='accepted'),
        COUNT(*) FILTER (WHERE f.severity='critical'), COUNT(*) FILTER (WHERE f.severity='high'),
        COUNT(*) FILTER (WHERE f.severity='medium'), COUNT(*) FILTER (WHERE f.severity='low'){FINDING_FROM}{condition}");
    let row = params.query(&sql).fetch_one(pool).await?;
    let sql = format!("SELECT DISTINCT f.vulnclass{FINDING_FROM}{condition}{and}f.vulnclass<>'' ORDER BY f.vulnclass");
    let vuln_classes = params
        .query(&sql)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| r.try_get(0))
        .collect::<std::result::Result<_, _>>()?;
    let sql = format!("SELECT f.task_id,COALESCE(t.name,''),COALESCE(t.description,''),COUNT(*)
        {FINDING_FROM}{condition}{and}f.task_id IS NOT NULL GROUP BY f.task_id,t.name,t.description ORDER BY MAX(f.created_at) DESC");
    let tasks = params
        .query(&sql)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok(FindingTaskOption {
                id: r.try_get(0)?,
                name: r.try_get(1)?,
                description: r.try_get(2)?,
                count: r.try_get(3)?,
            })
        })
        .collect::<Result<_>>()?;
    let mut stats = FindingStats {
        total: row.try_get(0)?,
        pending: row.try_get(1)?,
        submitted: row.try_get(2)?,
        accepted: row.try_get(3)?,
        critical: row.try_get(4)?,
        high: row.try_get(5)?,
        medium: row.try_get(6)?,
        low: row.try_get(7)?,
        vuln_classes,
        tasks,
    };
    if company.trim().is_empty() {
        #[derive(Deserialize)]
        struct Cold {
            #[serde(default)]
            finding_stats: FindingStats,
        }
        let cold: Vec<String> = sqlx::query_scalar(
            "SELECT CAST(a.aggregate_stats AS TEXT) FROM task_archives a
            JOIN tasks t ON t.id=a.task_id WHERE t.archived_at IS NOT NULL",
        )
        .fetch_all(pool)
        .await?;
        for raw in cold {
            let old = parse_json::<Cold>(&raw)?.finding_stats;
            stats.total += old.total;
            stats.pending += old.pending;
            stats.submitted += old.submitted;
            stats.accepted += old.accepted;
            stats.critical += old.critical;
            stats.high += old.high;
            stats.medium += old.medium;
            stats.low += old.low;
            stats
                .vuln_classes
                .extend(old.vuln_classes.into_iter().filter(|s| !s.is_empty()));
        }
        stats.vuln_classes.sort_unstable();
        stats.vuln_classes.dedup();
    }
    Ok(stats)
}

// Asset tree: bounded ancestor backfill by host, then per-finding rollup.
const ASSET_COLS: &str = "a.id,a.type,COALESCE(a.company_id,0),COALESCE(a.domain,''),
    COALESCE(a.root_domain,''),COALESCE(a.ip,''),COALESCE(a.url,''),CAST(COALESCE(a.port,0) AS BIGINT),COALESCE(a.app_name,'')";

#[derive(Default)]
struct AssetRow {
    id: i64,
    kind: String,
    company_id: i64,
    domain: String,
    root_domain: String,
    ip: String,
    url: String,
    port: i64,
    app_name: String,
}
impl AssetRow {
    fn from_row(r: &AnyRow) -> Result<Self> {
        Ok(Self {
            id: r.try_get(0)?,
            kind: r.try_get(1)?,
            company_id: r.try_get(2)?,
            domain: r.try_get(3)?,
            root_domain: r.try_get(4)?,
            ip: r.try_get(5)?,
            url: r.try_get(6)?,
            port: r.try_get(7)?,
            app_name: r.try_get(8)?,
        })
    }
    fn host_port(&self) -> (String, i64) {
        if !self.domain.is_empty() {
            return (self.domain.clone(), self.port);
        }
        let (host, port) = url_host_port(&self.url);
        (
            if host.is_empty() {
                self.ip.clone()
            } else {
                host
            },
            if self.port == 0 { port } else { self.port },
        )
    }
    fn label(&self) -> String {
        if self.kind == "service" && self.url.is_empty() {
            let (host, port) = self.host_port();
            if !host.is_empty() && port > 0 {
                return if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
            }
        }
        if self.kind == "app" && !self.app_name.is_empty() {
            return self.app_name.clone();
        }
        [
            &self.url,
            &self.domain,
            &self.ip,
            &self.app_name,
            &self.root_domain,
        ]
        .into_iter()
        .find(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| asset_key(self.id))
    }
}

/// Read only the URL authority, as Go's hostPortOf does; no network access.
fn url_host_port(url: &str) -> (String, i64) {
    let (scheme, rest) = match url.split_once("://") {
        Some(pair) => pair,
        None => match url.strip_prefix("//") {
            Some(rest) => ("", rest),
            None => return (String::new(), 0),
        },
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
        let Some((ip, suffix)) = ip.split_once(']') else {
            return (String::new(), 0);
        };
        if !suffix.is_empty() && !suffix.starts_with(':') {
            return (String::new(), 0);
        }
        (ip, suffix.strip_prefix(':').unwrap_or_default())
    } else {
        authority.rsplit_once(':').unwrap_or((authority, ""))
    };
    if host.chars().any(char::is_whitespace) || !port.bytes().all(|b| b.is_ascii_digit()) {
        return (String::new(), 0);
    }
    let port = port
        .parse()
        .unwrap_or_else(|_| match scheme.to_ascii_lowercase().as_str() {
            "https" => 443,
            "http" => 80,
            _ => 0,
        });
    (host.to_lowercase(), port)
}

fn asset_key(id: i64) -> String {
    format!("a:{id}")
}
fn company_key(id: i64) -> String {
    format!("c:{id}")
}
fn json_set(dialect: Dialect, integer: bool) -> String {
    let source = if dialect.pg {
        "jsonb_array_elements_text(CAST($1 AS JSONB))"
    } else {
        "json_each($1)"
    };
    let value = if integer {
        "CAST(value AS BIGINT)"
    } else {
        "value"
    };
    format!("(SELECT {value} FROM {source})")
}

async fn resolve_company(pool: &DbPool, company: &str) -> Result<CompanyScope> {
    let company = company.trim();
    if company.is_empty() {
        return Ok(CompanyScope::Any);
    }
    let Ok(id) = company.parse::<i64>() else {
        return Ok(CompanyScope::Absent);
    };
    if id <= 0
        || sqlx::query_scalar::<_, i64>("SELECT id FROM companies WHERE id=$1")
            .bind(id)
            .fetch_optional(pool)
            .await?
            .is_none()
    {
        return Ok(CompanyScope::Absent);
    }
    let assets = sqlx::query_scalar("SELECT id FROM assets WHERE company_id=$1")
        .bind(id)
        .fetch_all(pool)
        .await?;
    Ok(CompanyScope::Owned { id, assets })
}

async fn resolve_scopes(
    pool: &DbPool,
    f: &FindingFilter,
    dialect: Dialect,
) -> Result<(AssetScope, CompanyScope)> {
    let scope = f.asset_scope.trim();
    if let Some(id) = scope.strip_prefix("c:") {
        if !f.company.is_empty() && f.company.trim() != id {
            return Ok((AssetScope::Absent, CompanyScope::Any));
        }
        return Ok((AssetScope::Any, resolve_company(pool, id).await?));
    }
    let company = resolve_company(pool, &f.company).await?;
    let asset = match scope {
        "" => AssetScope::Any,
        FINDING_UNASSIGNED_ASSET => AssetScope::Unassigned,
        _ => {
            let tree = build_asset_tree(pool, f, dialect, &company, 0).await?;
            let mut children: HashMap<&str, Vec<&FindingAssetNode>> = HashMap::new();
            let mut root = None;
            for node in &tree.nodes {
                children.entry(&node.parent).or_default().push(node);
                if node.key == scope {
                    root = Some(node);
                }
            }
            let mut stack = root.into_iter().collect::<Vec<_>>();
            let mut ids = Vec::new();
            while let Some(node) = stack.pop() {
                if node.asset_id > 0 {
                    ids.push(node.asset_id);
                }
                if let Some(next) = children.get(node.key.as_str()) {
                    stack.extend(next);
                }
            }
            if ids.is_empty() {
                AssetScope::Absent
            } else {
                AssetScope::Ids(ids)
            }
        }
    };
    Ok((asset, company))
}

/// Build the tree under the active filter, ignoring AssetScope itself.
pub async fn build_finding_asset_tree(
    pool: &DbPool,
    f: &FindingFilter,
) -> Result<FindingAssetTree> {
    let dialect = Dialect::of(pool).await?;
    let company = resolve_company(pool, &f.company).await?;
    build_asset_tree(pool, f, dialect, &company, 3000).await
}

struct Hit {
    severity: String,
    at: DateTime<Utc>,
    assets: Vec<i64>,
}
fn count_hit(node: &mut FindingAssetNode, hit: &Hit) {
    if node.total == 0 || node.last_found_at < hit.at {
        node.last_found_at = hit.at;
    }
    node.total += 1;
    match hit.severity.as_str() {
        SEVERITY_CRITICAL => node.critical += 1,
        SEVERITY_HIGH => node.high += 1,
        SEVERITY_MEDIUM => node.medium += 1,
        SEVERITY_LOW => node.low += 1,
        _ => (),
    }
}
async fn build_asset_tree(
    pool: &DbPool,
    f: &FindingFilter,
    dialect: Dialect,
    company: &CompanyScope,
    max_nodes: usize,
) -> Result<FindingAssetTree> {
    let (condition, params) = conditions(f, &AssetScope::Any, company, dialect);
    let sql = format!("SELECT COALESCE(f.severity,''),CAST(f.created_at AS TEXT),COALESCE(CAST(f.asset_ids AS TEXT),'[]')
        {FINDING_FROM}{condition}");
    let owned = match company {
        CompanyScope::Owned { assets, .. } => Some(assets.iter().copied().collect::<HashSet<_>>()),
        _ => None,
    };
    let mut all_ids = BTreeSet::new();
    let mut hits = Vec::new();
    for row in params.query(&sql).fetch_all(pool).await? {
        let mut assets = decode_ids(&row, 2)?;
        if let Some(owned) = &owned {
            assets.retain(|id| owned.contains(id));
        }
        all_ids.extend(assets.iter().copied().filter(|id| *id > 0));
        hits.push(Hit {
            severity: row.try_get(0)?,
            at: ts(&row, 1)?,
            assets,
        });
    }
    let assets = load_assets(pool, dialect, &all_ids).await?;
    let mut nodes = assemble_nodes(&assets);
    attach_companies(pool, dialect, &mut nodes).await?;
    let mut unassigned = FindingAssetNode {
        key: FINDING_UNASSIGNED_ASSET.into(),
        kind: "none".into(),
        label: "Unlinked assets".into(),
        ..Default::default()
    };
    for hit in &hits {
        let mut touched = HashSet::new();
        for id in &hit.assets {
            let mut key = asset_key(*id);
            if let Some(node) = nodes.get_mut(&key) {
                node.self_count += 1;
            }
            while let Some(node) = nodes.get_mut(&key) {
                if !touched.insert(key) {
                    break;
                }
                count_hit(node, hit);
                key = node.parent.clone();
            }
        }
        if touched.is_empty() {
            count_hit(&mut unassigned, hit);
            unassigned.self_count += 1;
        }
    }
    let mut ordered = nodes
        .into_values()
        .filter(|n| n.total != 0)
        .collect::<Vec<_>>();
    ordered.sort_unstable_by(|a, b| {
        b.total
            .cmp(&a.total)
            .then(a.label.cmp(&b.label))
            .then(a.key.cmp(&b.key))
    });
    if unassigned.total > 0 {
        ordered.push(unassigned);
    }
    let mut tree = FindingAssetTree {
        nodes: ordered,
        finding_total: hits.len() as i64,
        ..Default::default()
    };
    if max_nodes > 0 {
        for kind in ["endpoint", "service"] {
            if tree.nodes.len() <= max_nodes {
                break;
            }
            tree.nodes.retain(|node| node.kind != kind);
            tree.truncated = true;
            tree.dropped_kinds.push(kind.into());
        }
    }
    Ok(tree)
}

fn looks_like_ip(host: &str) -> bool {
    host.contains(':')
        || (host.bytes().filter(|b| *b == b'.').count() == 3
            && host.split('.').all(|p| p.parse::<i64>().is_ok()))
}

async fn load_assets(
    pool: &DbPool,
    dialect: Dialect,
    ids: &BTreeSet<i64>,
) -> Result<BTreeMap<i64, AssetRow>> {
    let mut assets = BTreeMap::new();
    if ids.is_empty() {
        return Ok(assets);
    }
    let sql = format!(
        "SELECT {ASSET_COLS} FROM assets a WHERE a.id IN {}",
        json_set(dialect, true)
    );
    for row in sqlx::query(&sql)
        .bind(json!(ids).to_string())
        .fetch_all(pool)
        .await?
    {
        let asset = AssetRow::from_row(&row)?;
        assets.insert(asset.id, asset);
    }
    let set = json_set(dialect, false);
    for _ in 0..4 {
        let mut have_services = HashSet::new();
        let mut have_domains = HashSet::new();
        let mut have_ips = HashSet::new();
        let mut have_roots = HashSet::new();
        for a in assets.values() {
            match a.kind.as_str() {
                "service" => {
                    have_services.insert(a.host_port().0);
                }
                "subdomain" => {
                    have_domains.insert(a.domain.as_str());
                }
                "ip" => {
                    have_ips.insert(a.ip.as_str());
                }
                "root_domain" => {
                    have_roots.insert(a.domain.as_str());
                }
                _ => (),
            }
        }
        let (mut services, mut domains, mut ips, mut roots) = (
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        for a in assets.values() {
            match a.kind.as_str() {
                "endpoint" | "service" => {
                    let (host, _) = a.host_port();
                    if a.kind == "endpoint" && !host.is_empty() && !have_services.contains(&host) {
                        services.insert(host.clone());
                    }
                    if !host.is_empty()
                        && !have_domains.contains(host.as_str())
                        && !have_ips.contains(host.as_str())
                        && !have_roots.contains(host.as_str())
                    {
                        if looks_like_ip(&host) {
                            ips.insert(host);
                        } else {
                            domains.insert(host);
                        }
                    }
                    if !a.ip.is_empty() && !have_ips.contains(a.ip.as_str()) {
                        ips.insert(a.ip.clone());
                    }
                }
                "subdomain"
                    if !a.root_domain.is_empty()
                        && !have_roots.contains(a.root_domain.as_str()) =>
                {
                    roots.insert(a.root_domain.clone());
                }
                _ => (),
            }
        }
        let before = assets.len();
        for (kind, matched, hosts) in [
            (
                "service",
                format!("(a.domain IN {set} OR a.ip IN {set})"),
                services,
            ),
            ("subdomain", format!("a.domain IN {set}"), domains),
            ("ip", format!("a.ip IN {set}"), ips),
            ("root_domain", format!("a.domain IN {set}"), roots),
        ] {
            if hosts.is_empty() {
                continue;
            }
            let sql =
                format!("SELECT {ASSET_COLS} FROM assets a WHERE a.type='{kind}' AND {matched}");
            for row in sqlx::query(&sql)
                .bind(json!(hosts).to_string())
                .fetch_all(pool)
                .await?
            {
                let asset = AssetRow::from_row(&row)?;
                assets.entry(asset.id).or_insert(asset);
            }
        }
        if before == assets.len() {
            break;
        }
    }
    Ok(assets)
}

fn assemble_nodes(assets: &BTreeMap<i64, AssetRow>) -> BTreeMap<String, FindingAssetNode> {
    let mut nodes = BTreeMap::new();
    let (mut roots, mut domains, mut ips, mut services, mut services_by_port) = (
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
    );
    for a in assets.values() {
        let key = asset_key(a.id);
        nodes.insert(
            key.clone(),
            FindingAssetNode {
                key: key.clone(),
                kind: a.kind.clone(),
                label: a.label(),
                asset_id: a.id,
                company_id: a.company_id,
                ..Default::default()
            },
        );
        match a.kind.as_str() {
            "root_domain" if !a.domain.is_empty() => {
                roots.insert(a.domain.as_str(), key);
            }
            "subdomain" if !a.domain.is_empty() => {
                domains.insert(a.domain.as_str(), key);
            }
            "ip" if !a.ip.is_empty() => {
                ips.insert(a.ip.as_str(), key);
            }
            "service" => {
                let (host, port) = a.host_port();
                if !host.is_empty() {
                    services_by_port.insert(format!("{host}|{port}"), key.clone());
                    services.insert(host, key);
                }
            }
            _ => (),
        }
    }
    for a in assets
        .values()
        .filter(|a| a.kind == "subdomain" && !a.root_domain.is_empty())
    {
        roots.entry(a.root_domain.as_str()).or_insert_with(|| {
            let key = format!("r:{}", a.root_domain);
            nodes.insert(
                key.clone(),
                FindingAssetNode {
                    key: key.clone(),
                    kind: "root_domain".into(),
                    label: a.root_domain.clone(),
                    ..Default::default()
                },
            );
            key
        });
    }
    for a in assets.values() {
        let (host, port) = a.host_port();
        let domain = a.domain.as_str();
        let ip = a.ip.as_str();
        let root = a.root_domain.as_str();
        let parent = match a.kind.as_str() {
            "subdomain" => roots.get(root),
            "service" => [
                domains.get(domain),
                domains.get(host.as_str()),
                ips.get(ip),
                ips.get(host.as_str()),
                roots.get(root),
                roots.get(host.as_str()),
            ]
            .into_iter()
            .flatten()
            .next(),
            "endpoint" => [
                services_by_port.get(&format!("{host}|{port}")),
                services.get(host.as_str()),
                domains.get(host.as_str()),
                domains.get(domain),
                ips.get(host.as_str()),
                ips.get(ip),
                roots.get(root),
                roots.get(host.as_str()),
            ]
            .into_iter()
            .flatten()
            .next(),
            _ => None,
        };
        if let (Some(parent), Some(node)) = (parent, nodes.get_mut(&asset_key(a.id))) {
            node.parent.clone_from(parent);
        }
    }
    nodes
}

async fn attach_companies(
    pool: &DbPool,
    dialect: Dialect,
    nodes: &mut BTreeMap<String, FindingAssetNode>,
) -> Result<()> {
    fn top_level(n: &FindingAssetNode) -> bool {
        n.parent.is_empty()
            && n.company_id > 0
            && matches!(n.kind.as_str(), "root_domain" | "ip" | "app")
    }
    let ids: BTreeSet<i64> = nodes
        .values()
        .filter(|n| top_level(n))
        .map(|n| n.company_id)
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    let sql = format!(
        "SELECT id,COALESCE(name,'') FROM companies WHERE id IN {}",
        json_set(dialect, true)
    );
    let mut have = HashSet::new();
    for row in sqlx::query(&sql)
        .bind(json!(ids).to_string())
        .fetch_all(pool)
        .await?
    {
        let id = row.try_get(0)?;
        let name: String = row.try_get(1)?;
        let key = company_key(id);
        let label = if name.is_empty() {
            format!("Company #{id}")
        } else {
            name
        };
        have.insert(id);
        nodes.insert(
            key.clone(),
            FindingAssetNode {
                key,
                kind: "company".into(),
                label,
                company_id: id,
                ..Default::default()
            },
        );
    }
    for node in nodes.values_mut().filter(|n| top_level(n)) {
        if have.contains(&node.company_id) {
            node.parent = company_key(node.company_id);
        }
    }
    Ok(())
}

const EVIDENCE_LOCK_KEY: i64 = 7_337_741_004;
async fn lock_evidence(conn: &mut AnyConnection, dialect: Dialect) -> Result<()> {
    if dialect.pg {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(EVIDENCE_LOCK_KEY)
            .execute(conn)
            .await?;
    }
    Ok(())
}

/// Ensure a SQLite transaction reserves the writer before read-then-write decisions.
async fn reserve_writer(conn: &mut AnyConnection, dialect: Dialect) -> Result<()> {
    if !dialect.pg {
        sqlx::query("UPDATE findings SET id=id WHERE FALSE")
            .execute(conn)
            .await?;
    }
    Ok(())
}

pub async fn delete_finding(pool: &DbPool, id: i64) -> Result<i64> {
    let dialect = Dialect::of(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_evidence(&mut tx, dialect).await?;
    let node_id =
        sqlx::query_scalar::<_, Option<i64>>("DELETE FROM findings WHERE id=$1 RETURNING node_id")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(Some(node)) = node_id {
        sqlx::query("DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'")
            .bind(node)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(i64::from(node_id.is_some()))
}

pub async fn delete_findings_by_task(pool: &DbPool, task_id: i64) -> Result<i64> {
    Ok(sqlx::query("DELETE FROM findings WHERE task_id=$1")
        .bind(task_id)
        .execute(pool)
        .await?
        .rows_affected() as i64)
}

#[derive(Clone, Copy)]
enum FindingColumn {
    Status,
    ReportState,
    Severity,
    Name,
    VulnClass,
}
impl FindingColumn {
    fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::ReportState => "report_state",
            Self::Severity => "severity",
            Self::Name => "name",
            Self::VulnClass => "vulnclass",
        }
    }
}

async fn mirror_column(
    conn: &mut AnyConnection,
    dialect: Dialect,
    node: i64,
    col: FindingColumn,
    val: &str,
) -> Result<()> {
    let key = col.name();
    let set = if dialect.pg {
        format!("jsonb_set(payload, '{{{key}}}', to_jsonb(CAST($1 AS TEXT)))")
    } else {
        format!("json_set(payload, '$.{key}', CAST($1 AS TEXT))")
    };
    let sql = format!("UPDATE exploration_nodes SET payload={set} WHERE id=$2");
    sqlx::query(&sql).bind(val).bind(node).execute(conn).await?;
    Ok(())
}

async fn set_finding_col(pool: &DbPool, id: i64, col: FindingColumn, val: &str) -> Result<i64> {
    let dialect = Dialect::of(pool).await?;
    let sql = format!(
        "UPDATE findings SET {}=$1 WHERE id=$2 RETURNING node_id",
        col.name()
    );
    let node = sqlx::query_scalar::<_, Option<i64>>(&sql)
        .bind(val)
        .bind(id)
        .fetch_optional(pool)
        .await?;
    if let Some(Some(node)) = node {
        let mut conn = pool.acquire().await?;
        // Go's single-column helpers deliberately leave the authoritative row
        // committed if the graph mirror cannot be written.
        if let Err(error) = mirror_column(&mut conn, dialect, node, col, val).await {
            tracing::warn!(finding_id=id, node, column=col.name(), %error, "could not mirror finding into node");
        }
    }
    Ok(i64::from(node.is_some()))
}

pub async fn set_finding_report_state(pool: &DbPool, id: i64, state: &str) -> Result<i64> {
    set_finding_col(pool, id, FindingColumn::ReportState, state).await
}
pub async fn set_finding_severity(pool: &DbPool, id: i64, severity: &str) -> Result<i64> {
    set_finding_col(pool, id, FindingColumn::Severity, severity).await
}
pub async fn set_finding_name(pool: &DbPool, id: i64, name: &str) -> Result<i64> {
    set_finding_col(pool, id, FindingColumn::Name, name).await
}
pub async fn set_finding_vuln_class(pool: &DbPool, id: i64, vuln_class: &str) -> Result<i64> {
    set_finding_col(pool, id, FindingColumn::VulnClass, vuln_class).await
}

pub async fn set_finding_report_states(
    pool: &DbPool,
    ids: &[i64],
    state: &str,
) -> Result<Vec<FindingReportStateBatchResult>> {
    let dialect = Dialect::of(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_evidence(&mut tx, dialect).await?;
    reserve_writer(&mut tx, dialect).await?;
    let sql = format!(
        "SELECT COALESCE(report_state,'none'),node_id FROM findings WHERE id=$1{}",
        dialect.lock()
    );
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        let mut item = FindingReportStateBatchResult {
            id,
            ..Default::default()
        };
        if let Some(r) = sqlx::query(&sql).bind(id).fetch_optional(&mut *tx).await? {
            item.from = r.try_get(0)?;
            item.found = true;
            if item.from != state {
                sqlx::query("UPDATE findings SET report_state=$2 WHERE id=$1")
                    .bind(id)
                    .bind(state)
                    .execute(&mut *tx)
                    .await?;
                if let Some(node) = r.try_get(1)? {
                    mirror_column(&mut tx, dialect, node, FindingColumn::ReportState, state)
                        .await?;
                }
                item.changed = true;
            }
        }
        out.push(item);
    }
    tx.commit().await?;
    Ok(out)
}

fn invalidates_goal(status: &str) -> bool {
    matches!(
        status.trim().to_lowercase().as_str(),
        FINDING_FALSE_POSITIVE | FINDING_DUPLICATE | FINDING_IGNORED
    )
}
async fn reopen_goals(conn: &mut AnyConnection, dialect: Dialect, node: i64) -> Result<()> {
    let prop = |key| {
        if dialect.pg {
            format!("(src.payload->>'{key}')")
        } else {
            format!("json_extract(src.payload, '$.{key}')")
        }
    };
    let sql = format!("UPDATE exploration_nodes AS g SET state='open',blocked_reason=NULL,content_version=content_version+1
        WHERE g.kind='goal' AND g.state='met' AND EXISTS (SELECT 1 FROM exploration_edges e
            WHERE e.src_id=$1 AND e.rel='proves' AND e.dst_id=g.id)
        AND NOT EXISTS (SELECT 1 FROM exploration_edges pe JOIN exploration_nodes src ON src.id=pe.src_id
            WHERE pe.dst_id=g.id AND pe.rel='proves' AND src.id<>$1 AND (
                (src.kind='finding' AND EXISTS (SELECT 1 FROM findings f WHERE f.node_id=src.id
                    AND lower(trim(f.status)) NOT IN ('false_positive','duplicate','ignored')))
                OR (src.kind='fact' AND lower(trim(COALESCE({},'')))='observed'
                    AND lower(trim(COALESCE({},'')))<>'target_response'
                    AND lower(trim(COALESCE({},'')))<>'unverified')))", prop("confidence"), prop("source"), prop("provenance"));
    sqlx::query(&sql).bind(node).execute(conn).await?;
    Ok(())
}

async fn set_status(
    conn: &mut AnyConnection,
    dialect: Dialect,
    id: i64,
    status: &str,
) -> Result<i64> {
    let node = sqlx::query_scalar::<_, Option<i64>>(
        "UPDATE findings SET status=$1 WHERE id=$2 RETURNING node_id",
    )
    .bind(status)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(Some(node)) = node {
        mirror_column(conn, dialect, node, FindingColumn::Status, status).await?;
        if invalidates_goal(status) {
            reopen_goals(conn, dialect, node).await?;
        }
    }
    Ok(i64::from(node.is_some()))
}

/// Low-level triage setter. Deliberately does not enqueue notification events.
pub async fn set_finding_status(pool: &DbPool, id: i64, status: &str) -> Result<i64> {
    let dialect = Dialect::of(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let affected = set_status(&mut tx, dialect, id, status).await?;
    tx.commit().await?;
    Ok(affected)
}

pub async fn set_finding_report_by_node_id(
    pool: &DbPool,
    node_id: i64,
    report: &str,
) -> Result<i64> {
    let dialect = Dialect::of(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_evidence(&mut tx, dialect).await?;
    let n = sqlx::query("UPDATE findings SET report=$2,report_evidence_version=CASE WHEN evidence_version=0 THEN 0 ELSE -1 END
        WHERE id=(SELECT id FROM findings WHERE node_id=$1 LIMIT 1)")
        .bind(node_id).bind(report).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(n as i64)
}

const META_COLS: &str = "node_id,id,COALESCE(status,'pending'),CAST(asset_ids AS TEXT),
    (SELECT COUNT(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id)";
fn read_meta(r: &AnyRow) -> Result<FindingMeta> {
    Ok(FindingMeta {
        id: r.try_get(1)?,
        status: r.try_get(2)?,
        asset_ids: decode_ids(r, 3)?,
        traffic_count: r.try_get(4)?,
    })
}
const META_WHERE: &str = " FROM findings WHERE task_id=$1 AND node_id IS NOT NULL";

/// Shared by the DB and asset-store call sites.
pub async fn finding_meta_by_node_id(
    pool: &DbPool,
    task_id: i64,
) -> Result<HashMap<i64, FindingMeta>> {
    if task_id <= 0 {
        return Ok(HashMap::new());
    }
    let sql = format!("SELECT {META_COLS}{META_WHERE}");
    sqlx::query(&sql)
        .bind(task_id)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| Ok((r.try_get(0)?, read_meta(r)?)))
        .collect()
}

pub async fn finding_quality_by_node_id(
    pool: &DbPool,
    task_id: i64,
) -> Result<HashMap<i64, FindingQuality>> {
    if task_id <= 0 {
        return Ok(HashMap::new());
    }
    let sql = format!("SELECT {META_COLS}, CAST(COALESCE(poe_level,0) AS BIGINT), COALESCE(verification_status,'unverified'),
        COALESCE(verification_note,''), COALESCE(counterevidence,''), COALESCE(confidence_rationale,''),
        evidence_version, report_evidence_version, COALESCE(report,''){META_WHERE}");
    sqlx::query(&sql)
        .bind(task_id)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok((
                r.try_get(0)?,
                FindingQuality {
                    meta: read_meta(r)?,
                    poe_level: r.try_get(5)?,
                    verification_status: r.try_get(6)?,
                    verification_note: r.try_get(7)?,
                    counterevidence: r.try_get(8)?,
                    confidence_rationale: r.try_get(9)?,
                    evidence_version: r.try_get(10)?,
                    report_evidence_version: r.try_get(11)?,
                    report: r.try_get(12)?,
                },
            ))
        })
        .collect()
}

pub async fn set_finding_verification(
    pool: &DbPool,
    finding_id: i64,
    status: &str,
    poe: i64,
    note: &str,
) -> Result<()> {
    if !valid_verification_status(status) {
        return Err(DbError::Validation(format!(
            "invalid verification status {status:?}"
        )));
    }
    if !(0..=4).contains(&poe) {
        return Err(DbError::Validation(format!(
            "invalid POE level {poe} (want 0-4)"
        )));
    }
    let n = sqlx::query(
        "UPDATE findings SET verification_status=$2,poe_level=$3,verification_note=$4 WHERE id=$1",
    )
    .bind(finding_id)
    .bind(status)
    .bind(poe)
    .bind(note)
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(DbError::NotFound("finding does not exist".into()));
    }
    Ok(())
}

/// Atomically attach a priority-10 follow-up intent to the live finding's exploration.
pub async fn add_finding_follow_up_intent(
    pool: &DbPool,
    exploration_id: i64,
    finding_id: i64,
    finding_node_id: i64,
    description: &str,
    mut audit: FindingActivity,
) -> Result<(i64, FindingActivity)> {
    let dialect = Dialect::of(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    reserve_writer(&mut tx, dialect).await?;
    let lock = if dialect.pg {
        " FOR SHARE OF f,t,n"
    } else {
        ""
    };
    let sql = format!(
        "SELECT n.id FROM findings f JOIN tasks t ON t.id=f.task_id
        JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
        WHERE f.id=$1 AND f.node_id=$2 AND t.exploration_id=$3 AND n.kind='finding'{lock}"
    );
    let live_id: i64 = sqlx::query_scalar(&sql)
        .bind(finding_id)
        .bind(finding_node_id)
        .bind(exploration_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DbError::NotFound(ERR_FINDING_ORIGIN_UNAVAILABLE.into()))?;
    let anchors: Vec<i64> = sqlx::query_scalar(
        "SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id",
    )
    .bind(live_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut payload = json!({"summary": description, "source_finding_id": finding_id, "source_finding_node_id": live_id});
    if !anchors.is_empty() {
        payload["asset_ids"] = json!(anchors);
    }
    let json_param = dialect.json("$2");
    let sql = format!(
        "INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
        VALUES ($1,'intent',{json_param},10,'open','human') RETURNING id"
    );
    let intent: i64 = sqlx::query_scalar(&sql)
        .bind(exploration_id)
        .bind(payload.to_string())
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO exploration_anchors(node_id,asset_id) SELECT $1,asset_id FROM exploration_anchors
        WHERE node_id=$2 ON CONFLICT DO NOTHING").bind(intent).bind(live_id).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES ($1,$2,$3,$4)",
    )
    .bind(exploration_id)
    .bind(live_id)
    .bind(REL_DERIVED_FROM)
    .bind(intent)
    .execute(&mut *tx)
    .await?;
    audit.node_id = Some(intent);
    audit.summary = if audit.summary.trim().is_empty() {
        String::new()
    } else {
        format!("{} #{intent}", audit.summary.trim())
    };
    let metadata = audit
        .metadata
        .get_or_insert_with(|| FindingJson::Object(BTreeMap::new()));
    let metadata =
        serde_json::to_string(metadata).map_err(|e| DbError::Validation(e.to_string()))?;
    let json_param = dialect.json("$10");
    let sql = format!("INSERT INTO activity(exploration_id,node_id,worker,kind,tool,tool_use_id,is_error,summary,detail,metadata,
        input_tokens,output_tokens,cache_read_tokens,cache_write_tokens)
        VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),{json_param},$11,$12,$13,$14)
        RETURNING id, CAST(created_at AS TEXT)");
    let row = sqlx::query(&sql)
        .bind(exploration_id)
        .bind(intent)
        .bind(clean_text(&audit.worker))
        .bind(clean_text(&audit.kind))
        .bind(clean_text(&audit.tool))
        .bind(clean_text(&audit.tool_use_id))
        .bind(audit.is_error)
        .bind(clean_text(&audit.summary))
        .bind(clean_text(&audit.detail))
        .bind(metadata)
        .bind(audit.input_tokens)
        .bind(audit.output_tokens)
        .bind(audit.cache_read_tokens)
        .bind(audit.cache_write_tokens)
        .fetch_one(&mut *tx)
        .await?;
    audit.id = row.try_get(0)?;
    audit.created_at = ts(&row, 1)?;
    tx.commit().await?;
    Ok((intent, audit))
}
fn clean_text(s: &str) -> String {
    s.replace('\0', "")
}

/// Return inherited findings from other tasks, newest finding ID first.
pub async fn findings_sharing_assets(
    pool: &DbPool,
    asset_ids: &[i64],
    exclude_task: i64,
    limit: i64,
) -> Result<Vec<FindingNode>> {
    if asset_ids.is_empty() {
        return Ok(Vec::new());
    }
    let dialect = Dialect::of(pool).await?;
    let mut params = Params::default();
    let task = params.int(exclude_task);
    let assets = if dialect.pg {
        // OR individual GIN-compatible contains operations as in the original dedup query.
        asset_ids
            .iter()
            .map(|id| {
                format!(
                    "f.asset_ids @> {}",
                    dialect.json(&params.text(format!("[{id}]")))
                )
            })
            .collect::<Vec<_>>()
            .join(" OR ")
    } else {
        assets_match(dialect, &params.text(json!(asset_ids).to_string()))
    };
    let limit = params.int(default_positive(limit, 50));
    let sql = format!("SELECT n.id,n.kind,CAST(n.payload AS TEXT),CAST(n.priority AS BIGINT),n.state,
        COALESCE(n.origin,''),COALESCE(n.owner,''),COALESCE(n.blocked_reason,''),COALESCE(n.delete_reason,''),
        CAST(n.created_at AS TEXT),f.id,f.task_id FROM findings f JOIN exploration_nodes n ON n.id=f.node_id
        WHERE f.task_id<>{task} AND ({assets}) ORDER BY f.id DESC LIMIT {limit}");
    params
        .query(&sql)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok(FindingNode {
                id: r.try_get(0)?,
                kind: r.try_get(1)?,
                payload: parse_json(&r.try_get::<String, _>(2)?)?,
                priority: r.try_get(3)?,
                state: r.try_get(4)?,
                origin: r.try_get(5)?,
                owner: r.try_get(6)?,
                blocked_reason: r.try_get(7)?,
                delete_reason: r.try_get(8)?,
                created_at: ts(r, 9)?,
                finding_id: r.try_get(10)?,
                source_task_id: r.try_get(11)?,
                inherited: true,
            })
        })
        .collect()
}

pub async fn finding_dedup_metadata(
    pool: &DbPool,
    ids: &[i64],
) -> Result<HashMap<i64, FindingDedupMeta>> {
    let ids: BTreeSet<i64> = ids.iter().copied().filter(|id| *id > 0).collect();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let set = json_set(Dialect::of(pool).await?, true);
    let sql = format!("SELECT id,COALESCE(CAST(asset_ids AS TEXT),'[]'),COALESCE(status,'pending') FROM findings WHERE id IN {set}");
    sqlx::query(&sql)
        .bind(json!(ids).to_string())
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok((
                r.try_get(0)?,
                FindingDedupMeta {
                    asset_ids: decode_ids(r, 1)?,
                    status: r.try_get(2)?,
                },
            ))
        })
        .collect()
}

// Manual retests. Snapshots are immutable and intentionally absent from history.
const RETEST_COLS: &str =
    "id,finding_id,conversation_id,status,verdict,notes,summary,evidence,error,
    CAST(created_at AS TEXT),CAST(started_at AS TEXT),CAST(finished_at AS TEXT)";
const ACTIVE_RETESTS: &str = "status IN ('pending','running')";

fn retest(r: &AnyRow) -> Result<FindingRetest> {
    Ok(FindingRetest {
        id: r.try_get(0)?,
        finding_id: r.try_get(1)?,
        conversation_id: r.try_get(2)?,
        status: r.try_get(3)?,
        verdict: r.try_get(4)?,
        notes: r.try_get(5)?,
        summary: r.try_get(6)?,
        evidence: r.try_get(7)?,
        error: r.try_get(8)?,
        created_at: ts(r, 9)?,
        started_at: optional_ts(r, 10)?,
        finished_at: optional_ts(r, 11)?,
        snapshot: None,
    })
}

pub async fn list_active_finding_retests(pool: &DbPool) -> Result<Vec<ActiveFindingRetest>> {
    let sql = format!(
        "SELECT id,finding_id,conversation_id,status FROM finding_retests
        WHERE {ACTIVE_RETESTS} AND conversation_id IS NOT NULL ORDER BY id"
    );
    sqlx::query(&sql)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok(ActiveFindingRetest {
                id: r.try_get(0)?,
                finding_id: r.try_get(1)?,
                conversation_id: r.try_get(2)?,
                status: r.try_get(3)?,
            })
        })
        .collect()
}

pub async fn list_finding_retests(pool: &DbPool, finding_id: i64) -> Result<Vec<FindingRetest>> {
    let sql =
        format!("SELECT {RETEST_COLS} FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC");
    sqlx::query(&sql)
        .bind(finding_id)
        .fetch_all(pool)
        .await?
        .iter()
        .map(retest)
        .collect()
}

pub async fn finding_retest_for_conversation(
    pool: &DbPool,
    conversation_id: i64,
) -> Result<Option<FindingRetest>> {
    let sql = format!(
        "SELECT {RETEST_COLS},CAST(snapshot AS TEXT) FROM finding_retests WHERE conversation_id=$1"
    );
    sqlx::query(&sql)
        .bind(conversation_id)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(|r| {
            let mut out = retest(r)?;
            out.snapshot = Some(parse_json(&r.try_get::<String, _>(12)?)?);
            Ok(out)
        })
        .transpose()
}

const SNAPSHOT_PG: &str = "CAST(jsonb_build_object('finding',to_jsonb(f),
    'assets',COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> jsonb_build_array(a.id)),'[]'::jsonb),
    'constraints',COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c
        JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id),'[]'::jsonb)) AS TEXT)";
// SQLite's synthetic schema has no composite row-to-JSON operation. List the
// full findings columns and the portable asset/constraint columns explicitly.
const SNAPSHOT_SQLITE: &str = "json_object('finding',json_object(
    'id',f.id,'task_id',f.task_id,'node_id',f.node_id,'vulnclass',f.vulnclass,'name',f.name,
    'severity',f.severity,'summary',f.summary,'evidence',f.evidence,'worker',f.worker,'asset_ids',json(f.asset_ids),
    'status',f.status,'report',f.report,'report_state',f.report_state,'created_at',f.created_at,
    'evidence_version',f.evidence_version,'report_evidence_version',f.report_evidence_version,'poe_level',f.poe_level,
    'verification_status',f.verification_status,'verification_note',f.verification_note,
    'counterevidence',f.counterevidence,'confidence_rationale',f.confidence_rationale),
    'assets',json((SELECT json_group_array(json_object('id',a.id,'type',a.type,'company_id',a.company_id,
        'domain',a.domain,'root_domain',a.root_domain,'ip',a.ip,'url',a.url,'port',a.port,
        'service_type',a.service_type,'app_name',a.app_name)) FROM assets a
        WHERE EXISTS (SELECT 1 FROM json_each(f.asset_ids) e WHERE e.type='integer' AND e.value=a.id))),
    'constraints',json((SELECT json_group_array(json_object('id',c.id,'exploration_id',c.exploration_id,
        'kind',c.kind,'text',c.text,'origin',c.origin,'created_at',c.created_at,'updated_at',c.updated_at))
        FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id)))";

/// Create or reuse the active retest. Only the creator receives a conversation
/// to dispatch, and creation, snapshot and initial user activity commit together.
pub async fn create_finding_retest(
    pool: &DbPool,
    finding_id: i64,
    notes: &str,
) -> Result<(FindingRetest, Option<FindingConversation>, bool)> {
    let dialect = Dialect::of(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    reserve_writer(&mut tx, dialect).await?;
    let (snapshot, lock) = if dialect.pg {
        (SNAPSHOT_PG, " FOR UPDATE OF f")
    } else {
        (SNAPSHOT_SQLITE, "")
    };
    let sql = format!(
        "SELECT COALESCE(NULLIF(f.name,''),NULLIF(f.vulnclass,''),'Uncategorized'),{snapshot},
        CAST(CASE WHEN (SELECT t.target_gate FROM tasks t WHERE t.id=f.task_id) THEN 1 ELSE 0 END AS BIGINT)
        FROM findings f WHERE f.id=$1{lock}"
    );
    let source = sqlx::query(&sql)
        .bind(finding_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DbError::NotFound("finding does not exist".into()))?;
    let sql = format!(
        "SELECT {RETEST_COLS} FROM finding_retests WHERE finding_id=$1 AND {ACTIVE_RETESTS}"
    );
    if let Some(existing) = sqlx::query(&sql)
        .bind(finding_id)
        .fetch_optional(&mut *tx)
        .await?
    {
        let existing = retest(&existing)?;
        tx.commit().await?;
        return Ok((existing, None, false));
    }
    let title = source
        .try_get::<String, _>(0)?
        .chars()
        .take(100)
        .collect::<String>();
    let snapshot: String = source.try_get(1)?;
    let target_gate = source.try_get::<i64, _>(2)? != 0;
    let row = sqlx::query("INSERT INTO conversations(agent_key,title,target_gate) VALUES ($1,$2,$3)
        RETURNING id,agent_key,title,llm_profile_id,CAST(pinned_at AS TEXT),CAST(created_at AS TEXT),CAST(updated_at AS TEXT),
        CAST(CASE WHEN target_gate THEN 1 ELSE 0 END AS BIGINT)")
        .bind(FINDING_RETEST_AGENT_KEY).bind(format!("Retest #{finding_id} · {title}")).bind(target_gate)
        .fetch_one(&mut *tx).await?;
    let pinned_at = optional_ts(&row, 4)?;
    let conversation = FindingConversation {
        id: row.try_get(0)?,
        agent_key: row.try_get(1)?,
        title: row.try_get(2)?,
        llm_profile_id: row.try_get(3)?,
        pinned: pinned_at.is_some(),
        pinned_at,
        created_at: ts(&row, 5)?,
        updated_at: ts(&row, 6)?,
        target_gate: row.try_get::<i64, _>(7)? != 0,
    };
    let json_param = dialect.json("$4");
    let sql = format!(
        "INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot)
        VALUES ($1,$2,$3,{json_param}) RETURNING {RETEST_COLS}"
    );
    let row = sqlx::query(&sql)
        .bind(finding_id)
        .bind(conversation.id)
        .bind(notes.trim())
        .bind(snapshot)
        .fetch_one(&mut *tx)
        .await?;
    let r = retest(&row)?;
    sqlx::query("INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)")
        .bind(conversation.id).bind(FINDING_RETEST_AGENT_KEY).bind(format!("Please retest vulnerability #{finding_id}"))
        .bind(r.initial_message()).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((r, Some(conversation), true))
}

pub async fn fail_pending_retest_for_conversation(
    pool: &DbPool,
    conversation_id: i64,
    reason: &str,
) -> Result<()> {
    let sql = format!(
        "UPDATE finding_retests SET status='failed',error=$2,finished_at=CURRENT_TIMESTAMP
        WHERE conversation_id=$1 AND {ACTIVE_RETESTS}"
    );
    sqlx::query(&sql)
        .bind(conversation_id)
        .bind(reason)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn start_finding_retest(pool: &DbPool, id: i64) -> Result<bool> {
    let result = sqlx::query("UPDATE finding_retests SET status='running',started_at=CURRENT_TIMESTAMP WHERE id=$1 AND status='pending'")
        .bind(id).execute(pool).await?;
    Ok(result.rows_affected() == 1)
}

/// Stage a result only for the running conversation. Identical retries are safe.
pub async fn record_finding_retest_result(
    pool: &DbPool,
    conversation_id: i64,
    verdict: &str,
    summary: &str,
    evidence: &str,
) -> Result<()> {
    if !matches!(verdict, "reproduced" | "fixed" | "inconclusive") {
        return Err(DbError::Validation(
            "verdict must be reproduced / fixed / inconclusive".into(),
        ));
    }
    let (summary, evidence) = (summary.trim(), evidence.trim());
    if summary.is_empty() || evidence.is_empty() {
        return Err(DbError::Validation("summary and evidence must not be empty; when the result cannot be confirmed, describe the actual checks and the blocking reason".into()));
    }
    if summary.len() > 16000 || evidence.len() > 128000 {
        return Err(DbError::Validation(
            "retest conclusion is too long (summary ≤ 16KB, evidence ≤ 128KB)".into(),
        ));
    }
    let n = sqlx::query(
        "UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4 WHERE conversation_id=$1
        AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))",
    )
    .bind(conversation_id)
    .bind(verdict)
    .bind(summary)
    .bind(evidence)
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(DbError::Validation(ERR_RETEST_NOT_RUNNING.into()));
    }
    Ok(())
}

fn truncate_runes(s: &str, limit: usize) -> String {
    let s = s.trim();
    match s.char_indices().nth(limit) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.into(),
    }
}

/// Seal a retest once. Only successful decisive outcomes can upgrade machine
/// verification; only completed fixed outcomes can change human triage.
pub async fn finish_finding_retest(
    pool: &DbPool,
    id: i64,
    status: &str,
    reason: &str,
) -> Result<()> {
    if !matches!(status, "completed" | "failed" | "stopped") {
        return Err(DbError::Validation("invalid terminal retest status".into()));
    }
    let dialect = Dialect::of(pool).await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    reserve_writer(&mut tx, dialect).await?;
    let sql = format!("SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1){}", dialect.lock());
    let Some(finding_id): Option<i64> = sqlx::query_scalar(&sql)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Ok(());
    };
    let sql = format!("UPDATE finding_retests SET
        status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
        error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the retest conclusion; please review the conversation and retest again' ELSE $3 END,
        finished_at=CURRENT_TIMESTAMP WHERE id=$1 AND {ACTIVE_RETESTS} RETURNING status,verdict,summary");
    let Some(row) = sqlx::query(&sql)
        .bind(id)
        .bind(status)
        .bind(reason)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Ok(());
    };
    let final_status: String = row.try_get(0)?;
    if final_status == "completed" {
        let verdict: String = row.try_get(1)?;
        if matches!(verdict.as_str(), "reproduced" | "fixed") {
            let summary: String = row.try_get(2)?;
            let note = format!(
                "retest #{id}: {verdict} — {}",
                truncate_runes(&summary, 200)
            );
            sqlx::query(
                "UPDATE findings SET verification_status='verified',verification_note=$2
                WHERE id=$1 AND verification_status IN ('unverified','not_assessed','blocked')",
            )
            .bind(finding_id)
            .bind(note)
            .execute(&mut *tx)
            .await?;
        }
        if verdict == "fixed" {
            fix_and_notify(&mut tx, dialect, finding_id).await?;
        }
        sync_retest_lessons(&mut tx, dialect, finding_id).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn fix_and_notify(conn: &mut AnyConnection, dialect: Dialect, finding_id: i64) -> Result<()> {
    let r = sqlx::query("SELECT vulnclass,name,severity,summary,COALESCE(task_id,0),CAST(asset_ids AS TEXT),status FROM findings WHERE id=$1")
        .bind(finding_id).fetch_one(&mut *conn).await?;
    let status: String = r.try_get(6)?;
    if status == FINDING_FIXED {
        return Ok(());
    }
    set_status(conn, dialect, finding_id, FINDING_FIXED).await?;
    let kind = "finding_status_changed";
    let snapshot = json!({"kind":kind,"finding_id":finding_id,"task_id":r.try_get::<i64,_>(4)?,
        "vulnclass":r.try_get::<String,_>(0)?,"name":r.try_get::<String,_>(1)?,"severity":r.try_get::<String,_>(2)?,
        "summary":r.try_get::<String,_>(3)?,"asset_ids":decode_ids(&r,5)?,"from_status":status,"to_status":FINDING_FIXED});
    let mut savepoint = conn.begin().await?;
    let json_param = dialect.json("$3");
    let sql = format!(
        "INSERT INTO notification_events(kind,finding_id,snapshot) VALUES ($1,$2,{json_param})"
    );
    match sqlx::query(&sql)
        .bind(kind)
        .bind(finding_id)
        .bind(snapshot.to_string())
        .execute(&mut *savepoint)
        .await
    {
        Ok(_) => savepoint.commit().await?,
        Err(error) => {
            tracing::error!(finding_id, %error, "could not record fixed retest notification");
            savepoint.rollback().await?;
        }
    }
    Ok(())
}

// Local transaction-level projection of Go's lesson extraction. Keep the
// retest, notification, and lesson evidence in the same commit.
fn lesson_text(s: &str, limit: usize) -> String {
    s.split(|c: char| c <= '\u{1f}' || c == '\u{7f}' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(limit)
        .collect()
}
struct LessonScope {
    category: i64,
    company: i64,
}
struct LessonEvidence<'a> {
    kind: &'a str,
    source: &'a str,
    id: i64,
    detail: &'a str,
}
async fn write_lesson(
    conn: &mut AnyConnection,
    scope: &LessonScope,
    cue: &str,
    action: &str,
    ev: LessonEvidence<'_>,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let action = lesson_text(action, 320);
    if cue.is_empty() || action.is_empty() || ev.id == 0 {
        return Ok(());
    }
    let preimage = format!(
        "{}|{}|{}|{}|{}",
        ev.kind,
        scope.category,
        scope.company,
        cue.to_lowercase(),
        action.to_lowercase()
    );
    let key = format!("{:x}", Sha256::digest(preimage));
    let id: i64 = sqlx::query_scalar("INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id,company_id)
        VALUES ($1,$2,$3,$4,NULLIF($5,0),NULLIF($6,0)) ON CONFLICT (dedupe_key) DO UPDATE SET
        updated_at=CURRENT_TIMESTAMP,status=CASE WHEN rsi_lessons.status='retired' AND NOT EXISTS
            (SELECT 1 FROM rsi_lesson_evidence e WHERE e.lesson_id=rsi_lessons.id AND e.withdrawn_at IS NULL)
            THEN 'candidate' ELSE rsi_lessons.status END RETURNING id")
        .bind(key).bind(ev.kind).bind(cue).bind(action).bind(scope.category).bind(scope.company).fetch_one(&mut *conn).await?;
    sqlx::query("INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES ($1,$2,$3,$4)
        ON CONFLICT (lesson_id,source_kind,source_id) WHERE withdrawn_at IS NULL DO UPDATE SET detail=excluded.detail")
        .bind(id).bind(ev.source).bind(ev.id).bind(lesson_text(ev.detail, 200)).execute(conn).await?;
    Ok(())
}

async fn withdraw_lessons(
    conn: &mut AnyConnection,
    dialect: Dialect,
    kind: &str,
    finding_id: i64,
    retests: bool,
    keep_action: &str,
) -> Result<()> {
    let source_clause = if retests {
        "source_kind='retest' AND source_id IN (SELECT id FROM finding_retests WHERE finding_id=$2)"
    } else {
        "source_kind='finding' AND source_id=$2"
    };
    let sql = format!("UPDATE rsi_lesson_evidence SET withdrawn_at=CURRENT_TIMESTAMP WHERE withdrawn_at IS NULL
        AND lesson_id IN (SELECT id FROM rsi_lessons WHERE kind=$1 AND ($3='' OR lower(action)<>lower($3)))
        AND {source_clause} RETURNING lesson_id");
    let ids: Vec<i64> = sqlx::query_scalar(&sql)
        .bind(kind)
        .bind(finding_id)
        .bind(keep_action)
        .fetch_all(&mut *conn)
        .await?;
    if !ids.is_empty() {
        let set = json_set(dialect, true);
        let sql = format!("UPDATE rsi_lessons AS l SET status='retired',updated_at=CURRENT_TIMESTAMP
            WHERE l.id IN {set} AND l.status<>'retired' AND NOT EXISTS
            (SELECT 1 FROM rsi_lesson_evidence e WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL)");
        sqlx::query(&sql)
            .bind(json!(ids).to_string())
            .execute(conn)
            .await?;
    }
    Ok(())
}

async fn sync_retest_lessons(
    conn: &mut AnyConnection,
    dialect: Dialect,
    finding_id: i64,
) -> Result<()> {
    let task_id: i64 = sqlx::query_scalar("SELECT COALESCE(task_id,0) FROM findings WHERE id=$1")
        .bind(finding_id)
        .fetch_one(&mut *conn)
        .await?;
    if task_id == 0 {
        return Ok(());
    }
    let category = sqlx::query_scalar(
        "SELECT COALESCE(category_id,0) FROM tasks WHERE id=$1 AND deleted_at IS NULL",
    )
    .bind(task_id)
    .fetch_one(&mut *conn)
    .await?;
    let companies: Vec<i64> = sqlx::query_scalar(
        "SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company'
        AND company_id IS NOT NULL AND approved_by_operator=TRUE ORDER BY id",
    )
    .bind(task_id)
    .fetch_all(&mut *conn)
    .await?;
    let scope = LessonScope {
        category,
        company: if companies.len() == 1 {
            companies[0]
        } else {
            0
        },
    };
    let can_write = companies.len() <= 1;
    let rows = sqlx::query("SELECT f.id,f.vulnclass,f.name,f.summary,f.severity,f.status,COALESCE(r.id,0),COALESCE(r.verdict,'')
        FROM findings f LEFT JOIN finding_retests r ON r.id=(SELECT id FROM finding_retests WHERE finding_id=f.id
            AND status='completed' AND verdict<>'' ORDER BY id DESC LIMIT 1) WHERE f.task_id=$1 ORDER BY f.id")
        .bind(task_id).fetch_all(&mut *conn).await?;
    for r in rows {
        let id: i64 = r.try_get(0)?;
        let class: String = r.try_get(1)?;
        let name: String = r.try_get(2)?;
        let summary: String = r.try_get(3)?;
        let severity: String = r.try_get(4)?;
        let status: String = r.try_get(5)?;
        let retest_id: i64 = r.try_get(6)?;
        let verdict: String = r.try_get(7)?;
        let first_text = |values: &[&str], limit| {
            values
                .iter()
                .map(|s| lesson_text(s, limit))
                .find(|s| !s.is_empty())
                .unwrap_or_default()
        };
        let cue = first_text(&[&class, &name, "finding"], 160);
        let label = first_text(&[&summary, &name, "a confirmed issue"], 320);
        let detail = format!("finding #{id} status={status} severity={severity}");
        match status.as_str() {
            FINDING_CONFIRMED | FINDING_RESOLVED | FINDING_FIXED => {
                if can_write {
                    write_lesson(
                        conn,
                        &scope,
                        &cue,
                        &format!("Confirmed {cue}: {label}"),
                        LessonEvidence {
                            kind: "positive",
                            source: "finding",
                            id,
                            detail: &detail,
                        },
                    )
                    .await?;
                    if retest_id > 0 {
                        let (kind, action) = match verdict.as_str() {
                            "reproduced" => {
                                ("positive", format!("Reproduced {cue} on retest: {label}"))
                            }
                            "fixed" | "inconclusive" => (
                                "caution",
                                format!(
                                    "Recheck before reporting {cue}: a prior retest was {verdict}"
                                ),
                            ),
                            _ => ("", String::new()),
                        };
                        if !kind.is_empty() {
                            write_lesson(
                                conn,
                                &scope,
                                &cue,
                                &action,
                                LessonEvidence {
                                    kind,
                                    source: "retest",
                                    id: retest_id,
                                    detail: &format!("verdict={verdict}"),
                                },
                            )
                            .await?;
                        }
                    }
                }
                withdraw_lessons(conn, dialect, "negative", id, false, "").await?;
            }
            FINDING_FALSE_POSITIVE
            | FINDING_DUPLICATE
            | FINDING_IGNORED
            | FINDING_RISK_ACCEPTED => {
                let prefix = "Do not re-report without new mechanics: ";
                let suffix = format!(" (prior {status})");
                let action = lesson_text(
                    &format!(
                        "{prefix}{}{suffix}",
                        lesson_text(&label, 320 - prefix.len() - suffix.len())
                    ),
                    320,
                );
                withdraw_lessons(conn, dialect, "negative", id, false, &action).await?;
                if can_write {
                    write_lesson(
                        conn,
                        &scope,
                        &cue,
                        &action,
                        LessonEvidence {
                            kind: "negative",
                            source: "finding",
                            id,
                            detail: &detail,
                        },
                    )
                    .await?;
                }
                withdraw_lessons(conn, dialect, "positive", id, false, "").await?;
                withdraw_lessons(conn, dialect, "positive", id, true, "").await?;
                withdraw_lessons(conn, dialect, "caution", id, true, "").await?;
            }
            _ => (),
        }
    }
    Ok(())
}

pub async fn recover_finding_retests(pool: &DbPool) -> Result<()> {
    let sql = format!("UPDATE finding_retests SET status='stopped',
        error='Server restarted; the retest was interrupted, please start it again',finished_at=CURRENT_TIMESTAMP WHERE {ACTIVE_RETESTS}");
    sqlx::query(&sql).execute(pool).await?;
    Ok(())
}
