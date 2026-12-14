//! Asset persistence and task-asset views.

use std::collections::{HashMap, HashSet};

use artex_core::assets::{
    build_dsl_where, parse_dsl, validate_asset_ip, Asset, AssetInterceptRule, Coverage,
    CoverageAsset, CoverageByType, DslArg, IntentAsset, TaskAssetMutation, TaskScope, UpsertAppReq,
    UpsertIpReq, UpsertRootDomainReq, MAX_TASK_ASSET_MUTATION_COUNT, MAX_TASK_ASSET_SUMMARY_RUNES,
};
use serde::de::DeserializeOwned;
use sqlx::any::{AnyArguments, AnyRow};
use sqlx::query::Query;
use sqlx::{Acquire, Any, Row};
use std::net::IpAddr;

use crate::foundation::{detect_engine, parse_db_ts, DbError, DbPool};

const RULE_COLUMNS: &str = "id, enabled, kind, pattern, note, builtin,
    CAST(created_at AS TEXT), CAST(updated_at AS TEXT)";

fn scan_rule(row: &AnyRow) -> Result<AssetInterceptRule, DbError> {
    Ok(AssetInterceptRule {
        id: row.try_get(0)?,
        enabled: row.try_get(1)?,
        kind: row.try_get(2)?,
        pattern: row.try_get(3)?,
        note: row.try_get(4)?,
        builtin: row.try_get(5)?,
        action: String::new(),
        created_at: parse_db_ts(&row.try_get::<String, _>(6)?)?,
        updated_at: parse_db_ts(&row.try_get::<String, _>(7)?)?,
    })
}

pub async fn list_asset_intercept_rules(pool: &DbPool) -> Result<Vec<AssetInterceptRule>, DbError> {
    let sql =
        format!("SELECT {RULE_COLUMNS} FROM asset_intercept_rules ORDER BY builtin DESC, id DESC");
    sqlx::query(&sql)
        .fetch_all(pool)
        .await?
        .iter()
        .map(scan_rule)
        .collect()
}

pub async fn create_asset_intercept_rule(
    pool: &DbPool,
    kind: &str,
    pattern: &str,
    note: &str,
    enabled: bool,
) -> Result<AssetInterceptRule, DbError> {
    let sql = format!(
        "INSERT INTO asset_intercept_rules (enabled, kind, pattern, note, builtin)
        VALUES ($1, $2, $3, $4, false) RETURNING {RULE_COLUMNS}"
    );
    scan_rule(
        &sqlx::query(&sql)
            .bind(enabled)
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .fetch_one(pool)
            .await?,
    )
}

pub async fn update_asset_intercept_rule(
    pool: &DbPool,
    id: i64,
    kind: &str,
    pattern: &str,
    note: &str,
    enabled: bool,
) -> Result<AssetInterceptRule, DbError> {
    let sql = format!(
        "UPDATE asset_intercept_rules SET enabled=$1, kind=$2, pattern=$3, note=$4
        WHERE id=$5 RETURNING {RULE_COLUMNS}"
    );
    scan_rule(
        &sqlx::query(&sql)
            .bind(enabled)
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .bind(id)
            .fetch_one(pool)
            .await?,
    )
}

pub async fn delete_asset_intercept_rule(pool: &DbPool, id: i64) -> Result<(), DbError> {
    sqlx::query("DELETE FROM asset_intercept_rules WHERE id=$1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn toggle_asset_intercept_rule(
    pool: &DbPool,
    id: i64,
    enabled: bool,
) -> Result<(), DbError> {
    sqlx::query("UPDATE asset_intercept_rules SET enabled=$1 WHERE id=$2")
        .bind(enabled)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

// The array columns cross the Any boundary as JSON text. SQLite fixtures
// already store these columns in that form.
fn asset_select(pg: bool) -> String {
    let array = |col| {
        if pg {
            format!("CAST(array_to_json({col}) AS TEXT)")
        } else {
            format!("CAST({col} AS TEXT)")
        }
    };
    format!("SELECT id, type, company_id, {}, COALESCE(domain,''), COALESCE(root_domain,''),
        COALESCE(ip,''), COALESCE(CAST(c_segment AS TEXT),''), CAST(port AS BIGINT),
        COALESCE(icp,''), {}, {}, COALESCE(record_type,''), {}, COALESCE(bundle_id,''),
        COALESCE(app_name,''), COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
        COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''), COALESCE(favicon_mmh3,''),
        CAST(status_code AS BIGINT), content_length, COALESCE(page_title,''), {}, {}, COALESCE(method,''), {},
        CAST(extra AS TEXT), CAST(last_seen AS TEXT) FROM assets",
        array("task_ids"), array("bound_domains"), array("open_ports"), array("record_value"),
        array("technologies"), array("auth"), array("params"))
}

fn row_json<T: DeserializeOwned + Default>(row: &AnyRow, index: usize) -> Result<T, DbError> {
    match row.try_get::<Option<String>, _>(index)? {
        Some(raw) if raw != "null" => serde_json::from_str(&raw)
            .map_err(|e| DbError::Migration(format!("invalid asset JSON at column {index}: {e}"))),
        _ => Ok(T::default()),
    }
}

fn scan_asset(row: &AnyRow) -> Result<Asset, DbError> {
    Ok(Asset {
        id: row.try_get(0)?,
        typ: row.try_get(1)?,
        company_id: row.try_get(2)?,
        task_ids: row_json(row, 3)?,
        domain: row.try_get(4)?,
        root_domain: row.try_get(5)?,
        ip: row.try_get(6)?,
        c_segment: row.try_get(7)?,
        port: row.try_get(8)?,
        icp: row.try_get(9)?,
        bound_domains: row_json(row, 10)?,
        open_ports: row_json(row, 11)?,
        record_type: row.try_get(12)?,
        record_value: row_json(row, 13)?,
        bundle_id: row.try_get(14)?,
        app_name: row.try_get(15)?,
        category: row.try_get(16)?,
        app_description: row.try_get(17)?,
        app_icp: row.try_get(18)?,
        url: row.try_get(19)?,
        service_type: row.try_get(20)?,
        service_name: row.try_get(21)?,
        favicon_mmh3: row.try_get(22)?,
        status_code: row.try_get(23)?,
        content_length: row.try_get(24)?,
        page_title: row.try_get(25)?,
        technologies: row_json(row, 26)?,
        auth: row_json(row, 27)?,
        method: row.try_get(28)?,
        params: row_json(row, 29)?,
        extra: row_json(row, 30)?,
        last_seen: parse_db_ts(&row.try_get::<String, _>(31)?)?,
        ..Default::default()
    })
}

fn bind_args<'a>(sql: &'a str, args: &'a [DslArg]) -> Query<'a, Any, AnyArguments<'a>> {
    let mut q = sqlx::query(sql);
    for arg in args {
        q = match arg {
            DslArg::Integer(n) => q.bind(*n),
            DslArg::Text(text) => q.bind(text.as_str()),
        };
    }
    q
}

fn push_arg(args: &mut Vec<DslArg>, arg: DslArg) -> String {
    args.push(arg);
    format!("${}", args.len())
}

fn member(pg: bool, param: &str) -> String {
    if pg {
        format!("{param} = ANY(task_ids)")
    } else {
        format!("EXISTS (SELECT 1 FROM json_each(task_ids) WHERE value = {param})")
    }
}

fn add_type(sql: &mut String, args: &mut Vec<DslArg>, typ: &str) {
    if !typ.is_empty() {
        sql.push_str(&format!(
            " AND type = {}",
            push_arg(args, DslArg::Text(typ.into()))
        ));
    }
}

fn add_page(sql: &mut String, args: &mut Vec<DslArg>, limit: i64, offset: i64, pg: bool) {
    sql.push_str(" ORDER BY last_seen DESC, id DESC");
    if limit > 0 {
        sql.push_str(&format!(
            " LIMIT {}",
            push_arg(args, DslArg::Integer(limit))
        ));
    } else if offset > 0 && !pg {
        sql.push_str(" LIMIT -1");
    }
    if offset > 0 {
        sql.push_str(&format!(
            " OFFSET {}",
            push_arg(args, DslArg::Integer(offset))
        ));
    }
}

fn default_limit(limit: i64) -> i64 {
    if limit <= 0 {
        50
    } else {
        limit
    }
}

fn placeholders(base: usize, len: usize) -> String {
    (1..=len)
        .map(|i| format!("${}", base + i))
        .collect::<Vec<_>>()
        .join(",")
}

async fn count(pool: &DbPool, sql: &str, args: &[DslArg]) -> Result<i64, DbError> {
    Ok(bind_args(sql, args).fetch_one(pool).await?.try_get(0)?)
}

async fn assets(
    pool: &DbPool,
    sql: &str,
    args: &[DslArg],
    task: Option<i64>,
) -> Result<Vec<Asset>, DbError> {
    let mut result = bind_args(sql, args)
        .fetch_all(pool)
        .await?
        .iter()
        .map(scan_asset)
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(task) = task {
        hydrate_task_asset_sources(pool, task, &mut result).await?;
    }
    Ok(result)
}

async fn hydrate_task_asset_sources(
    pool: &DbPool,
    task: i64,
    assets: &mut [Asset],
) -> Result<(), DbError> {
    if assets.is_empty() {
        return Ok(());
    }
    let sql = format!(
        "SELECT asset_id, source, source_summary, source_node_id FROM task_asset_links
        WHERE task_id=$1 AND asset_id IN ({})",
        placeholders(1, assets.len())
    );
    let mut query = sqlx::query(&sql).bind(task);
    let mut positions = HashMap::new();
    for (index, asset) in assets.iter().enumerate() {
        query = query.bind(asset.id);
        positions.insert(asset.id, index);
    }
    for row in query.fetch_all(pool).await? {
        let id: i64 = row.try_get(0)?;
        if let Some(&i) = positions.get(&id) {
            assets[i].task_source = row.try_get(1)?;
            assets[i].task_source_summary = row.try_get(2)?;
            assets[i].task_source_node_id = row.try_get(3)?;
        }
    }
    Ok(())
}

pub async fn query_by_type(
    pool: &DbPool,
    typ: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<Asset>, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut sql = format!("{} WHERE type=$1", asset_select(pg));
    let mut args = vec![DslArg::Text(typ.into())];
    add_page(&mut sql, &mut args, default_limit(limit), offset, pg);
    assets(pool, &sql, &args, None).await
}

pub async fn count_by_type(pool: &DbPool, typ: &str) -> Result<i64, DbError> {
    count(
        pool,
        "SELECT count(*) FROM assets WHERE type=$1",
        &[DslArg::Text(typ.into())],
    )
    .await
}

pub async fn query_by_company(
    pool: &DbPool,
    company: i64,
    typ: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<Asset>, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut sql = format!("{} WHERE company_id=$1", asset_select(pg));
    let mut args = vec![DslArg::Integer(company)];
    add_type(&mut sql, &mut args, typ);
    add_page(&mut sql, &mut args, limit, offset, pg);
    assets(pool, &sql, &args, None).await
}

pub async fn count_by_company(pool: &DbPool, company: i64, typ: &str) -> Result<i64, DbError> {
    let mut sql = "SELECT count(*) FROM assets WHERE company_id=$1".into();
    let mut args = vec![DslArg::Integer(company)];
    add_type(&mut sql, &mut args, typ);
    count(pool, &sql, &args).await
}

pub async fn query_by_task(
    pool: &DbPool,
    task: i64,
    typ: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<Asset>, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut sql = format!("{} WHERE {}", asset_select(pg), member(pg, "$1"));
    let mut args = vec![DslArg::Integer(task)];
    add_type(&mut sql, &mut args, typ);
    add_page(&mut sql, &mut args, limit, offset, pg);
    assets(pool, &sql, &args, Some(task)).await
}

pub async fn count_by_task(pool: &DbPool, task: i64, typ: &str) -> Result<i64, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut sql = format!("SELECT count(*) FROM assets WHERE {}", member(pg, "$1"));
    let mut args = vec![DslArg::Integer(task)];
    add_type(&mut sql, &mut args, typ);
    count(pool, &sql, &args).await
}

pub async fn counts_by_type(pool: &DbPool) -> Result<HashMap<String, i64>, DbError> {
    type_counts(pool, "SELECT type, count(*) FROM assets GROUP BY type", &[]).await
}

pub async fn counts_by_type_for_task(
    pool: &DbPool,
    task: i64,
) -> Result<HashMap<String, i64>, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let sql = format!(
        "SELECT type, count(*) FROM assets WHERE {} GROUP BY type",
        member(pg, "$1")
    );
    type_counts(pool, &sql, &[DslArg::Integer(task)]).await
}

async fn type_counts(
    pool: &DbPool,
    sql: &str,
    args: &[DslArg],
) -> Result<HashMap<String, i64>, DbError> {
    bind_args(sql, args)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
        .collect()
}

pub async fn get_by_ids(pool: &DbPool, ids: &[i64]) -> Result<Vec<Asset>, DbError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let pg = detect_engine(pool).await? == "postgres";
    let sql = format!(
        "{} WHERE id IN ({}) ORDER BY last_seen DESC",
        asset_select(pg),
        placeholders(0, ids.len())
    );
    let args = ids.iter().copied().map(DslArg::Integer).collect::<Vec<_>>();
    assets(pool, &sql, &args, None).await
}

pub async fn delete_by_company_id(pool: &DbPool, company: i64) -> Result<u64, DbError> {
    Ok(sqlx::query("DELETE FROM assets WHERE company_id=$1")
        .bind(company)
        .execute(pool)
        .await?
        .rows_affected())
}

fn domain_key(host: &str) -> String {
    let host = host.trim();
    host.strip_suffix('.').unwrap_or(host).to_lowercase()
}

pub async fn delete_by_host(pool: &DbPool, host: &str) -> Result<HashMap<String, i64>, DbError> {
    let host = domain_key(host);
    if host.is_empty() {
        return Err(DbError::Validation("host is required".into()));
    }
    let rows =
        sqlx::query("DELETE FROM assets WHERE domain=$1 OR root_domain=$1 OR ip=$1 RETURNING type")
            .bind(host)
            .fetch_all(pool)
            .await?;
    let mut counts = HashMap::new();
    for row in rows {
        *counts.entry(row.try_get(0)?).or_insert(0) += 1;
    }
    Ok(counts)
}

pub async fn delete_by_ids(pool: &DbPool, ids: &[i64]) -> Result<u64, DbError> {
    if ids.is_empty() {
        return Ok(0);
    }
    let sql = format!(
        "DELETE FROM assets WHERE id IN ({})",
        placeholders(0, ids.len())
    );
    let args = ids.iter().copied().map(DslArg::Integer).collect::<Vec<_>>();
    Ok(bind_args(&sql, &args).execute(pool).await?.rows_affected())
}

pub async fn delete_by_task_id(pool: &DbPool, task: i64) -> Result<u64, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let deleted = sqlx::query(if pg { "DELETE FROM assets WHERE task_ids = ARRAY[$1]::bigint[]" }
        else { "DELETE FROM assets WHERE json_array_length(task_ids)=1 AND json_extract(task_ids,'$[0]')=$1" })
        .bind(task).execute(&mut *tx).await?.rows_affected();
    let sql = if pg {
        "UPDATE assets SET task_ids = array_remove(task_ids,$1) WHERE $1 = ANY(task_ids)"
    } else {
        "UPDATE assets SET task_ids = (SELECT json_group_array(value) FROM json_each(task_ids) WHERE value <> $1)
            WHERE EXISTS (SELECT 1 FROM json_each(task_ids) WHERE value = $1)"
    };
    sqlx::query(sql).bind(task).execute(&mut *tx).await?;
    if !pg {
        sqlx::query("DELETE FROM task_asset_links WHERE task_id=$1")
            .bind(task)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(deleted)
}

fn dsl_filter(
    dsl: &str,
    typ: &str,
    task: i64,
    company: i64,
    pg: bool,
) -> Result<(String, Vec<DslArg>), DbError> {
    let ast = parse_dsl(dsl).map_err(DbError::Validation)?;
    let (mut sql, mut args) = build_dsl_where(ast.as_ref(), 0, pg).map_err(DbError::Validation)?;
    add_type(&mut sql, &mut args, typ);
    if task > 0 {
        sql.push_str(" AND ");
        sql.push_str(&member(pg, &push_arg(&mut args, DslArg::Integer(task))));
    }
    if company > 0 {
        sql.push_str(&format!(
            " AND company_id = {}",
            push_arg(&mut args, DslArg::Integer(company))
        ));
    }
    Ok((sql, args))
}

pub async fn count_dsl(pool: &DbPool, dsl: &str, typ: &str, task: i64) -> Result<i64, DbError> {
    count_dsl_for_company(pool, dsl, typ, task, 0).await
}

pub async fn count_dsl_for_company(
    pool: &DbPool,
    dsl: &str,
    typ: &str,
    task: i64,
    company: i64,
) -> Result<i64, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let (where_sql, args) = dsl_filter(dsl, typ, task, company, pg)?;
    count(
        pool,
        &format!("SELECT count(*) FROM assets WHERE {where_sql}"),
        &args,
    )
    .await
}

pub async fn query_dsl(
    pool: &DbPool,
    dsl: &str,
    typ: &str,
    task: i64,
    limit: i64,
    offset: i64,
) -> Result<Vec<Asset>, DbError> {
    query_dsl_for_company(pool, dsl, typ, task, 0, limit, offset).await
}

pub async fn query_dsl_for_company(
    pool: &DbPool,
    dsl: &str,
    typ: &str,
    task: i64,
    company: i64,
    limit: i64,
    offset: i64,
) -> Result<Vec<Asset>, DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let (where_sql, mut args) = dsl_filter(dsl, typ, task, company, pg)?;
    let mut sql = format!("{} WHERE {where_sql}", asset_select(pg));
    add_page(&mut sql, &mut args, default_limit(limit), offset, pg);
    assets(pool, &sql, &args, (task > 0).then_some(task)).await
}

fn non_empty(s: &str) -> Option<&str> {
    (!s.is_empty()).then_some(s)
}

const COMPANY_SCOPE_LOCK: i64 = 7_337_741_003;
const MERGE_TASKS: &str =
    "task_ids=(SELECT ARRAY(SELECT DISTINCT unnest(assets.task_ids || EXCLUDED.task_ids)))";
const KEEP_COMPANY: &str = "company_id=CASE
        WHEN assets.company_source='explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id) END,
    company_source=CASE
        WHEN assets.company_source='explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope' ELSE assets.company_source END";
const PREFER_EXPLICIT_COMPANY: &str = "company_id=CASE
        WHEN EXCLUDED.company_source='explicit' THEN EXCLUDED.company_id
        WHEN assets.company_source='explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
        ELSE COALESCE(EXCLUDED.company_id, assets.company_id) END,
    company_source=CASE
        WHEN EXCLUDED.company_source='explicit' THEN 'explicit'
        WHEN assets.company_source='explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
        WHEN EXCLUDED.company_id IS NOT NULL THEN 'scope' ELSE assets.company_source END";

fn task_pg_array(task: i64) -> String {
    if task > 0 {
        format!("{{{task}}}")
    } else {
        "{}".into()
    }
}

fn pg_array<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let body = values
        .into_iter()
        .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{body}}}")
}

fn c_segment(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => format!(
            "{}/48",
            std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 80))
        ),
    }
}

async fn lock_company_scope(conn: &mut sqlx::AnyConnection) -> Result<(), DbError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(COMPANY_SCOPE_LOCK)
        .execute(conn)
        .await?;
    Ok(())
}

async fn resolve_company(
    conn: &mut sqlx::AnyConnection,
    domain: &str,
    ip: &str,
    icp: &str,
) -> Result<Option<i64>, DbError> {
    let icp: String = icp
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for (value, sql) in [
        (domain, "SELECT company_id FROM company_scope WHERE kind='domain' AND domain=$1 ORDER BY length(domain) DESC, company_id LIMIT 1"),
        (ip, "SELECT company_id FROM company_scope WHERE kind IN ('ip','cidr') AND net >>= CAST(CAST($1 AS TEXT) AS INET) ORDER BY masklen(net) DESC, company_id LIMIT 1"),
        (icp.as_str(), "SELECT company_id FROM company_scope WHERE kind='icp' AND value=$1 ORDER BY company_id LIMIT 1"),
    ] {
        if !value.is_empty() {
            if let Some(row) = sqlx::query(sql).bind(value).fetch_optional(&mut *conn).await? {
                return Ok(Some(row.try_get(0)?));
            }
        }
    }
    Ok(None)
}

async fn require_postgres(pool: &DbPool, feature: &str) -> Result<(), DbError> {
    if detect_engine(pool).await? == "postgres" {
        Ok(())
    } else {
        Err(DbError::Validation(format!(
            "{feature} requires the PostgreSQL assets schema"
        )))
    }
}

pub async fn upsert_root_domain(pool: &DbPool, req: &UpsertRootDomainReq) -> Result<i64, DbError> {
    let domain = domain_key(&req.domain);
    if domain.is_empty() {
        return Err(DbError::Validation("domain is required".into()));
    }
    require_postgres(pool, "root-domain upsert").await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_company_scope(&mut tx).await?;
    let company = resolve_company(&mut tx, &domain, "", &req.icp).await?;
    let sql = format!(
        "INSERT INTO assets(type,domain,root_domain,icp,company_id,company_source,task_ids)
        VALUES ('root_domain',$1,$1,$2,$3,'scope',CAST(CAST($4 AS TEXT) AS BIGINT[]))
        ON CONFLICT (domain) WHERE type='root_domain' DO UPDATE SET
        icp=COALESCE(EXCLUDED.icp,assets.icp), {KEEP_COMPANY}, {MERGE_TASKS},
        extra=assets.extra || EXCLUDED.extra, last_seen=now() RETURNING id"
    );
    let id = sqlx::query(&sql)
        .bind(domain)
        .bind(non_empty(&req.icp))
        .bind(company)
        .bind(task_pg_array(req.task_id))
        .fetch_one(&mut *tx)
        .await?
        .try_get(0)?;
    tx.commit().await?;
    Ok(id)
}

pub async fn upsert_ip(pool: &DbPool, req: &UpsertIpReq) -> Result<i64, DbError> {
    if req.ip.is_empty() {
        return Err(DbError::Validation("ip is required".into()));
    }
    let ip = req
        .ip
        .parse::<IpAddr>()
        .map_err(|_| {
            DbError::Validation(
                validate_asset_ip(&req.ip)
                    .err()
                    .unwrap_or_else(|| "invalid asset ip".into()),
            )
        })?
        .to_canonical();
    require_postgres(pool, "IP upsert").await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_company_scope(&mut tx).await?;
    let ip_str = ip.to_string();
    let company = resolve_company(&mut tx, "", &ip_str, "").await?;
    let ports = req
        .open_ports
        .iter()
        .map(|p| serde_json::json!({"port":p.port,"service":p.service}).to_string())
        .collect::<Vec<_>>();
    let sql = format!("INSERT INTO assets(type,ip,c_segment,bound_domains,open_ports,company_id,company_source,task_ids)
        VALUES ('ip',$1,CAST(CAST($2 AS TEXT) AS CIDR),CAST(CAST($3 AS TEXT) AS TEXT[]),
          CAST(CAST($4 AS TEXT) AS JSONB[]),$5,'scope',CAST(CAST($6 AS TEXT) AS BIGINT[]))
        ON CONFLICT (ip) WHERE type='ip' DO UPDATE SET
        bound_domains=(SELECT ARRAY(SELECT DISTINCT unnest(assets.bound_domains || EXCLUDED.bound_domains))),
        open_ports=(SELECT ARRAY(SELECT DISTINCT ON ((elem->>'port')::int) elem
            FROM unnest(assets.open_ports || EXCLUDED.open_ports) elem
            ORDER BY (elem->>'port')::int, CASE WHEN COALESCE(elem->>'service','') <> '' THEN 0 ELSE 1 END)),
        c_segment=COALESCE(assets.c_segment,EXCLUDED.c_segment),
        {KEEP_COMPANY}, {MERGE_TASKS}, last_seen=now() RETURNING id");
    let id = sqlx::query(&sql)
        .bind(ip_str)
        .bind(c_segment(ip))
        .bind(pg_array(req.bound_domains.iter().map(String::as_str)))
        .bind(pg_array(ports.iter().map(String::as_str)))
        .bind(company)
        .bind(task_pg_array(req.task_id))
        .fetch_one(&mut *tx)
        .await?
        .try_get(0)?;
    tx.commit().await?;
    Ok(id)
}

pub async fn append_ip_port(
    pool: &DbPool,
    ip: &str,
    port: i64,
    service: &str,
) -> Result<(), DbError> {
    if ip.is_empty() || port == 0 {
        return Ok(());
    }
    require_postgres(pool, "IP port append").await?;
    sqlx::query("UPDATE assets SET open_ports=(SELECT ARRAY(
        SELECT DISTINCT ON ((elem->>'port')::int) elem FROM unnest(open_ports || ARRAY[CAST(CAST($1 AS TEXT) AS JSONB)]) elem
        ORDER BY (elem->>'port')::int, CASE WHEN COALESCE(elem->>'service','') <> '' THEN 0 ELSE 1 END)),
        last_seen=now() WHERE type='ip' AND ip=$2")
        .bind(serde_json::json!({"port":port,"service":service}).to_string()).bind(ip).execute(pool).await?;
    Ok(())
}

pub async fn append_ip_bound_domain(pool: &DbPool, ip: &str, domain: &str) -> Result<(), DbError> {
    if ip.is_empty() || domain.is_empty() {
        return Ok(());
    }
    require_postgres(pool, "IP domain append").await?;
    sqlx::query("UPDATE assets SET bound_domains=(SELECT ARRAY(SELECT DISTINCT unnest(bound_domains || ARRAY[CAST($1 AS TEXT)]))),
        last_seen=now() WHERE type='ip' AND ip=$2").bind(domain).bind(ip).execute(pool).await?;
    Ok(())
}

pub async fn upsert_app(pool: &DbPool, req: &UpsertAppReq) -> Result<i64, DbError> {
    if req.name.is_empty() {
        return Err(DbError::Validation("app name is required".into()));
    }
    require_postgres(pool, "app upsert").await?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    lock_company_scope(&mut tx).await?;
    let (company, source) = match req.company_id {
        Some(company) => (Some(company), "explicit"),
        None => (resolve_company(&mut tx, "", "", &req.icp).await?, "scope"),
    };
    let conflict = if req.bundle_id.is_empty() {
        "(app_name) WHERE type='app' AND bundle_id IS NULL"
    } else {
        "(bundle_id) WHERE type='app' AND bundle_id IS NOT NULL"
    };
    let sql = format!("INSERT INTO assets(type,bundle_id,app_name,category,app_description,app_icp,company_id,company_source,task_ids)
        VALUES ('app',$1,$2,$3,$4,$5,$6,$7,CAST(CAST($8 AS TEXT) AS BIGINT[]))
        ON CONFLICT {conflict} DO UPDATE SET app_name=COALESCE(EXCLUDED.app_name,assets.app_name),
        category=COALESCE(EXCLUDED.category,assets.category), app_description=COALESCE(EXCLUDED.app_description,assets.app_description),
        app_icp=COALESCE(EXCLUDED.app_icp,assets.app_icp), {PREFER_EXPLICIT_COMPANY}, {MERGE_TASKS}, last_seen=now() RETURNING id");
    let id = sqlx::query(&sql)
        .bind(non_empty(&req.bundle_id))
        .bind(&req.name)
        .bind(non_empty(&req.category))
        .bind(non_empty(&req.description))
        .bind(non_empty(&req.icp))
        .bind(company)
        .bind(source)
        .bind(task_pg_array(req.task_id))
        .fetch_one(&mut *tx)
        .await?
        .try_get(0)?;
    tx.commit().await?;
    Ok(id)
}

fn task_asset_invalid(message: &str) -> DbError {
    DbError::Validation(format!("invalid task asset association: {message}"))
}

fn normalize_source<'a>(source: &str, summary: &'a str) -> Result<(String, &'a str), DbError> {
    let summary = summary.trim();
    if summary.chars().count() > MAX_TASK_ASSET_SUMMARY_RUNES {
        return Err(task_asset_invalid("source summary exceeds 500 characters"));
    }
    let source = non_empty(source.trim()).unwrap_or("system").to_lowercase();
    Ok((source, summary))
}

pub async fn set_task_asset_source(
    pool: &DbPool,
    task: i64,
    asset: i64,
    source: &str,
    summary: &str,
    node: Option<i64>,
) -> Result<(), DbError> {
    if task <= 0 || asset <= 0 {
        return Err(task_asset_invalid("task and asset ids must be positive"));
    }
    let (source, summary) = normalize_source(source, summary)?;
    let pg = detect_engine(pool).await? == "postgres";
    let sql = format!("INSERT INTO task_asset_links(task_id, asset_id, source, source_summary, source_node_id)
        SELECT task.id, asset.id, $1, $2, $3 FROM tasks task JOIN assets asset ON asset.id=$4 AND {}
        WHERE task.id=$5 AND task.deleted_at IS NULL
        ON CONFLICT(task_id,asset_id) DO UPDATE SET source=EXCLUDED.source, source_summary=EXCLUDED.source_summary,
        source_node_id=COALESCE(EXCLUDED.source_node_id,task_asset_links.source_node_id)",
        if pg { "task.id=ANY(asset.task_ids)" } else { "EXISTS (SELECT 1 FROM json_each(asset.task_ids) WHERE value=task.id)" });
    let result = sqlx::query(&sql)
        .bind(source)
        .bind(summary)
        .bind(node)
        .bind(asset)
        .bind(task)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(task_asset_invalid(
            "task or asset association does not exist",
        ));
    }
    Ok(())
}

pub async fn attach_assets_to_task(
    pool: &DbPool,
    task: i64,
    ids: &[i64],
    summary: &str,
) -> Result<TaskAssetMutation, DbError> {
    if ids.is_empty() {
        return Err(task_asset_invalid("asset_ids is required"));
    }
    let mut unique = HashSet::new();
    for &id in ids {
        if id <= 0 {
            return Err(task_asset_invalid("asset id must be positive"));
        }
        unique.insert(id);
        if unique.len() > MAX_TASK_ASSET_MUTATION_COUNT {
            return Err(task_asset_invalid("at most 100 assets per request"));
        }
    }
    let (_, summary) = normalize_source("manual", summary)?;
    if summary.is_empty() {
        return Err(task_asset_invalid("source_summary is required"));
    }
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let task_row = sqlx::query(if pg {
        "SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR SHARE"
    } else {
        "SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL"
    })
    .bind(task)
    .fetch_optional(&mut *tx)
    .await?;
    if task_row.is_none() {
        return Err(DbError::NotFound("task not found".into()));
    }
    let mut unique = unique.into_iter().collect::<Vec<_>>();
    unique.sort_unstable();
    let mut result = TaskAssetMutation::default();
    for id in unique {
        let row = sqlx::query(if pg {
            "SELECT CAST(array_to_json(task_ids) AS TEXT) FROM assets WHERE id=$1 FOR UPDATE"
        } else {
            "SELECT task_ids FROM assets WHERE id=$1"
        })
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DbError::NotFound("asset not found".into()))?;
        let ids: Vec<i64> = row_json(&row, 0)?;
        if ids.contains(&task) {
            result.existing += 1;
        } else {
            let sql = if pg {
                "UPDATE assets SET task_ids=array_append(task_ids,$1) WHERE id=$2"
            } else {
                "UPDATE assets SET task_ids=json_insert(task_ids,'$[#]',$1) WHERE id=$2"
            };
            sqlx::query(sql)
                .bind(task)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            result.attached += 1;
        }
        // Provenance must be written after the asset trigger has run.
        sqlx::query("INSERT INTO task_asset_links(task_id,asset_id,source,source_summary) VALUES ($1,$2,'manual',$3)
            ON CONFLICT(task_id,asset_id) DO UPDATE SET source='manual', source_summary=EXCLUDED.source_summary, source_node_id=NULL")
            .bind(task).bind(id).bind(summary).execute(&mut *tx).await?;
        result.requested += 1;
    }
    tx.commit().await?;
    Ok(result)
}

pub async fn detach_asset_from_task(pool: &DbPool, task: i64, id: i64) -> Result<bool, DbError> {
    if task <= 0 || id <= 0 {
        return Err(task_asset_invalid("task and asset ids must be positive"));
    }
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let sql = if pg {
        "UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE id=$2 AND $1=ANY(task_ids)"
    } else {
        "UPDATE assets SET task_ids=(SELECT json_group_array(value) FROM json_each(task_ids) WHERE value<>$1)
            WHERE id=$2 AND EXISTS(SELECT 1 FROM json_each(task_ids) WHERE value=$1)"
    };
    let detached = sqlx::query(sql)
        .bind(task)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        > 0;
    if detached && !pg {
        sqlx::query("DELETE FROM task_asset_links WHERE task_id=$1 AND asset_id=$2")
            .bind(task)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(detached)
}

pub async fn intent_assets(pool: &DbPool, task: i64) -> Result<Vec<IntentAsset>, DbError> {
    let rows = sqlx::query("WITH context AS (
        SELECT id AS task_id, exploration_id, CAST(false AS BOOLEAN) AS inherited FROM tasks WHERE id=$1 AND deleted_at IS NULL
        UNION ALL SELECT source.id, source.exploration_id, CAST(true AS BOOLEAN) FROM task_relations relation
        JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL WHERE relation.task_id=$1
    ) SELECT intent.id, asset.id, asset.type, CASE asset.type
         WHEN 'root_domain' THEN COALESCE(asset.domain,'') WHEN 'subdomain' THEN COALESCE(asset.domain,'')
         WHEN 'ip' THEN COALESCE(asset.ip,'') WHEN 'app' THEN COALESCE(asset.app_name,'')
         WHEN 'service' THEN COALESCE(NULLIF(asset.url,''), NULLIF(
             COALESCE(NULLIF(asset.domain,''),NULLIF(asset.ip,''),'') || CASE WHEN asset.port IS NULL THEN ''
             WHEN COALESCE(NULLIF(asset.domain,''),NULLIF(asset.ip,'')) IS NULL THEN CAST(asset.port AS TEXT)
             ELSE ':' || CAST(asset.port AS TEXT) END,''), NULLIF(asset.service_name,''), '#' || CAST(asset.id AS TEXT))
         WHEN 'endpoint' THEN COALESCE(NULLIF(asset.url,''), '#' || CAST(asset.id AS TEXT))
         ELSE '#' || CAST(asset.id AS TEXT) END,
       COALESCE(link.source,'anchor'), COALESCE(NULLIF(link.source_summary,''),'intent anchored this asset on the blackboard'),
       link.source_node_id, context.task_id, context.inherited
       FROM context JOIN exploration_nodes intent ON intent.exploration_id=context.exploration_id AND intent.kind='intent'
       JOIN exploration_anchors anchor ON anchor.node_id=intent.id JOIN assets asset ON asset.id=anchor.asset_id
       LEFT JOIN task_asset_links link ON link.task_id=context.task_id AND link.asset_id=asset.id
       WHERE NOT context.inherited OR intent.state IN ('done','blocked','exhausted','stopped')
       ORDER BY context.inherited,intent.id DESC,asset.id").bind(task).fetch_all(pool).await?;
    let pg = detect_engine(pool).await? == "postgres";
    rows.iter()
        .map(|row| {
            Ok(IntentAsset {
                intent_id: row.try_get(0)?,
                asset_id: row.try_get(1)?,
                typ: row.try_get(2)?,
                label: row.try_get(3)?,
                source: row.try_get(4)?,
                source_summary: row.try_get(5)?,
                source_node_id: row.try_get(6)?,
                source_task_id: row.try_get(7)?,
                inherited: if pg {
                    row.try_get(8)?
                } else {
                    row.try_get::<i64, _>(8)? != 0
                },
            })
        })
        .collect()
}

const DIRECT_CONTEXT: &str = "context_tasks AS (
    SELECT id AS task_id, exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL
    UNION ALL SELECT source.id, source.exploration_id FROM task_relations relation
    JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL WHERE relation.task_id=$1
)";

// CIDR matching in the production schema uses inet containment and try_inet.
// Keep the approved scope and coverage match predicates separate: only the
// approved path additionally matches IP-literal domain values.
fn scope_predicate(approved: bool) -> String {
    let guard = if approved {
        "ts.approved_by_operator=true AND"
    } else {
        ""
    };
    let ip_domain = if approved {
        "OR ts.net >>= try_inet(a.domain)"
    } else {
        ""
    };
    format!(
        "{guard} (
       (ts.kind='company' AND a.company_id=ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain=ts.domain)
    OR (ts.kind='subdomain' AND a.domain=ts.domain)
    OR (ts.kind IN ('ip','cidr') AND (ts.net >>= try_inet(a.ip) {ip_domain}))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g'))=ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g'))=ts.value))
    )"
    )
}

fn scope_cte() -> String {
    format!(
        "WITH {DIRECT_CONTEXT}, target AS (
        SELECT DISTINCT a.id FROM assets a JOIN task_scope ts ON {}
        JOIN context_tasks ctx ON ctx.task_id=ts.task_id)",
        scope_predicate(true)
    )
}

fn coverage_cte() -> String {
    format!("WITH {DIRECT_CONTEXT},
    target AS (
      SELECT DISTINCT a.id, a.type, COALESCE(a.url,a.domain,a.ip,a.app_name,a.root_domain,'') AS label
      FROM assets a JOIN task_scope ts ON {} JOIN context_tasks ctx ON ctx.task_id=ts.task_id
      WHERE ts.source <> 'auto' OR EXISTS (
        SELECT 1 FROM task_scope d WHERE d.task_id=ts.task_id AND d.source <> 'auto' AND (
          (d.kind IN ('root_domain','subdomain') AND ts.domain IS NOT NULL
            AND (ts.domain=d.domain OR right(ts.domain,length(d.domain)+1)='.' || d.domain))
          OR (d.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.net <<= d.net)))
      UNION
      SELECT a.id,a.type,COALESCE(a.url,a.domain,a.ip,a.app_name,a.root_domain,'')
      FROM assets a JOIN exploration_anchors ea ON ea.asset_id=a.id
      JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
      JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
    ), tested AS (
      SELECT DISTINCT ea.asset_id FROM exploration_anchors ea
      JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
      JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
    )", scope_predicate(false))
}

pub async fn query_dsl_in_scope(
    pool: &DbPool,
    dsl: &str,
    typ: &str,
    task: i64,
    limit: i64,
    offset: i64,
) -> Result<Vec<Asset>, DbError> {
    if task <= 0 {
        return query_dsl(pool, dsl, typ, 0, limit, offset).await;
    }
    let ast = parse_dsl(dsl).map_err(DbError::Validation)?;
    let (filter, binds) = build_dsl_where(ast.as_ref(), 1, true).map_err(DbError::Validation)?;
    require_postgres(pool, "approved scope queries").await?;
    let mut args = vec![DslArg::Integer(task)];
    args.extend(binds);
    let mut sql = format!(
        "{} {} WHERE {filter} AND id IN (SELECT id FROM target)",
        scope_cte(),
        asset_select(true)
    );
    add_type(&mut sql, &mut args, typ);
    add_page(&mut sql, &mut args, default_limit(limit), offset, true);
    assets(pool, &sql, &args, Some(task)).await
}

pub async fn get_by_ids_in_scope(
    pool: &DbPool,
    task: i64,
    ids: &[i64],
) -> Result<Vec<Asset>, DbError> {
    if task <= 0 {
        return get_by_ids(pool, ids).await;
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    require_postgres(pool, "approved scope queries").await?;
    let sql = format!(
        "{} {} WHERE id IN ({}) AND id IN (SELECT id FROM target) ORDER BY last_seen DESC,id DESC",
        scope_cte(),
        asset_select(true),
        placeholders(1, ids.len())
    );
    let args = std::iter::once(task)
        .chain(ids.iter().copied())
        .map(DslArg::Integer)
        .collect::<Vec<_>>();
    assets(pool, &sql, &args, Some(task)).await
}

pub async fn list_task_scope_with_sources(
    pool: &DbPool,
    task: i64,
) -> Result<Vec<TaskScope>, DbError> {
    require_postgres(pool, "source scope queries").await?;
    let sql = format!("WITH {DIRECT_CONTEXT} SELECT ts.id,ts.task_id,ts.kind,ts.company_id,
        COALESCE(c.name,''),COALESCE(ts.domain,''),COALESCE(CAST(ts.net AS TEXT),''),COALESCE(ts.value,''),
        ts.source,COALESCE(ts.reason,''),COALESCE(ts.expanded,false),COALESCE(ts.approved_by_operator,false)
        FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id LEFT JOIN companies c ON c.id=ts.company_id
        ORDER BY CASE WHEN ts.task_id=$1 THEN 0 ELSE 1 END,ts.id");
    sqlx::query(&sql)
        .bind(task)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| {
            Ok(TaskScope {
                id: row.try_get(0)?,
                task_id: row.try_get(1)?,
                kind: row.try_get(2)?,
                company_id: row.try_get::<Option<i64>, _>(3)?.filter(|id| *id > 0),
                company_name: row.try_get(4)?,
                domain: row.try_get(5)?,
                net: row.try_get(6)?,
                value: row.try_get(7)?,
                source: row.try_get(8)?,
                reason: row.try_get(9)?,
                expanded: row.try_get(10)?,
                approved_by_operator: row.try_get(11)?,
            })
        })
        .collect()
}

pub async fn task_coverage_with_sources(pool: &DbPool, task: i64) -> Result<Coverage, DbError> {
    require_postgres(pool, "source coverage queries").await?;
    let scope_sql = format!("WITH {DIRECT_CONTEXT} SELECT count(*) FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id");
    let scope_rows = count(pool, &scope_sql, &[DslArg::Integer(task)]).await?;
    let sql = format!(
        "{} SELECT type, count(*), count(*) FILTER (WHERE id IN (SELECT asset_id FROM tested))
        FROM target GROUP BY type ORDER BY type",
        coverage_cte()
    );
    let rows = sqlx::query(&sql).bind(task).fetch_all(pool).await?;
    let mut coverage = Coverage {
        scope_rows,
        ..Default::default()
    };
    for row in rows {
        let by_type = CoverageByType {
            typ: row.try_get(0)?,
            total: row.try_get(1)?,
            tested: row.try_get(2)?,
        };
        coverage.denominator += by_type.total;
        coverage.tested += by_type.tested;
        coverage.by_type.push(by_type);
    }
    if coverage.denominator > 0 {
        coverage.pct = Some(coverage.tested as f64 / coverage.denominator as f64);
    }
    Ok(coverage)
}

pub async fn list_untested_assets_with_sources(
    pool: &DbPool,
    task: i64,
    typ: &str,
    limit: i64,
    offset: i64,
) -> Result<(Vec<CoverageAsset>, i64), DbError> {
    require_postgres(pool, "source backlog queries").await?;
    let cte = coverage_cte();
    let mut filter = "id NOT IN (SELECT asset_id FROM tested)".to_owned();
    let mut args = vec![DslArg::Integer(task)];
    add_type(&mut filter, &mut args, typ);
    let total = count(
        pool,
        &format!("{cte} SELECT count(*) FROM target WHERE {filter}"),
        &args,
    )
    .await?;
    let limit = push_arg(
        &mut args,
        DslArg::Integer(if limit > 0 { limit } else { 10 }),
    );
    let offset = push_arg(&mut args, DslArg::Integer(offset.max(0)));
    let sql = format!("{cte} SELECT id,type,label FROM target WHERE {filter} ORDER BY id LIMIT {limit} OFFSET {offset}");
    let rows = bind_args(&sql, &args)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| {
            Ok(CoverageAsset {
                id: row.try_get(0)?,
                typ: row.try_get(1)?,
                label: row.try_get(2)?,
            })
        })
        .collect::<Result<Vec<_>, DbError>>()?;
    Ok((rows, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rule_crud_orders_builtins_first() {
        let pool = crate::foundation::open_sqlite("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(
            "CREATE TABLE asset_intercept_rules (
            id INTEGER PRIMARY KEY, enabled BOOLEAN NOT NULL, kind TEXT NOT NULL,
            pattern TEXT NOT NULL, note TEXT NOT NULL, builtin BOOLEAN NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
            INSERT INTO asset_intercept_rules(enabled,kind,pattern,note,builtin)
            VALUES (true,'exact_domain','builtin.example','',true);",
        )
        .execute(&pool)
        .await
        .unwrap();
        let user =
            create_asset_intercept_rule(&pool, "domain_suffix", "example.test", "note", true)
                .await
                .unwrap();
        let updated = update_asset_intercept_rule(
            &pool,
            user.id,
            "exact_domain",
            "a.example.test",
            "new",
            true,
        )
        .await
        .unwrap();
        assert_eq!(updated.pattern, "a.example.test");
        toggle_asset_intercept_rule(&pool, user.id, false)
            .await
            .unwrap();
        let rules = list_asset_intercept_rules(&pool).await.unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules[0].builtin);
        assert!(!rules[1].enabled);
        delete_asset_intercept_rule(&pool, user.id).await.unwrap();
        assert_eq!(list_asset_intercept_rules(&pool).await.unwrap().len(), 1);
    }
}
