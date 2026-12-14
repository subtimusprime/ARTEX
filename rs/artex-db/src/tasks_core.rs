//! Task registry, scheduling state and execution records.
use crate::foundation::{DbError, DbPool, detect_engine, parse_db_ts};
use chrono::{DateTime, Utc};

pub async fn set_paused(pool: &DbPool, id: i64, paused: bool) -> Result<(), DbError> {
    sqlx::query("UPDATE tasks SET paused=$1 WHERE id=$2").bind(paused).bind(id).execute(pool).await?;
    Ok(())
}

pub async fn enqueue(pool: &DbPool, id: i64, mode: &str) -> Result<(), DbError> {
    if !matches!(mode, "bootstrap" | "resume") {
        return Err(DbError::Validation(format!("invalid queue mode {mode:?}")));
    }
    sqlx::query("UPDATE tasks SET queued=true, queued_at=CASE WHEN queued THEN COALESCE(queued_at,CURRENT_TIMESTAMP) ELSE CURRENT_TIMESTAMP END, queue_mode=CASE WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap' ELSE 'resume' END WHERE id=$1")
        .bind(id).bind(mode).execute(pool).await?;
    Ok(())
}

pub async fn dequeue(pool: &DbPool, id: i64, clear_mode: bool) -> Result<(), DbError> {
    sqlx::query("UPDATE tasks SET queued=false, queued_at=NULL, queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END WHERE id=$1")
        .bind(id).bind(clear_mode).execute(pool).await?;
    Ok(())
}

pub async fn set_queued(pool: &DbPool, id: i64, queued: bool) -> Result<(), DbError> {
    if queued { enqueue(pool, id, "bootstrap").await } else { dequeue(pool, id, true).await }
}

pub async fn set_status(pool: &DbPool, id: i64, status: &str) -> Result<(), DbError> {
    sqlx::query("UPDATE tasks SET status=$1, completed_at=CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at,CURRENT_TIMESTAMP) ELSE NULL END, end_reason=CASE WHEN $1 IN ('done','failed','timeout') THEN end_reason ELSE '' END WHERE id=$2")
        .bind(status).bind(id).execute(pool).await?;
    Ok(())
}

pub async fn set_terminal_status_guarded(pool: &DbPool, id: i64, status: &str, end_reason: &str) -> Result<bool, DbError> {
    Ok(sqlx::query("UPDATE tasks SET status=$1, completed_at=COALESCE(completed_at,CURRENT_TIMESTAMP), end_reason=$3 WHERE id=$2 AND status NOT IN ('done','failed','timeout')")
        .bind(status).bind(id).bind(end_reason).execute(pool).await?.rows_affected() > 0)
}

pub async fn clear_run_end_reason(pool: &DbPool, id: i64) -> Result<(), DbError> {
    sqlx::query("UPDATE tasks SET end_reason='' WHERE id=$1 AND end_reason<>'' AND status NOT IN ('done','failed','timeout')").bind(id).execute(pool).await?;
    Ok(())
}

pub async fn stamp_first_run(pool: &DbPool, id: i64, timeout_seconds: i64) -> Result<Option<DateTime<Utc>>, DbError> {
    let deadline = if detect_engine(pool).await? == "postgres" {
        "CURRENT_TIMESTAMP + make_interval(secs => $2)"
    } else {
        "datetime('now', '+' || $2 || ' seconds')"
    };
    let deadline: Option<String> = sqlx::query_scalar(&format!("UPDATE tasks SET first_run_at=COALESCE(first_run_at,CURRENT_TIMESTAMP), deadline_at=CASE WHEN first_run_at IS NOT NULL THEN deadline_at WHEN $2 > 0 THEN {deadline} ELSE NULL END WHERE id=$1 RETURNING CAST(deadline_at AS TEXT)"))
        .bind(id).bind(timeout_seconds).fetch_one(pool).await?;
    deadline.as_deref().map(parse_db_ts).transpose()
}

pub async fn extend_task_timeout(pool: &DbPool, id: i64, add_seconds: i64) -> Result<(i64, Option<DateTime<Utc>>), DbError> {
    if add_seconds <= 0 { return Err(DbError::Validation("seconds must be positive".into())); }
    let deadline = if detect_engine(pool).await? == "postgres" {
        "GREATEST(deadline_at,CURRENT_TIMESTAMP) + make_interval(secs => $2)"
    } else {
        "datetime(MAX(COALESCE(deadline_at,CURRENT_TIMESTAMP),CURRENT_TIMESTAMP), '+' || $2 || ' seconds')"
    };
    let (seconds, deadline): (i64, Option<String>) = sqlx::query_as(&format!("UPDATE tasks SET timeout_seconds=CASE WHEN timeout_seconds > 0 THEN timeout_seconds+$2 ELSE $2 END, deadline_at=CASE WHEN deadline_at IS NOT NULL OR first_run_at IS NOT NULL THEN {deadline} ELSE NULL END WHERE id=$1 AND deleted_at IS NULL RETURNING CAST(timeout_seconds AS BIGINT), CAST(deadline_at AS TEXT)"))
        .bind(id).bind(add_seconds).fetch_one(pool).await?;
    Ok((seconds, deadline.as_deref().map(parse_db_ts).transpose()?))
}

pub use artex_core::tasks_core::*;
use sqlx::any::AnyRow;
use sqlx::{Acquire, AnyConnection, Row};

fn ts(row: &AnyRow, index: usize) -> Result<DateTime<Utc>, DbError> {
    parse_db_ts(&row.try_get::<String, _>(index)?)
}

fn opt_ts(row: &AnyRow, index: usize) -> Result<Option<DateTime<Utc>>, DbError> {
    row.try_get::<Option<String>, _>(index)?.as_deref().map(parse_db_ts).transpose()
}

fn json_error(err: serde_json::Error) -> DbError {
    DbError::Validation(err.to_string())
}

fn validation(prefix: &str, message: impl std::fmt::Display) -> DbError {
    DbError::Validation(format!("{prefix}: {message}"))
}

fn normalize_name(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn validate_text(value: &str, field: &str, max: usize, prefix: &str) -> Result<(), DbError> {
    if value.is_empty() {
        return Err(validation(prefix, format_args!("{field} is required")));
    }
    if value.chars().count() > max {
        return Err(validation(prefix, format_args!("{field} exceeds {max} characters")));
    }
    Ok(())
}

fn unique_or(err: sqlx::Error, conflict: &str) -> DbError {
    match err {
        sqlx::Error::Database(ref e) if e.is_unique_violation() => DbError::Validation(conflict.into()),
        _ => err.into(),
    }
}

const CATEGORY_COLS: &str = "id,name,nkey,(SELECT COUNT(*) FROM tasks WHERE category_id=task_categories.id AND deleted_at IS NULL),CAST(created_at AS TEXT),CAST(updated_at AS TEXT)";

fn category_row(row: &AnyRow) -> Result<TaskCategory, DbError> {
    Ok(TaskCategory { id: row.try_get(0)?, name: row.try_get(1)?, nkey: row.try_get(2)?, task_count: row.try_get(3)?, created_at: ts(row,4)?, updated_at: ts(row,5)? })
}

pub async fn create_task_category(pool: &DbPool, name: &str) -> Result<TaskCategory, DbError> {
    let name = normalize_name(name);
    validate_text(&name, "name", MAX_TASK_CATEGORY_NAME_RUNES, ERR_TASK_CATEGORY_INVALID)?;
    let row = sqlx::query("INSERT INTO task_categories(name,nkey) VALUES ($1,$2) ON CONFLICT (nkey) DO NOTHING RETURNING id,name,nkey,CAST(0 AS BIGINT),CAST(created_at AS TEXT),CAST(updated_at AS TEXT)")
        .bind(&name).bind(name.to_lowercase()).fetch_optional(pool).await?
        .ok_or_else(|| DbError::Validation(ERR_TASK_CATEGORY_NAME_CONFLICT.into()))?;
    category_row(&row)
}

pub async fn list_task_categories(pool: &DbPool) -> Result<Vec<TaskCategory>, DbError> {
    sqlx::query(&format!("SELECT {CATEGORY_COLS} FROM task_categories ORDER BY name,id"))
        .fetch_all(pool).await?.iter().map(category_row).collect()
}

async fn read_category<'a>(executor: impl sqlx::Executor<'a, Database = sqlx::Any>, id: i64) -> Result<Option<TaskCategory>, DbError> {
    sqlx::query(&format!("SELECT {CATEGORY_COLS} FROM task_categories WHERE id=$1"))
        .bind(id).fetch_optional(executor).await?.as_ref().map(category_row).transpose()
}

pub async fn get_task_category(pool: &DbPool, id: i64) -> Result<Option<TaskCategory>, DbError> {
    read_category(pool, id).await
}

pub async fn rename_task_category(pool: &DbPool, id: i64, name: &str) -> Result<TaskCategory, DbError> {
    let name = normalize_name(name);
    validate_text(&name, "name", MAX_TASK_CATEGORY_NAME_RUNES, ERR_TASK_CATEGORY_INVALID)?;
    let row = sqlx::query(&format!("UPDATE task_categories SET name=$2,nkey=$3,updated_at=CURRENT_TIMESTAMP WHERE id=$1 RETURNING {CATEGORY_COLS}"))
        .bind(id).bind(&name).bind(name.to_lowercase()).fetch_optional(pool).await
        .map_err(|e| unique_or(e, ERR_TASK_CATEGORY_NAME_CONFLICT))?
        .ok_or_else(|| DbError::NotFound(ERR_TASK_CATEGORY_NOT_FOUND.into()))?;
    category_row(&row)
}

pub async fn delete_task_category(pool: &DbPool, id: i64) -> Result<bool, DbError> {
    Ok(sqlx::query("DELETE FROM task_categories WHERE id=$1").bind(id).execute(pool).await?.rows_affected() > 0)
}

fn validate_category_id(id: Option<i64>) -> Result<(), DbError> {
    if id.is_some_and(|id| id <= 0) {
        return Err(validation(ERR_TASK_CATEGORY_INVALID, "category id must be positive"));
    }
    Ok(())
}

async fn lock_category(conn: &mut AnyConnection, id: i64, pg: bool) -> Result<(), DbError> {
    let sql = if pg { "SELECT id FROM task_categories WHERE id=$1 FOR KEY SHARE" } else { "SELECT id FROM task_categories WHERE id=$1" };
    sqlx::query_scalar::<_, i64>(sql).bind(id).fetch_optional(conn).await?
        .ok_or_else(|| DbError::NotFound(ERR_TASK_CATEGORY_NOT_FOUND.into()))?;
    Ok(())
}

pub async fn set_task_category(pool: &DbPool, task_id: i64, category_id: Option<i64>) -> Result<Option<TaskCategory>, DbError> {
    validate_category_id(category_id)?;
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    // Check the task first to retain the single-item API's missing-task precedence.
    let sql = if pg { "SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE" } else { "SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL" };
    sqlx::query_scalar::<_, i64>(sql).bind(task_id).fetch_optional(&mut *tx).await?
        .ok_or_else(|| DbError::NotFound(ERR_TASK_CATEGORY_TASK_NOT_FOUND.into()))?;
    if let Some(id) = category_id { lock_category(&mut tx, id, pg).await?; }
    sqlx::query("UPDATE tasks SET category_id=$2 WHERE id=$1 AND deleted_at IS NULL")
        .bind(task_id).bind(category_id).execute(&mut *tx).await?;
    let category = if let Some(id) = category_id { read_category(&mut *tx,id).await? } else { None };
    tx.commit().await?;
    Ok(category)
}

pub async fn set_tasks_category(pool: &DbPool, task_ids: &[i64], category_id: Option<i64>) -> Result<(Vec<i64>, Option<TaskCategory>), DbError> {
    if task_ids.is_empty() { return Err(validation(ERR_TASK_CATEGORY_INVALID, "task ids are required")); }
    if task_ids.len() > MAX_TASK_CATEGORY_BATCH_SIZE { return Err(validation(ERR_TASK_CATEGORY_INVALID, format_args!("at most {MAX_TASK_CATEGORY_BATCH_SIZE} tasks per request"))); }
    if task_ids.iter().any(|&id| id <= 0) { return Err(validation(ERR_TASK_CATEGORY_INVALID, "task id must be positive")); }
    validate_category_id(category_id)?;
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    if let Some(id) = category_id { lock_category(&mut tx, id, pg).await?; }
    let args = crate::foundation::in_list_args(task_ids.len());
    let sql = format!("UPDATE tasks SET category_id=$1 WHERE id IN ({args}) AND deleted_at IS NULL RETURNING id");
    let mut query = sqlx::query_scalar(&sql).bind(category_id);
    for id in task_ids { query = query.bind(*id); }
    let updated = query.fetch_all(&mut *tx).await?;
    let category = if let Some(id) = category_id { read_category(&mut *tx,id).await? } else { None };
    tx.commit().await?;
    Ok((updated, category))
}

const TEMPLATE_COLS: &str = "id,name,nkey,description,goal,category_id,CAST(intercept_rules AS TEXT),CAST(created_at AS TEXT),CAST(updated_at AS TEXT)";

fn template_row(row: &AnyRow) -> Result<TaskTemplate, DbError> {
    let rules: Option<String> = row.try_get(6)?;
    let intercept_rules = match rules.as_deref() {
        Some(raw) if !raw.is_empty() => serde_json::from_str::<Option<Vec<_>>>(raw).map_err(json_error)?.unwrap_or_default(),
        _ => Vec::new(),
    };
    Ok(TaskTemplate { id: row.try_get(0)?, name: row.try_get(1)?, nkey: row.try_get(2)?, description: row.try_get(3)?, goal: row.try_get(4)?, category_id: row.try_get(5)?, intercept_rules, created_at: ts(row,7)?, updated_at: ts(row,8)? })
}

fn template_name(name: &str) -> Result<String, DbError> {
    let name = normalize_name(name);
    validate_text(&name, "name", MAX_TASK_TEMPLATE_NAME_RUNES, ERR_TASK_TEMPLATE_INVALID)?;
    Ok(name)
}

fn template_text<'a>(s: &'a str, field: &str) -> Result<&'a str, DbError> {
    let s = s.trim();
    validate_text(s, field, MAX_TASK_TEMPLATE_TEXT_RUNES, ERR_TASK_TEMPLATE_INVALID)?;
    Ok(s)
}

pub async fn create_task_template(pool: &DbPool, input: &TaskTemplateInput) -> Result<TaskTemplate, DbError> {
    let name = template_name(&input.name)?;
    let description = template_text(&input.description, "description")?;
    let goal = template_text(&input.goal, "goal")?;
    let rules_param = if detect_engine(pool).await? == "postgres" { "CAST($6 AS JSONB)" } else { "$6" };
    let sql = format!("INSERT INTO task_templates(name,nkey,description,goal,category_id,intercept_rules) VALUES ($1,$2,$3,$4,$5,{rules_param}) ON CONFLICT (nkey) DO NOTHING RETURNING {TEMPLATE_COLS}");
    let row = sqlx::query(&sql).bind(&name).bind(name.to_lowercase()).bind(description).bind(goal)
        .bind(input.category_id).bind(serde_json::to_string(&input.intercept_rules).map_err(json_error)?)
        .fetch_optional(pool).await?.ok_or_else(|| DbError::Validation(ERR_TASK_TEMPLATE_NAME_CONFLICT.into()))?;
    template_row(&row)
}

pub async fn list_task_templates(pool: &DbPool) -> Result<Vec<TaskTemplate>, DbError> {
    sqlx::query(&format!("SELECT {TEMPLATE_COLS} FROM task_templates ORDER BY updated_at DESC,id DESC"))
        .fetch_all(pool).await?.iter().map(template_row).collect()
}

pub async fn get_task_template(pool: &DbPool, id: i64) -> Result<Option<TaskTemplate>, DbError> {
    sqlx::query(&format!("SELECT {TEMPLATE_COLS} FROM task_templates WHERE id=$1")).bind(id)
        .fetch_optional(pool).await?.as_ref().map(template_row).transpose()
}

/// Legacy replacement updates only the three text fields.
pub async fn update_task_template(pool: &DbPool, id: i64, input: &TaskTemplateInput) -> Result<TaskTemplate, DbError> {
    patch_task_template(pool, id, &TaskTemplatePatch { name: Some(input.name.clone()), description: Some(input.description.clone()), goal: Some(input.goal.clone()), ..Default::default() }).await
}

pub async fn patch_task_template(pool: &DbPool, id: i64, patch: &TaskTemplatePatch) -> Result<TaskTemplate, DbError> {
    if patch.name.is_none() && patch.description.is_none() && patch.goal.is_none() && !patch.set_category_id && !patch.set_intercept_rules {
        return Err(validation(ERR_TASK_TEMPLATE_INVALID, "no fields supplied"));
    }
    let name = patch.name.as_deref().map(template_name).transpose()?;
    let nkey = name.as_ref().map(|name| name.to_lowercase());
    let description = patch.description.as_deref().map(|s| template_text(s,"description")).transpose()?;
    let goal = patch.goal.as_deref().map(|s| template_text(s,"goal")).transpose()?;
    let rules_param = if detect_engine(pool).await? == "postgres" { "CAST($9 AS JSONB)" } else { "$9" };
    let sql = format!("UPDATE task_templates SET name=COALESCE($2,name),nkey=COALESCE($3,nkey),description=COALESCE($4,description),goal=COALESCE($5,goal),category_id=CASE WHEN $6 THEN $7 ELSE category_id END,intercept_rules=CASE WHEN $8 THEN {rules_param} ELSE intercept_rules END,updated_at=CURRENT_TIMESTAMP WHERE id=$1 RETURNING {TEMPLATE_COLS}");
    let row = sqlx::query(&sql).bind(id).bind(name).bind(nkey).bind(description).bind(goal).bind(patch.set_category_id).bind(patch.category_id).bind(patch.set_intercept_rules)
        .bind(serde_json::to_string(&patch.intercept_rules).map_err(json_error)?)
        .fetch_optional(pool).await.map_err(|e| unique_or(e,ERR_TASK_TEMPLATE_NAME_CONFLICT))?
        .ok_or_else(|| DbError::NotFound(ERR_TASK_TEMPLATE_NOT_FOUND.into()))?;
    template_row(&row)
}

pub async fn delete_task_template(pool: &DbPool, id: i64) -> Result<bool, DbError> {
    Ok(sqlx::query("DELETE FROM task_templates WHERE id=$1").bind(id).execute(pool).await?.rows_affected() > 0)
}

const TASK_COLS: &str = "id,COALESCE(name,''),category_id,
 COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
 description,goal,exploration_id,status,CASE WHEN paused THEN 1 ELSE 0 END,CASE WHEN queued THEN 1 ELSE 0 END,
 CAST(queued_at AS TEXT),COALESCE(queue_mode,''),llm_profile_id,active_llm_profile_id,COALESCE(parent_ref,''),
 CAST(pinned_at AS TEXT),CAST(created_at AS TEXT),CAST(completed_at AS TEXT),CAST(COALESCE(timeout_seconds,0) AS BIGINT),
 CAST(COALESCE(plan_heartbeat_seconds,300) AS BIGINT),CASE WHEN COALESCE(plan_quiet_mode,true) THEN 1 ELSE 0 END,
 CASE WHEN COALESCE(coverage_enabled,true) THEN 1 ELSE 0 END,CASE WHEN llm_rotate THEN 1 ELSE 0 END,
 CAST(first_run_at AS TEXT),CAST(deadline_at AS TEXT),CASE WHEN target_gate THEN 1 ELSE 0 END,
 COALESCE(NULLIF(task_mode,''),'goal'),COALESCE(coverage_profile,''),COALESCE(CAST(coverage_risk_classes AS TEXT),'[]'),CASE WHEN turbo THEN 1 ELSE 0 END";

fn flag(row: &AnyRow, index: usize) -> Result<bool, DbError> {
    Ok(row.try_get::<i64,_>(index)? != 0)
}

fn task_row(r: &AnyRow) -> Result<Task, DbError> {
    let pinned_at = opt_ts(r, 15)?;
    let risks: String = r.try_get(28)?;
    Ok(Task {
        id:r.try_get(0)?, name:r.try_get(1)?, category_id:r.try_get(2)?, category_name:r.try_get(3)?,
        description:r.try_get(4)?, goal:r.try_get(5)?, exploration_id:r.try_get(6)?, status:r.try_get(7)?,
        paused:flag(r,8)?, queued:flag(r,9)?, queued_at:opt_ts(r,10)?, queue_mode:r.try_get(11)?,
        llm_profile_id:r.try_get(12)?, active_llm_profile_id:r.try_get(13)?, parent_ref:r.try_get(14)?,
        pinned_at, pinned:pinned_at.is_some(), created_at:ts(r,16)?, completed_at:opt_ts(r,17)?,
        timeout_seconds:r.try_get(18)?, plan_heartbeat_seconds:r.try_get(19)?, plan_quiet_mode:flag(r,20)?,
        coverage_enabled:flag(r,21)?, llm_rotate:flag(r,22)?, first_run_at:opt_ts(r,23)?, deadline_at:opt_ts(r,24)?,
        target_gate:flag(r,25)?, task_mode:r.try_get(26)?, coverage_profile:r.try_get(27)?,
        coverage_risk_classes:serde_json::from_str(&risks).unwrap_or_default(), turbo:flag(r,29)?,
        ..Default::default()
    })
}

fn coverage_preset(profile: &str) -> Option<&'static [&'static str]> {
    match profile {
        "web_api" => Some(&["route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig"]),
        "auth_access" => Some(&["authn_bypass", "session_mgmt", "idor_bola", "privilege_escalation", "csrf_cors"]),
        "recon_surface" => Some(&["subdomain_asset", "port_service", "route_discovery", "js_static_secrets", "misconfig"]),
        _ => None,
    }
}

fn task_mode_and_coverage(opts: &TaskCreateOptions) -> Result<(String,String,Vec<String>),DbError> {
    let mut mode = opts.task_mode.trim().to_lowercase();
    if mode.is_empty() { mode = "goal".into(); }
    if !matches!(mode.as_str(),"goal"|"coverage") { return Err(DbError::Validation("invalid task_mode: must be goal or coverage".into())); }
    let mut profile = opts.coverage_profile.trim().to_lowercase();
    let mut risks = Vec::new();
    if !profile.is_empty() {
        risks.extend(coverage_preset(&profile).ok_or_else(|| DbError::Validation(format!("unknown coverage_profile: {profile:?} (valid: auth_access, recon_surface, web_api)")))?.iter().map(|s| String::from(*s)));
    }
    for value in &opts.coverage_risk_classes {
        let risk = normalize_name(&value.replace(char::is_control," ")).to_lowercase();
        if risk.chars().count() > 64 { return Err(DbError::Validation(format!("coverage risk class {risk:?} exceeds max length 64"))); }
        if !risk.is_empty() && !risks.contains(&risk) && risks.len() < 32 { risks.push(risk); }
    }
    if mode == "coverage" && risks.is_empty() {
        profile = "web_api".into();
        risks.extend(coverage_preset(&profile).into_iter().flatten().map(|s| String::from(*s)));
    }
    Ok((mode,profile,risks))
}

pub async fn create_task(pool: &DbPool, description: &str, goal: &str, llm_profile_id: Option<i64>, timeout_seconds: i64, plan_heartbeat_seconds: i64) -> Result<Task, DbError> {
    create_task_with_options(pool,description,goal,&TaskCreateOptions { llm_profile_ids:llm_profile_id.into_iter().collect(), timeout_seconds, plan_heartbeat_seconds, ..Default::default() }).await
}

pub async fn create_task_with_options(pool: &DbPool, description: &str, goal: &str, opts: &TaskCreateOptions) -> Result<Task, DbError> {
    if opts.source_task_ids.len() > MAX_TASK_SOURCE_COUNT {
        return Err(DbError::Validation(format!("too many source tasks: got {}, maximum is {MAX_TASK_SOURCE_COUNT}",opts.source_task_ids.len())));
    }
    let companies = normalize_task_company_ids(&opts.company_ids).map_err(DbError::Validation)?;
    validate_category_id(opts.category_id)?;
    let (mode,profile,risks) = task_mode_and_coverage(opts)?;
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    if let Some(id) = opts.category_id { lock_category(&mut tx,id,pg).await?; }
    let exploration_id: i64 = sqlx::query_scalar("INSERT INTO explorations(description,goal) VALUES($1,$2) RETURNING id")
        .bind(description).bind(goal).fetch_one(&mut *tx).await?;
    let origin = serde_json::json!({"summary": format!("Task origin: {description}; Goal: {goal}"), "description":description, "goal":goal}).to_string();
    let payload = if pg { "CAST($2 AS JSONB)" } else { "$2" };
    sqlx::query(&format!("INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES($1,'fact',{payload},0,'origin','system')"))
        .bind(exploration_id).bind(origin).execute(&mut *tx).await?;
    let active = opts.llm_profile_ids.first().copied();
    let has_scope = !companies.is_empty() || !opts.intercept_rules.is_empty();
    let risk_param = if pg { "CAST($16 AS JSONB)" } else { "$16" };
    let row = sqlx::query(&format!("INSERT INTO tasks(name,category_id,description,goal,exploration_id,llm_profile_id,active_llm_profile_id,timeout_seconds,plan_heartbeat_seconds,plan_quiet_mode,coverage_enabled,llm_rotate,target_gate,target_gate_opt_out,task_mode,coverage_profile,coverage_risk_classes,turbo)
       VALUES($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,{risk_param},$17) RETURNING {TASK_COLS}"))
        .bind(&opts.name).bind(opts.category_id).bind(description).bind(goal).bind(exploration_id).bind(active)
        .bind(opts.timeout_seconds.max(0)).bind(opts.plan_heartbeat_seconds.max(MIN_PLAN_HEARTBEAT_SECONDS))
        .bind(opts.plan_quiet_mode.unwrap_or(true)).bind(mode == "coverage" || opts.coverage_enabled.unwrap_or(true))
        .bind(opts.llm_rotate.unwrap_or(false)).bind(opts.target_gate.unwrap_or(has_scope)).bind(opts.target_gate == Some(false))
        .bind(mode).bind(profile).bind(serde_json::to_string(&risks).map_err(json_error)?).bind(opts.turbo).fetch_one(&mut *tx).await?;
    let mut task = task_row(&row)?;
    if task.turbo {
        record_switch(&mut tx,pg,&task,"turbo_changed","Turbo mode",(false,true),(&opts.turbo_changed_by,&opts.turbo_client_ip)).await?;
    }
    let mut seen = std::collections::HashSet::new();
    for &source in &opts.source_task_ids {
        if source <= 0 || source == task.id || !seen.insert(source) {
            return Err(DbError::Validation(format!("invalid or duplicate source task id {source}")));
        }
        let result = sqlx::query("INSERT INTO task_relations(task_id,source_task_id) SELECT $1,id FROM tasks WHERE id=$2 AND deleted_at IS NULL")
            .bind(task.id).bind(source).execute(&mut *tx).await?;
        if result.rows_affected() != 1 { return Err(DbError::NotFound(format!("source task {source} not found"))); }
    }
    insert_task_companies(&mut tx,pg,task.id,&companies,!opts.company_scope_by_agent,opts.company_scope_caller_id).await?;
    seen.clear();
    for (position,&profile_id) in opts.llm_profile_ids.iter().enumerate() {
        if profile_id <= 0 || !seen.insert(profile_id) { return Err(DbError::Validation(format!("invalid or duplicate LLM profile id {profile_id}"))); }
        let position = i64::try_from(position).map_err(|_| DbError::Validation("LLM chain too long".into()))?;
        sqlx::query("INSERT INTO task_llm_profiles(task_id,profile_id,position) VALUES($1,$2,$3)").bind(task.id).bind(profile_id).bind(position).execute(&mut *tx).await?;
    }
    for r in &opts.intercept_rules {
        sqlx::query("INSERT INTO task_intercept_rules(task_id,enabled,action,kind,pattern,note) VALUES($1,$2,$3,$4,$5,$6)")
            .bind(task.id).bind(r.enabled).bind(if r.action == "allow" { "allow" } else { "block" }).bind(&r.kind).bind(&r.pattern).bind(&r.note).execute(&mut *tx).await?;
    }
    task.llm_failover_state = if active.is_some() { "ready" } else { "default" }.into();
    task.source_task_ids.clone_from(&opts.source_task_ids);
    task.llm_profile_ids.clone_from(&opts.llm_profile_ids);
    task.company_ids = companies;
    tx.commit().await?;
    Ok(task)
}

async fn record_switch(conn: &mut AnyConnection, pg: bool, task: &Task, kind: &str, label: &str, (before,after): (bool,bool), (changed_by,client_ip): (&str,&str)) -> Result<(),DbError> {
    let metadata = serde_json::json!({"task_id": task.id, "changed_by": changed_by, "client_ip": client_ip, "before": before, "after": after}).to_string();
    let payload = if pg { "CAST($4 AS JSONB)" } else { "$4" };
    sqlx::query(&format!("INSERT INTO activity(exploration_id,node_id,worker,kind,is_error,summary,metadata,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens,main_seg) VALUES($1,0,'system',$2,false,$3,{payload},0,0,0,0,0)"))
        .bind(task.exploration_id).bind(kind).bind(format!("{label} changed from {before} to {after}")).bind(metadata).execute(conn).await?;
    Ok(())
}

pub async fn set_parent_ref(pool: &DbPool, id: i64, parent_ref: &str) -> Result<(),DbError> {
    sqlx::query("UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1").bind(id).bind(parent_ref).execute(pool).await?;
    Ok(())
}

pub async fn list_tasks(pool: &DbPool) -> Result<Vec<Task>,DbError> {
    let rows = sqlx::query(&format!("SELECT {TASK_COLS} FROM tasks WHERE deleted_at IS NULL ORDER BY (pinned_at IS NOT NULL) DESC,pinned_at DESC NULLS LAST,id DESC")).fetch_all(pool).await?;
    let mut tasks = rows.iter().map(task_row).collect::<Result<Vec<_>,_>>()?;
    hydrate_tasks(pool,&mut tasks).await?;
    Ok(tasks)
}

pub async fn get_task(pool: &DbPool, id: i64) -> Result<Option<Task>,DbError> {
    let Some(row) = sqlx::query(&format!("SELECT {TASK_COLS} FROM tasks WHERE id=$1 AND deleted_at IS NULL")).bind(id).fetch_optional(pool).await? else { return Ok(None); };
    let mut task = task_row(&row)?;
    hydrate_tasks(pool,std::slice::from_mut(&mut task)).await?;
    Ok(Some(task))
}

async fn hydrate_tasks(pool: &DbPool, tasks: &mut [Task]) -> Result<(),DbError> {
    if tasks.is_empty() { return Ok(()); }
    let pg = detect_engine(pool).await? == "postgres";
    let ids = serde_json::to_string(&tasks.iter().map(|t| t.id).collect::<Vec<_>>()).map_err(json_error)?;
    let ids_sql = if pg { "SELECT CAST(value AS BIGINT) FROM jsonb_array_elements_text(CAST($1 AS JSONB))" } else { "SELECT CAST(value AS BIGINT) FROM json_each($1)" };
    let sql = format!("SELECT t.id,t.llm_profile_id,t.active_llm_profile_id,t.llm_chain_revision,p.profile_id,p.status,COALESCE(p.last_error,''),CAST(p.exhausted_at AS TEXT) FROM tasks t LEFT JOIN task_llm_profiles p ON p.task_id=t.id WHERE t.id IN ({ids_sql}) ORDER BY t.id,p.position NULLS LAST");
    let rows = sqlx::query(&sql).bind(&ids).fetch_all(pool).await?;
    let mut indexed: std::collections::HashMap<_,_> = tasks.iter_mut().map(|t| (t.id,(t,None))).collect();
    for r in rows {
        if let Some((task,latest)) = indexed.get_mut(&r.try_get::<i64,_>(0)?) {
            task.llm_profile_id = r.try_get(1)?;
            task.active_llm_profile_id = r.try_get(2)?;
            task.llm_chain_revision = r.try_get(3)?;
            if let Some(id) = r.try_get::<Option<i64>,_>(4)? {
                task.llm_profile_ids.push(id);
                if r.try_get::<String,_>(5)? == "ready" { task.ready_llm_profile_ids.push(id); }
                if let Some(stamp) = opt_ts(&r,7)?.filter(|stamp| latest.is_none_or(|prev| *stamp > prev)) {
                    *latest = Some(stamp);
                    task.llm_failover_reason = r.try_get(6)?;
                }
            }
        }
    }
    for (task,_) in indexed.values_mut() {
        task.llm_failover_state = if task.llm_profile_ids.is_empty() { "default" } else if task.active_llm_profile_id.is_some_and(|id| task.ready_llm_profile_ids.contains(&id)) { "ready" } else { "chain_exhausted" }.into();
    }
    let sql = format!("SELECT task_id,source_task_id FROM task_relations WHERE task_id IN ({ids_sql}) ORDER BY task_id,created_at,source_task_id");
    for (task_id,id) in sqlx::query_as::<_,(i64,i64)>(&sql).bind(&ids).fetch_all(pool).await? {
        if let Some((task,_)) = indexed.get_mut(&task_id) { task.source_task_ids.push(id); }
    }
    let sql = format!("SELECT task_id,company_id FROM task_scope WHERE task_id IN ({ids_sql}) AND kind='company' AND company_id IS NOT NULL ORDER BY task_id,id");
    for (task_id,id) in sqlx::query_as::<_,(i64,i64)>(&sql).bind(&ids).fetch_all(pool).await? {
        if let Some((task,_)) = indexed.get_mut(&task_id) { task.company_ids.push(id); }
    }
    Ok(())
}

pub async fn update_task(pool: &DbPool,id: i64,patch: &TaskPatch) -> Result<Option<Task>,DbError> {
    let sql = format!("UPDATE tasks SET name=COALESCE($2,name),pinned_at=CASE WHEN CAST($3 AS BOOLEAN) IS NULL THEN pinned_at WHEN $3 THEN COALESCE(pinned_at,CURRENT_TIMESTAMP) ELSE NULL END,
        plan_quiet_mode=COALESCE($4,plan_quiet_mode),target_gate=COALESCE($5,target_gate),target_gate_opt_out=COALESCE(NOT $5,target_gate_opt_out),turbo=COALESCE($6,turbo) WHERE id=$1 AND deleted_at IS NULL RETURNING {TASK_COLS}");
    let q = sqlx::query(&sql).bind(id).bind(patch.name.as_deref()).bind(patch.pinned).bind(patch.plan_quiet_mode).bind(patch.target_gate).bind(patch.turbo);
    if patch.target_gate.is_none() && patch.turbo.is_none() { return q.fetch_optional(pool).await?.as_ref().map(task_row).transpose(); }
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let lock = if pg { " FOR UPDATE" } else { "" };
    let Some((before,turbo_before)) = sqlx::query_as::<_,(i64,i64)>(&format!("SELECT CASE WHEN target_gate THEN 1 ELSE 0 END,CASE WHEN turbo THEN 1 ELSE 0 END FROM tasks WHERE id=$1 AND deleted_at IS NULL{lock}")).bind(id).fetch_optional(&mut *tx).await? else { return Ok(None); };
    let task = task_row(&q.fetch_one(&mut *tx).await?)?;
    let actor = (patch.changed_by.as_str(),patch.client_ip.as_str());
    if (before != 0) != task.target_gate { record_switch(&mut tx,pg,&task,"target_gate_changed","Target gate",(before != 0,task.target_gate),actor).await?; }
    if (turbo_before != 0) != task.turbo { record_switch(&mut tx,pg,&task,"turbo_changed","Turbo mode",(turbo_before != 0,task.turbo),actor).await?; }
    tx.commit().await?;
    Ok(Some(task))
}

async fn insert_task_companies(conn: &mut AnyConnection, pg: bool, task_id:i64, ids:&[i64], approved:bool, caller:i64) -> Result<(),DbError> {
    if ids.is_empty() { return Ok(()); }
    if pg {
        sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(7_337_741_003_i64).execute(&mut *conn).await?;
    }
    for &id in ids {
        let grant = approved || (caller > 0 && sqlx::query_scalar::<_,i64>("SELECT CASE WHEN EXISTS(SELECT 1 FROM company_scope WHERE company_id=$1) AND NOT EXISTS(SELECT 1 FROM company_scope WHERE company_id=$1 AND approved_by_operator IS DISTINCT FROM TRUE) AND EXISTS(SELECT 1 FROM task_scope WHERE task_id=$2 AND kind='company' AND company_id=$1 AND approved_by_operator IS TRUE) THEN 1 ELSE 0 END").bind(id).bind(caller).fetch_one(&mut *conn).await? != 0);
        let source = if approved { "manual" } else { "agent" };
        let inserted = sqlx::query("INSERT INTO task_scope(task_id,kind,company_id,source,reason,approved_by_operator) SELECT $1,'company',id,$3,'associated with company at task creation',$4 FROM companies WHERE id=$2")
            .bind(task_id).bind(id).bind(source).bind(grant).execute(&mut *conn).await?;
        if inserted.rows_affected() != 1 { return Err(DbError::NotFound(format!("{ERR_TASK_COMPANY_NOT_FOUND}: one or more companies do not exist"))); }
        let assets = if pg {
            "UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE company_id=$2"
        } else {
            "UPDATE assets SET task_ids=json_insert(COALESCE(task_ids,'[]'),'$[#]',$1) WHERE company_id=$2 AND NOT EXISTS(SELECT 1 FROM json_each(assets.task_ids) WHERE value=$1)"
        };
        sqlx::query(assets).bind(task_id).bind(id).execute(&mut *conn).await?;
        sqlx::query("INSERT INTO task_asset_links(task_id,asset_id,source,source_summary) SELECT $1,asset.id,'company','associated with company at task creation: ' || company.name FROM assets asset JOIN companies company ON company.id=asset.company_id WHERE company.id=$2 ON CONFLICT(task_id,asset_id) DO UPDATE SET source=EXCLUDED.source,source_summary=EXCLUDED.source_summary,source_node_id=NULL")
            .bind(task_id).bind(id).execute(&mut *conn).await?;
        if grant {
            sqlx::query("INSERT INTO task_scope_egress(task_id,kind,value,company_id) SELECT $1, CASE WHEN kind='domain' THEN 'domain' ELSE 'cidr' END, CASE WHEN kind='domain' THEN LOWER(TRIM(domain)) ELSE CAST(net AS TEXT) END,company_id FROM company_scope WHERE company_id=$2 AND approved_by_operator IS TRUE AND ((kind='domain' AND COALESCE(TRIM(domain),'')<>'') OR (kind IN ('ip','cidr') AND net IS NOT NULL)) ON CONFLICT DO NOTHING")
                .bind(task_id).bind(id).execute(&mut *conn).await?;
        }
    }
    Ok(())
}

/// Historical task deletion keeps assets, findings, and the LLM record body ledger.
pub async fn delete_task(pool: &DbPool, id: i64) -> Result<(),DbError> {
    delete_task_cascade(pool,id,false,false,false).await?;
    Ok(())
}

pub async fn delete_task_cascade(pool:&DbPool,id:i64,delete_assets:bool,delete_findings:bool,delete_llm_records:bool) -> Result<TaskDeleteResult,DbError> {
    delete_task_cascade_prepared(pool,id,delete_assets,delete_findings,delete_llm_records,None).await
}

pub type TaskDeletePrepare<'a> = dyn FnMut(TaskDeletePreparation) -> Result<(),DbError> + Send + 'a;

/// Callback must stage reversible work; its caller owns any external rollback.
pub async fn delete_task_cascade_prepared(pool:&DbPool,id:i64,delete_assets:bool,delete_findings:bool,delete_llm_records:bool,prepare:Option<&mut TaskDeletePrepare<'_>>) -> Result<TaskDeleteResult,DbError> {
    let pg = detect_engine(pool).await? == "postgres";
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    let mut result = TaskDeleteResult::default();
    let sql = if pg { "SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE" } else { "UPDATE tasks SET id=id WHERE id=$1 RETURNING exploration_id" };
    let Some(exp_id) = sqlx::query_scalar::<_,i64>(sql).bind(id).fetch_optional(&mut *tx).await? else { return Ok(result); };
    if pg && (delete_assets || prepare.is_some()) {
        sqlx::raw_sql("LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE").execute(&mut *tx).await?;
    }
    let owned = if pg { "$1=ANY(a.task_ids)" } else { "EXISTS(SELECT 1 FROM json_each(a.task_ids) WHERE value=$1)" };
    let shared = if pg { "t.id=ANY(a.task_ids)" } else { "EXISTS(SELECT 1 FROM json_each(a.task_ids) WHERE value=t.id)" };
    let ownership = format!("WITH candidate AS (
      SELECT id FROM assets a WHERE {owned} UNION SELECT ea.asset_id FROM exploration_anchors ea JOIN exploration_nodes n ON n.id=ea.node_id WHERE n.exploration_id=$2
    ), shared AS (
      SELECT a.id FROM assets a WHERE EXISTS(SELECT 1 FROM tasks t WHERE t.id<>$1 AND t.deleted_at IS NULL AND {shared})
      UNION SELECT ea.asset_id FROM exploration_anchors ea JOIN exploration_nodes n ON n.id=ea.node_id JOIN tasks t ON t.exploration_id=n.exploration_id WHERE t.id<>$1 AND t.deleted_at IS NULL
    )");
    if let Some(prepare) = prepare {
        let sql = format!("{ownership} SELECT COALESCE(a.domain,''),COALESCE(a.ip,''),COALESCE(a.url,''),1 FROM assets a JOIN candidate c ON c.id=a.id UNION ALL SELECT COALESCE(a.domain,''),COALESCE(a.ip,''),COALESCE(a.url,''),0 FROM assets a JOIN shared s ON s.id=a.id");
        let rows = sqlx::query_as::<_,(String,String,String,i64)>(&sql).bind(id).bind(exp_id).fetch_all(&mut *tx).await?;
        let mut current = std::collections::BTreeSet::new();
        let mut protected = std::collections::BTreeSet::new();
        for (domain,ip,url,candidate) in rows {
            let bucket = if candidate != 0 { &mut current } else { &mut protected };
            for value in [domain.as_str(),ip.as_str(),url_host(&url).unwrap_or("")] {
                let host = value.trim().to_lowercase();
                if !host.is_empty() { bucket.insert(host); }
            }
        }
        prepare(TaskDeletePreparation { exploration_id:exp_id,traffic_hosts:current.difference(&protected).cloned().collect() })?;
    }
    if delete_assets {
        let sql = format!("{ownership} DELETE FROM assets WHERE id IN(SELECT id FROM candidate) AND id NOT IN(SELECT id FROM shared)");
        result.assets_deleted = affected(sqlx::query(&sql).bind(id).bind(exp_id).execute(&mut *tx).await?)?;
        let detach = if pg { "UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)" }
            else { "UPDATE assets SET task_ids=(SELECT json_group_array(value) FROM json_each(assets.task_ids) WHERE value<>$1) WHERE EXISTS(SELECT 1 FROM json_each(assets.task_ids) WHERE value=$1)" };
        result.assets_detached = affected(sqlx::query(detach).bind(id).execute(&mut *tx).await?)?;
    }
    if delete_findings { result.findings_deleted = affected(sqlx::query("DELETE FROM findings WHERE task_id=$1").bind(id).execute(&mut *tx).await?)?; }
    if delete_llm_records { result.llm_records_deleted = affected(sqlx::query("DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1").bind(id.to_string()).execute(&mut *tx).await?)?; }
    sqlx::query("UPDATE target_pins SET status='revoked',revoked_at=CURRENT_TIMESTAMP,revoked_reason='task_deleted' WHERE task_id=$1 AND status='active'").bind(id).execute(&mut *tx).await?;
    let audit = if pg { "audit || CAST($2 AS JSONB)" } else { "json_patch(audit,$2)" };
    sqlx::query(&format!("UPDATE intercept_pending SET status='denied',decided_at=CURRENT_TIMESTAMP,decided_by='system',audit=CASE WHEN audit IS NULL THEN NULL ELSE {audit} END WHERE COALESCE(task_id,'')=$1 AND status='pending' AND target_key IS NOT NULL"))
        .bind(id.to_string()).bind(r#"{"effective_action":"deny","decision_reason":"task deleted","execution_status":"not_executed"}"#).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM tasks WHERE id=$1").bind(id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM explorations WHERE id=$1").bind(exp_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(result)
}

fn affected(result:sqlx::any::AnyQueryResult) -> Result<i64,DbError> {
    i64::try_from(result.rows_affected()).map_err(|_| DbError::Validation("row count exceeds i64".into()))
}

fn url_host(url:&str) -> Option<&str> {
    let rest = url.strip_prefix("//").or_else(|| url.split_once("://").map(|(_,rest)|rest))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if let Some(ip) = host.strip_prefix('[') { ip.split_once(']')?.0 } else { host.split(':').next()? };
    (!host.is_empty() && !host.chars().any(char::is_whitespace)).then_some(host)
}

const COMMAND_JOIN: &str = "FROM activity u LEFT JOIN activity r ON r.tool_use_id=u.tool_use_id AND r.kind='tool_result'";

fn command_filter(pg: bool) -> String {
    let op = if pg { "ILIKE" } else { "LIKE" };
    format!("WHERE u.kind='tool_use' AND (CAST($1 AS BIGINT) IS NULL OR u.exploration_id=$1) AND ($2='' OR u.tool {op} $3 OR u.detail {op} $3)")
}

pub async fn tool_stats(pool:&DbPool, exp_id:Option<i64>, q:&str) -> Result<Vec<ToolStat>,DbError> {
    let filter = command_filter(detect_engine(pool).await? == "postgres");
    let sql = format!("SELECT COALESCE(NULLIF(u.tool,''),'-') AS tool,COUNT(*) AS total,COUNT(*) FILTER(WHERE COALESCE(r.is_error,false)) {COMMAND_JOIN} {filter} GROUP BY 1 ORDER BY total DESC,tool ASC");
    let rows = sqlx::query_as::<_,(String,i64,i64)>(&sql).bind(exp_id).bind(q).bind(format!("%{q}%")).fetch_all(pool).await?;
    Ok(rows.into_iter().map(|(tool,total,errors)| ToolStat {tool,total,errors}).collect())
}

fn pagination(page:i64,size:i64) -> Result<(i64,i64),DbError> {
    let size = if size <= 0 { 50 } else { size };
    Ok((size,page.max(0).checked_mul(size).ok_or_else(|| DbError::Validation("pagination offset exceeds i64".into()))?))
}

pub async fn list_commands(pool:&DbPool,exp_id:Option<i64>,q:&str,page:i64,size:i64) -> Result<(Vec<CommandRecord>,i64),DbError> {
    let (size,offset) = pagination(page,size)?;
    let filter = command_filter(detect_engine(pool).await? == "postgres");
    let needle = format!("%{q}%");
    let total = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM activity u {filter}")).bind(exp_id).bind(q).bind(&needle).fetch_one(pool).await?;
    let sql = format!("SELECT u.id,u.exploration_id,COALESCE(u.worker,''),COALESCE(u.tool,''),COALESCE(u.detail,''),COALESCE(r.detail,''),CASE WHEN r.is_error THEN 1 ELSE 0 END,CAST(u.created_at AS TEXT) {COMMAND_JOIN} {filter} ORDER BY u.id DESC LIMIT $4 OFFSET $5");
    let rows = sqlx::query(&sql).bind(exp_id).bind(q).bind(needle).bind(size).bind(offset).fetch_all(pool).await?;
    let records = rows.iter().map(|r| Ok(CommandRecord { id:r.try_get(0)?,exp_id:r.try_get(1)?,worker:r.try_get(2)?,tool:r.try_get(3)?,command:r.try_get(4)?,output:r.try_get(5)?,is_error:flag(r,6)?,created_at:ts(r,7)? })).collect::<Result<_,DbError>>()?;
    Ok((records,total))
}

pub async fn ensure_llm_records_table(pool:&DbPool) -> Result<(),DbError> {
    if detect_engine(pool).await? == "postgres" {
        return crate::foundation::exec_embedded_migration(pool,"0001_llm_records.sql").await;
    }
    sqlx::raw_sql("CREATE TABLE IF NOT EXISTS llm_records(id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT DEFAULT CURRENT_TIMESTAMP,model TEXT,profile_name TEXT,session_id TEXT,task_id TEXT,worker TEXT,latency_ms INTEGER,input_tokens INTEGER,output_tokens INTEGER,cache_read INTEGER,cache_write INTEGER,status TEXT,error TEXT,request_body TEXT,response_body TEXT,raw_request TEXT,raw_response TEXT);
      CREATE INDEX IF NOT EXISTS idx_llm_records_ts ON llm_records(ts);
      CREATE INDEX IF NOT EXISTS idx_llm_records_session ON llm_records(session_id);").execute(pool).await?;
    Ok(())
}

fn nonempty(s:&str) -> Option<&str> { (!s.is_empty()).then_some(s) }

pub async fn insert_llm_record(pool:&DbPool,r:&LLMRecord) -> Result<(),DbError> {
    sqlx::query("INSERT INTO llm_records(model,profile_name,session_id,task_id,worker,latency_ms,input_tokens,output_tokens,cache_read,cache_write,status,error,request_body,response_body,raw_request,raw_response) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)")
        .bind(&r.model).bind(nonempty(&r.profile_name)).bind(&r.session_id).bind(nonempty(&r.task_id)).bind(nonempty(&r.worker))
        .bind(r.latency_ms).bind(r.input_tokens).bind(r.output_tokens).bind(r.cache_read).bind(r.cache_write).bind(&r.status)
        .bind(nonempty(&r.error)).bind(nonempty(&r.request_body)).bind(nonempty(&r.response_body)).bind(nonempty(&r.raw_request)).bind(nonempty(&r.raw_response)).execute(pool).await?;
    Ok(())
}

const LLM_COLS:&str = "id,CAST(ts AS TEXT),COALESCE(model,''),COALESCE(profile_name,''),COALESCE(session_id,''),COALESCE(task_id,''),COALESCE(worker,''),CAST(COALESCE(latency_ms,0) AS BIGINT),CAST(COALESCE(input_tokens,0) AS BIGINT),CAST(COALESCE(output_tokens,0) AS BIGINT),CAST(COALESCE(cache_read,0) AS BIGINT),CAST(COALESCE(cache_write,0) AS BIGINT),COALESCE(status,''),COALESCE(error,'')";

fn llm_row(r:&AnyRow) -> Result<LLMRecord,DbError> {
    Ok(LLMRecord { id:r.try_get(0)?,ts:ts(r,1)?,model:r.try_get(2)?,profile_name:r.try_get(3)?,session_id:r.try_get(4)?,task_id:r.try_get(5)?,worker:r.try_get(6)?,latency_ms:r.try_get(7)?,input_tokens:r.try_get(8)?,output_tokens:r.try_get(9)?,cache_read:r.try_get(10)?,cache_write:r.try_get(11)?,status:r.try_get(12)?,error:r.try_get(13)?,..Default::default() })
}

pub async fn list_llm_records(pool:&DbPool,model:&str,session:&str,task:&str,page:i64,size:i64) -> Result<(Vec<LLMRecord>,i64),DbError> {
    let (size,offset) = pagination(page,size)?;
    let op = if detect_engine(pool).await? == "postgres" { "ILIKE" } else { "LIKE" };
    let filter = format!("WHERE ($1='' OR model=$1) AND ($2='' OR session_id {op} $3) AND ($4='' OR COALESCE(task_id,'')=$4)");
    let needle = format!("%{session}%");
    let total = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM llm_records {filter}")).bind(model).bind(session).bind(&needle).bind(task).fetch_one(pool).await?;
    let rows = sqlx::query(&format!("SELECT {LLM_COLS} FROM llm_records {filter} ORDER BY id DESC LIMIT $5 OFFSET $6"))
        .bind(model).bind(session).bind(needle).bind(task).bind(size).bind(offset).fetch_all(pool).await?;
    Ok((rows.iter().map(llm_row).collect::<Result<_,_>>()?,total))
}

pub async fn llm_tasks(pool:&DbPool) -> Result<Vec<LLMTask>,DbError> {
    let rows = sqlx::query_as::<_,(String,i64)>("SELECT task_id,COUNT(*) FROM llm_records WHERE COALESCE(task_id,'')<>'' GROUP BY task_id ORDER BY MAX(id) DESC").fetch_all(pool).await?;
    Ok(rows.into_iter().map(|(task_id,count)|LLMTask{task_id,count}).collect())
}

pub async fn delete_llm_records(pool:&DbPool,task:&str) -> Result<i64,DbError> {
    affected(sqlx::query("DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1").bind(task).execute(pool).await?)
}

pub async fn get_llm_record(pool:&DbPool,id:i64) -> Result<LLMRecord,DbError> {
    let sql = format!("SELECT {LLM_COLS},COALESCE(request_body,''),COALESCE(response_body,''),COALESCE(raw_request,''),COALESCE(raw_response,'') FROM llm_records WHERE id=$1");
    let r = sqlx::query(&sql).bind(id).fetch_one(pool).await?;
    let mut record = llm_row(&r)?;
    record.request_body=r.try_get(14)?;
    record.response_body=r.try_get(15)?;
    record.raw_request=r.try_get(16)?;
    record.raw_response=r.try_get(17)?;
    Ok(record)
}

const TRIGGER_COLS: &str = "id,agent_key,CASE WHEN enabled THEN 1 ELSE 0 END,CAST(interval_sec AS BIGINT),CASE WHEN on_finding THEN 1 ELSE 0 END,CASE WHEN on_goal_met THEN 1 ELSE 0 END,CASE WHEN on_task_timeout THEN 1 ELSE 0 END,CASE WHEN on_tool_call THEN 1 ELSE 0 END,CASE WHEN on_task_create THEN 1 ELSE 0 END,interval_message,finding_message,goal_message,task_timeout_message,tool_call_message,task_create_message,tool_names,CAST(last_fire AS TEXT)";

fn trigger_row(r:&AnyRow) -> Result<AgentTrigger,DbError> {
    let names:String = r.try_get(15)?;
    Ok(AgentTrigger { id:r.try_get(0)?,agent_key:r.try_get(1)?,enabled:flag(r,2)?,interval_sec:r.try_get(3)?,on_finding:flag(r,4)?,on_goal_met:flag(r,5)?,on_task_timeout:flag(r,6)?,on_tool_call:flag(r,7)?,on_task_create:flag(r,8)?,interval_message:r.try_get(9)?,finding_message:r.try_get(10)?,goal_message:r.try_get(11)?,task_timeout_message:r.try_get(12)?,tool_call_message:r.try_get(13)?,task_create_message:r.try_get(14)?,tool_names:serde_json::from_str(&names).unwrap_or_default(),last_fire:opt_ts(r,16)? })
}

fn bind_trigger<'a>(query:sqlx::query::Query<'a,sqlx::Any,sqlx::any::AnyArguments<'a>>,t:&'a AgentTrigger) -> Result<sqlx::query::Query<'a,sqlx::Any,sqlx::any::AnyArguments<'a>>,DbError> {
    let names = if t.tool_names.is_empty() { String::new() } else { serde_json::to_string(&t.tool_names).map_err(json_error)? };
    Ok(query.bind(t.enabled).bind(t.interval_sec).bind(t.on_finding).bind(t.on_goal_met).bind(t.on_task_timeout).bind(t.on_tool_call).bind(t.on_task_create)
        .bind(&t.interval_message).bind(&t.finding_message).bind(&t.goal_message).bind(&t.task_timeout_message).bind(&t.tool_call_message).bind(&t.task_create_message).bind(names))
}

pub async fn create_trigger(pool:&DbPool,t:&AgentTrigger) -> Result<AgentTrigger,DbError> {
    let sql = format!("INSERT INTO agent_triggers(agent_key,enabled,interval_sec,on_finding,on_goal_met,on_task_timeout,on_tool_call,on_task_create,interval_message,finding_message,goal_message,task_timeout_message,tool_call_message,task_create_message,tool_names) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING {TRIGGER_COLS}");
    trigger_row(&bind_trigger(sqlx::query(&sql).bind(&t.agent_key),t)?.fetch_one(pool).await?)
}

pub async fn update_trigger(pool:&DbPool,t:&AgentTrigger) -> Result<(),DbError> {
    let sql = "UPDATE agent_triggers SET enabled=$2,interval_sec=$3,on_finding=$4,on_goal_met=$5,on_task_timeout=$6,on_tool_call=$7,on_task_create=$8,interval_message=$9,finding_message=$10,goal_message=$11,task_timeout_message=$12,tool_call_message=$13,task_create_message=$14,tool_names=$15 WHERE id=$1";
    bind_trigger(sqlx::query(sql).bind(t.id),t)?.execute(pool).await?;
    Ok(())
}

pub async fn delete_trigger(pool:&DbPool,id:i64) -> Result<(),DbError> {
    sqlx::query("DELETE FROM agent_triggers WHERE id=$1").bind(id).execute(pool).await?;
    Ok(())
}

pub async fn list_triggers_for(pool:&DbPool,agent_key:&str) -> Result<Vec<AgentTrigger>,DbError> {
    sqlx::query(&format!("SELECT {TRIGGER_COLS} FROM agent_triggers WHERE agent_key=$1 ORDER BY id")).bind(agent_key).fetch_all(pool).await?.iter().map(trigger_row).collect()
}

pub async fn list_enabled_triggers(pool:&DbPool) -> Result<Vec<AgentTrigger>,DbError> {
    sqlx::query(&format!("SELECT {TRIGGER_COLS} FROM agent_triggers WHERE enabled ORDER BY id")).fetch_all(pool).await?.iter().map(trigger_row).collect()
}

pub async fn touch_trigger_fire(pool:&DbPool,id:i64) -> Result<(),DbError> {
    sqlx::query("UPDATE agent_triggers SET last_fire=CURRENT_TIMESTAMP WHERE id=$1").bind(id).execute(pool).await?;
    Ok(())
}

pub async fn delete_triggers_for_agent(pool:&DbPool,agent_key:&str) -> Result<(),DbError> {
    sqlx::query("DELETE FROM agent_triggers WHERE agent_key=$1").bind(agent_key).execute(pool).await?;
    Ok(())
}

pub async fn get_sched_state(pool:&DbPool,key:&str) -> Result<String,DbError> {
    Ok(sqlx::query_scalar::<_,String>("SELECT value FROM scheduler_state WHERE key=$1").bind(key).fetch_optional(pool).await?.unwrap_or_default())
}

pub async fn set_sched_state(pool:&DbPool,key:&str,value:&str) -> Result<(),DbError> {
    sqlx::query("INSERT INTO scheduler_state(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value").bind(key).bind(value).execute(pool).await?;
    Ok(())
}

fn node_event(r:&AnyRow) -> Result<TaskEvent,DbError> {
    Ok(TaskEvent { node_id:r.try_get(0)?, task_id:r.try_get(1)?,task_desc:r.try_get(2)?,task_goal:r.try_get(3)?, ..Default::default() })
}

fn json_field(json:&serde_json::Value,key:&str) -> String {
    json.get(key).and_then(serde_json::Value::as_str).unwrap_or_default().to_owned()
}

pub async fn new_findings_since(pool:&DbPool,last_id:i64) -> Result<Vec<TaskEvent>,DbError> {
    let rows = sqlx::query("SELECT n.id,t.id,t.description,t.goal,CAST(n.payload AS TEXT) FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id WHERE n.kind='finding' AND n.id>$1 AND t.deleted_at IS NULL ORDER BY n.id").bind(last_id).fetch_all(pool).await?;
    rows.iter().map(|r| {
        let mut event = node_event(r)?;
        let raw:String = r.try_get(4)?;
        let payload = serde_json::from_str::<serde_json::Value>(&raw).unwrap_or_default();
        event.summary=json_field(&payload,"summary"); event.vuln_class=json_field(&payload,"vulnclass"); event.severity=json_field(&payload,"severity");
        Ok(event)
    }).collect()
}

fn task_row_event((id,description,goal):(i64,String,String)) -> TaskEvent {
    TaskEvent { node_id:id,task_id:id,task_desc:description,summary:goal.clone(),task_goal:goal,..Default::default() }
}

pub async fn timed_out_tasks(pool:&DbPool) -> Result<Vec<TaskEvent>,DbError> {
    Ok(sqlx::query_as("SELECT id,description,goal FROM tasks WHERE status='timeout' AND deleted_at IS NULL ORDER BY id").fetch_all(pool).await?.into_iter().map(task_row_event).collect())
}

pub async fn new_tasks_since(pool:&DbPool,last_id:i64) -> Result<Vec<TaskEvent>,DbError> {
    Ok(sqlx::query_as("SELECT id,description,goal FROM tasks WHERE id>$1 AND deleted_at IS NULL ORDER BY id").bind(last_id).fetch_all(pool).await?.into_iter().map(task_row_event).collect())
}

pub async fn new_tool_calls_since(pool:&DbPool,last_id:i64) -> Result<Vec<TaskEvent>,DbError> {
    let rows = sqlx::query("SELECT r.id,t.id,t.description,t.goal,r.tool,COALESCE(u.detail,''),COALESCE(r.detail,''),CASE WHEN r.is_error THEN 1 ELSE 0 END FROM activity r JOIN tasks t ON t.exploration_id=r.exploration_id LEFT JOIN activity u ON u.exploration_id=r.exploration_id AND u.tool_use_id=r.tool_use_id AND u.kind='tool_use' WHERE r.kind='tool_result' AND r.id>$1 AND r.tool<>'' AND t.deleted_at IS NULL ORDER BY r.id").bind(last_id).fetch_all(pool).await?;
    rows.iter().map(|r| { let mut event=node_event(r)?; event.tool=r.try_get(4)?; event.tool_input=r.try_get(5)?; event.tool_output=r.try_get(6)?; event.tool_is_err=flag(r,7)?; Ok(event) }).collect()
}

pub async fn met_goals(pool:&DbPool) -> Result<Vec<TaskEvent>,DbError> {
    let rows = sqlx::query("SELECT n.id,t.id,t.description,t.goal,CAST(n.payload AS TEXT) FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id WHERE n.kind='goal' AND n.state='met' AND t.deleted_at IS NULL ORDER BY n.id").fetch_all(pool).await?;
    rows.iter().map(|r| { let mut event=node_event(r)?; let raw:String=r.try_get(4)?; let payload=serde_json::from_str::<serde_json::Value>(&raw).unwrap_or_default(); let text=json_field(&payload,"text"); event.summary=if text.is_empty() { json_field(&payload,"summary") } else { text }; Ok(event) }).collect()
}

pub async fn task_outcome(pool:&DbPool,task_id:i64) -> Result<TaskOutcome,DbError> {
    let wall = if detect_engine(pool).await? == "postgres" {
        "GREATEST(0,CAST(EXTRACT(EPOCH FROM COALESCE(t.completed_at,CURRENT_TIMESTAMP)-COALESCE(t.first_run_at,t.created_at)) AS BIGINT))"
    } else {
        "MAX(0,CAST(ROUND((julianday(COALESCE(t.completed_at,CURRENT_TIMESTAMP))-julianday(COALESCE(t.first_run_at,t.created_at)))*86400) AS BIGINT))"
    };
    let sql = format!("WITH t AS (SELECT * FROM tasks WHERE id=$1 AND deleted_at IS NULL), f AS (
      SELECT COUNT(*) AS total,
       COUNT(*) FILTER(WHERE status IN ('confirmed','resolved','fixed')) AS confirmed,
       COUNT(*) FILTER(WHERE status IN ('pending','in_progress')) AS open,
       COUNT(*) FILTER(WHERE status='false_positive') AS false_positive,
       COUNT(*) FILTER(WHERE status='duplicate') AS duplicate,
       COUNT(*) FILTER(WHERE status IN ('confirmed','resolved','fixed') AND severity='critical') AS critical,
       COUNT(*) FILTER(WHERE status IN ('confirmed','resolved','fixed') AND severity='high') AS high,
       COUNT(*) FILTER(WHERE status IN ('confirmed','resolved','fixed') AND severity='medium') AS medium,
       COUNT(*) FILTER(WHERE status IN ('confirmed','resolved','fixed') AND severity='low') AS low
      FROM findings WHERE task_id=$1
    ), r AS (
      SELECT COUNT(*) FILTER(WHERE fr.verdict='reproduced') AS reproduced,
       COUNT(*) FILTER(WHERE fr.verdict='fixed') AS fixed, COUNT(*) FILTER(WHERE fr.verdict='inconclusive') AS inconclusive
      FROM finding_retests fr JOIN findings f2 ON f2.id=fr.finding_id WHERE f2.task_id=$1
    ), a AS (
      SELECT COALESCE(SUM(input_tokens),0),COALESCE(SUM(output_tokens),0),COALESCE(SUM(cache_read_tokens),0),COALESCE(SUM(cache_write_tokens),0)
      FROM activity WHERE exploration_id=(SELECT exploration_id FROM t) AND kind='result'
    ) SELECT t.id,t.status,COALESCE(t.category_id,0),COALESCE(t.company_id,0),f.*,r.*,a.*,
      (SELECT COUNT(*) FROM tool_usage WHERE task_id=$1), (SELECT COUNT(*) FROM skill_usage WHERE task_id=$1 AND NOT found), {wall}
      FROM t CROSS JOIN f CROSS JOIN r CROSS JOIN a");
    let row=sqlx::query(&sql).bind(task_id).fetch_one(pool).await?;
    Ok(TaskOutcome {
        task_id:row.try_get(0)?,status:row.try_get(1)?,category_id:row.try_get(2)?,company_id:row.try_get(3)?,
        findings:TaskOutcomeFindings { total:row.try_get(4)?,confirmed:row.try_get(5)?,open:row.try_get(6)?,false_positive:row.try_get(7)?,duplicate:row.try_get(8)?,critical:row.try_get(9)?,high:row.try_get(10)?,medium:row.try_get(11)?,low:row.try_get(12)? },
        retests:TaskOutcomeRetests { reproduced:row.try_get(13)?,fixed:row.try_get(14)?,inconclusive:row.try_get(15)? },
        tokens:TaskOutcomeTokens { input_tokens:row.try_get(16)?,output_tokens:row.try_get(17)?,cache_read_tokens:row.try_get(18)?,cache_write_tokens:row.try_get(19)? },
        tool_calls:row.try_get(20)?,skill_misses:row.try_get(21)?,wall_seconds:row.try_get(22)?,
    })
}

pub type CatalogTool = Tool<serde_json::Value>;

/// The server supplies its authenticated, Go-compatible `enc:v1:` codec.
pub trait ToolExecSecrets: Send + Sync {
    fn seal(&self, aad: &str, plaintext: &str) -> Result<String,DbError>;
    fn open(&self, aad: &str, ciphertext: &str) -> Result<String,DbError>;
}

static TOOL_EXEC_SECRETS: std::sync::OnceLock<Box<dyn ToolExecSecrets>> = std::sync::OnceLock::new();

pub fn install_tool_exec_secrets(codec:Box<dyn ToolExecSecrets>) -> Result<(),DbError> {
    TOOL_EXEC_SECRETS.set(codec).map_err(|_| DbError::Validation("tool exec secret codec already initialized".into()))
}

fn tool_codec() -> Result<&'static dyn ToolExecSecrets,DbError> {
    TOOL_EXEC_SECRETS.get().map(Box::as_ref).ok_or_else(|| DbError::Validation("secrets at rest: key not initialized".into()))
}

const TOOL_COLUMNS:&str="key,CASE WHEN system THEN 1 ELSE 0 END,description,CAST(schema AS TEXT),CAST(agents AS TEXT),CASE WHEN enabled THEN 1 ELSE 0 END,kind,CAST(exec AS TEXT),CASE WHEN deferred THEN 1 ELSE 0 END";
const TOOL_EXEC_AAD:&str="tools.exec";

fn tool_row(r:&AnyRow) -> Result<CatalogTool,DbError> {
    let system=flag(r,1)?;
    let schema:String=r.try_get(3)?;
    let agents:String=r.try_get(4)?;
    let exec:String=r.try_get(7)?;
    let mut exec:serde_json::Value=serde_json::from_str(&exec).map_err(json_error)?;
    if !system && let Some(ciphertext)=exec.get("__artex_enc").and_then(serde_json::Value::as_str).filter(|v|v.starts_with("enc:v1:")) {
        exec=serde_json::from_str(&tool_codec()?.open(TOOL_EXEC_AAD,ciphertext)?).map_err(json_error)?;
    }
    Ok(CatalogTool { key:r.try_get(0)?,system,description:r.try_get(2)?,schema:serde_json::from_str(&schema).map_err(json_error)?,agents:serde_json::from_str(&agents).unwrap_or_default(),enabled:flag(r,5)?,kind:r.try_get(6)?,exec,deferred:flag(r,8)?,calls:0 })
}

fn default_json(raw:&str,fallback:&str) -> String {
    if raw.is_empty() { fallback.to_owned() } else { raw.to_owned() }
}

fn json_param(pg:bool,n:usize) -> String {
    if pg { format!("CAST(${n} AS JSONB)") } else { format!("${n}") }
}

async fn upsert_builtin(pool:&DbPool,key:&str,description:&str,schema:&str,agents:&str,force:bool) -> Result<(),DbError> {
    let pg=detect_engine(pool).await? == "postgres";
    let action=if force { "DO UPDATE SET description=EXCLUDED.description,schema=EXCLUDED.schema,agents=EXCLUDED.agents,enabled=true" } else { "DO NOTHING" };
    let sql=format!("INSERT INTO tools(key,system,description,schema,agents,enabled) VALUES($1,true,$2,{},{},true) ON CONFLICT(key) {action}",json_param(pg,3),json_param(pg,4));
    sqlx::query(&sql).bind(key).bind(description).bind(default_json(schema,"{}")).bind(default_json(agents,"[]")).execute(pool).await?;
    Ok(())
}

pub async fn seed_tool(pool:&DbPool,key:&str,description:&str,schema:&str,agents:&str) -> Result<(),DbError> {
    upsert_builtin(pool,key,description,schema,agents,false).await
}

pub async fn upsert_tool_force(pool:&DbPool,key:&str,description:&str,schema:&str,agents:&str) -> Result<(),DbError> {
    upsert_builtin(pool,key,description,schema,agents,true).await
}

pub async fn add_agent_to_tool_binding(pool:&DbPool,agent_key:&str,keys:&[String]) -> Result<(),DbError> {
    let sql=if detect_engine(pool).await? == "postgres" {
        "UPDATE tools SET agents=agents || to_jsonb(CAST($1 AS TEXT)) WHERE key=$2 AND NOT (agents ? $1)"
    } else {
        "UPDATE tools SET agents=json_insert(agents,'$[#]',$1) WHERE key=$2 AND NOT EXISTS(SELECT 1 FROM json_each(tools.agents) WHERE value=$1)"
    };
    for key in keys { sqlx::query(sql).bind(agent_key).bind(key).execute(pool).await?; }
    Ok(())
}

async fn remove_binding(pool:&DbPool,agent_key:&str,tool_key:Option<&str>) -> Result<(),DbError> {
    let sql=if detect_engine(pool).await? == "postgres" {
        "UPDATE tools SET agents=agents - CAST($1 AS TEXT) WHERE agents ? $1 AND (CAST($2 AS TEXT) IS NULL OR key=$2)"
    } else {
        "UPDATE tools SET agents=(SELECT json_group_array(value) FROM json_each(tools.agents) WHERE value<>$1) WHERE EXISTS(SELECT 1 FROM json_each(tools.agents) WHERE value=$1) AND ($2 IS NULL OR key=$2)"
    };
    sqlx::query(sql).bind(agent_key).bind(tool_key).execute(pool).await?;
    Ok(())
}

pub async fn remove_agent_from_tool_bindings(pool:&DbPool,agent_key:&str) -> Result<(),DbError> { remove_binding(pool,agent_key,None).await }

pub async fn remove_agent_from_tool(pool:&DbPool,agent_key:&str,tool_key:&str) -> Result<(),DbError> { remove_binding(pool,agent_key,Some(tool_key)).await }

pub async fn refresh_tool_defaults(pool:&DbPool,key:&str,description:&str,schema:&str) -> Result<(),DbError> {
    let schema_param=json_param(detect_engine(pool).await? == "postgres",3);
    sqlx::query(&format!("UPDATE tools SET description=$2,schema={schema_param},updated_at=CURRENT_TIMESTAMP WHERE key=$1 AND system")).bind(key).bind(description).bind(default_json(schema,"{}")).execute(pool).await?;
    Ok(())
}

async fn list_catalog(pool:&DbPool,custom_only:bool) -> Result<Vec<CatalogTool>,DbError> {
    let filter=if custom_only { " WHERE system=false" } else { "" };
    sqlx::query(&format!("SELECT {TOOL_COLUMNS} FROM tools{filter} ORDER BY key")).fetch_all(pool).await?.iter().map(tool_row).collect()
}

pub async fn list_tools(pool:&DbPool) -> Result<Vec<CatalogTool>,DbError> { list_catalog(pool,false).await }

pub async fn list_custom_tools(pool:&DbPool) -> Result<Vec<CatalogTool>,DbError> { list_catalog(pool,true).await }

pub async fn get_tool(pool:&DbPool,key:&str) -> Result<Option<CatalogTool>,DbError> {
    sqlx::query(&format!("SELECT {TOOL_COLUMNS} FROM tools WHERE key=$1")).bind(key).fetch_optional(pool).await?.as_ref().map(tool_row).transpose()
}

async fn write_custom_tool(pool:&DbPool,t:&CatalogTool,create:bool) -> Result<(),DbError> {
    let pg=detect_engine(pool).await? == "postgres";
    let (schema,agents,exec)=(json_param(pg,3),json_param(pg,4),json_param(pg,7));
    let sql=if create {
        format!("INSERT INTO tools(key,system,description,schema,agents,enabled,kind,exec,deferred) VALUES($1,false,$2,{schema},{agents},$5,$6,{exec},$8)")
    } else {
        format!("UPDATE tools SET description=$2,schema={schema},agents={agents},enabled=$5,kind=$6,exec={exec},deferred=$8 WHERE key=$1 AND NOT system")
    };
    let plain=if t.exec.is_null() { "{}".into() } else { t.exec.to_string() };
    let ciphertext=tool_codec()?.seal(TOOL_EXEC_AAD,&plain)?;
    if !ciphertext.starts_with("enc:v1:") { return Err(DbError::Validation("invalid tool exec secret envelope".into())); }
    let wrapped=serde_json::json!({"__artex_enc":ciphertext}).to_string();
    sqlx::query(&sql).bind(&t.key).bind(&t.description).bind(if t.schema.is_null(){"{}".into()}else{t.schema.to_string()})
        .bind(serde_json::to_string(&t.agents).map_err(json_error)?).bind(t.enabled).bind(&t.kind).bind(wrapped).bind(t.deferred).execute(pool).await?;
    Ok(())
}

pub async fn create_custom_tool(pool:&DbPool,t:&CatalogTool) -> Result<(),DbError> { write_custom_tool(pool,t,true).await }

pub async fn update_custom_tool(pool:&DbPool,t:&CatalogTool) -> Result<(),DbError> { write_custom_tool(pool,t,false).await }

pub async fn delete_custom_tool(pool:&DbPool,key:&str) -> Result<(),DbError> {
    sqlx::query("DELETE FROM tools WHERE key=$1 AND system=false").bind(key).execute(pool).await?;
    Ok(())
}

pub async fn update_tool(pool:&DbPool,key:&str,description:&str,schema:&str,agents:&str,enabled:bool) -> Result<(),DbError> {
    let pg=detect_engine(pool).await? == "postgres";
    let sql=format!("UPDATE tools SET description=$2,schema={},agents={},enabled=$5 WHERE key=$1",json_param(pg,3),json_param(pg,4));
    sqlx::query(&sql).bind(key).bind(description).bind(default_json(schema,"{}")).bind(default_json(agents,"[]")).bind(enabled).execute(pool).await?;
    Ok(())
}

pub async fn insert_tool_usage(pool:&DbPool,u:&ToolUsage) -> Result<(),DbError> {
    let nonzero=|id:i64| (id != 0).then_some(id);
    sqlx::query("INSERT INTO tool_usage(tool_key,agent_key,task_id,exploration_id,intent_id,session_id) VALUES($1,NULLIF($2,''),$3,$4,$5,NULLIF($6,''))")
        .bind(&u.tool_key).bind(&u.agent_key).bind(nonzero(u.task_id)).bind(nonzero(u.exploration_id)).bind(nonzero(u.intent_id)).bind(&u.session_id).execute(pool).await?;
    Ok(())
}

pub async fn tool_usage_counts(pool:&DbPool) -> Result<std::collections::HashMap<String,i64>,DbError> {
    let live = sqlx::query_as::<_,(String,i64)>("SELECT tool_key,COUNT(*) FROM tool_usage GROUP BY tool_key").fetch_all(pool).await?;
    let mut out:std::collections::HashMap<_,_> = live.into_iter().collect();
    let rows = sqlx::query_scalar::<_,String>("SELECT CAST(archive.aggregate_stats AS TEXT) FROM task_archives archive JOIN tasks task ON task.id=archive.task_id WHERE task.archived_at IS NOT NULL").fetch_all(pool).await?;
    #[derive(serde::Deserialize)]
    struct ArchiveTools { tools:Option<std::collections::HashMap<String,i64>> }
    for raw in rows {
        let parsed:Option<ArchiveTools>=serde_json::from_str(&raw).map_err(json_error)?;
        for (key,calls) in parsed.and_then(|x|x.tools).into_iter().flatten() { *out.entry(key).or_default()+=calls; }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn library_fixture() -> DbPool {
        let pool = crate::foundation::open_sqlite("sqlite::memory:").await.unwrap();
        sqlx::raw_sql("CREATE TABLE task_categories(id INTEGER PRIMARY KEY, name TEXT NOT NULL, nkey TEXT NOT NULL UNIQUE, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE tasks(id INTEGER PRIMARY KEY, category_id INTEGER REFERENCES task_categories(id) ON DELETE SET NULL, deleted_at TEXT);
            CREATE TABLE task_templates(id INTEGER PRIMARY KEY, name TEXT NOT NULL, nkey TEXT NOT NULL UNIQUE, description TEXT NOT NULL, goal TEXT NOT NULL, category_id INTEGER REFERENCES task_categories(id) ON DELETE SET NULL, intercept_rules TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
            INSERT INTO tasks(id,deleted_at) VALUES (1,NULL),(2,NULL),(3,'2000-01-01 00:00:00');")
            .execute(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn categories_normalize_and_batch_atomically() {
        let pool = library_fixture().await;
        let category = create_task_category(&pool, "  My  Category  ").await.unwrap();
        assert_eq!(category.name, "My Category");
        assert!(create_task_category(&pool, "my category").await.is_err());
        assert!(set_tasks_category(&pool, &[], None).await.is_err());
        assert!(set_tasks_category(&pool, &vec![1; MAX_TASK_CATEGORY_BATCH_SIZE + 1], None).await.is_err());
        assert!(set_tasks_category(&pool, &[1, 2], Some(999)).await.is_err());
        assert_eq!(get_task_category(&pool, category.id).await.unwrap().unwrap().task_count, 0);
        let (mut moved, selected) = set_tasks_category(&pool, &[1, 2, 2, 3, 999], Some(category.id)).await.unwrap();
        moved.sort_unstable();
        assert_eq!(moved, [1, 2]);
        assert_eq!(selected.unwrap().task_count, 2);
        assert_eq!(rename_task_category(&pool, category.id, "Renamed").await.unwrap().task_count, 2);
        assert_eq!(list_task_categories(&pool).await.unwrap()[0].name, "Renamed");
        assert_eq!(set_tasks_category(&pool, &[1, 2], None).await.unwrap().0.len(), 2);
        assert_eq!(set_task_category(&pool, 1, Some(category.id)).await.unwrap().unwrap().task_count, 1);
        assert!(delete_task_category(&pool, category.id).await.unwrap());
        assert!(!delete_task_category(&pool, category.id).await.unwrap());
        let value: Option<i64> = sqlx::query_scalar("SELECT category_id FROM tasks WHERE id=1").fetch_one(&pool).await.unwrap();
        assert_eq!(value, None);
    }

    #[tokio::test]
    async fn templates_normalize_and_disjoint_patches_compose() {
        let pool = library_fixture().await;
        let input = TaskTemplateInput { name: "  Some    Name ".into(), description: " text ".into(), goal: " goal ".into(), ..Default::default() };
        let created = create_task_template(&pool, &input).await.unwrap();
        assert_eq!((&*created.name, &*created.description, &*created.goal), ("Some Name", "text", "goal"));
        assert!(create_task_template(&pool, &TaskTemplateInput { name: "some name".into(), ..input.clone() }).await.is_err());
        assert!(create_task_template(&pool, &TaskTemplateInput::default()).await.is_err());
        let updated = update_task_template(&pool, created.id, &TaskTemplateInput { name: "Updated".into(), ..input }).await.unwrap();
        assert_eq!(updated.name, "Updated");
        let a = TaskTemplatePatch { description: Some("next".into()), ..Default::default() };
        let b = TaskTemplatePatch { goal: Some("later".into()), ..Default::default() };
        let (a, b) = tokio::join!(patch_task_template(&pool, created.id, &a), patch_task_template(&pool, created.id, &b));
        a.unwrap(); b.unwrap();
        let got = get_task_template(&pool, created.id).await.unwrap().unwrap();
        assert_eq!((&*got.description, &*got.goal), ("next", "later"));
        assert_eq!(list_task_templates(&pool).await.unwrap(), [got]);
        assert!(delete_task_template(&pool, created.id).await.unwrap());
        assert!(!delete_task_template(&pool, created.id).await.unwrap());
    }

    async fn queue_fixture() -> crate::foundation::DbPool {
        let pool = crate::foundation::open_sqlite("sqlite::memory:").await.unwrap();
        sqlx::raw_sql("CREATE TABLE tasks(id INTEGER PRIMARY KEY, status TEXT DEFAULT 'pending', paused BOOLEAN DEFAULT false, queued BOOLEAN DEFAULT false, queued_at TEXT, queue_mode TEXT DEFAULT '', completed_at TEXT, end_reason TEXT DEFAULT '', first_run_at TEXT, deadline_at TEXT, timeout_seconds INTEGER DEFAULT 0, deleted_at TEXT); INSERT INTO tasks(id) VALUES (1), (2);")
            .execute(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn terminal_winner_and_restart() {
        let pool = queue_fixture().await;
        assert!(set_terminal_status_guarded(&pool, 1, "done", "budget").await.unwrap());
        assert!(!set_terminal_status_guarded(&pool, 1, "timeout", "late").await.unwrap());
        clear_run_end_reason(&pool, 1).await.unwrap();
        let row: (String, String, String) = sqlx::query_as("SELECT status,end_reason,completed_at FROM tasks WHERE id=1").fetch_one(&pool).await.unwrap();
        assert_eq!((row.0.as_str(), row.1.as_str()), ("done", "budget"));
        set_status(&pool, 1, "running").await.unwrap();
        let row: (String, String, Option<String>) = sqlx::query_as("SELECT status,end_reason,completed_at FROM tasks WHERE id=1").fetch_one(&pool).await.unwrap();
        assert_eq!(row, ("running".into(), "".into(), None));
    }

    #[tokio::test]
    async fn queue_preserves_bootstrap_and_fifo_position() {
        let pool = queue_fixture().await;
        assert!(enqueue(&pool, 1, "invalid").await.is_err());
        enqueue(&pool, 1, "bootstrap").await.unwrap();
        sqlx::raw_sql("UPDATE tasks SET queued_at='2000-01-01 00:00:00' WHERE id=1").execute(&pool).await.unwrap();
        enqueue(&pool, 2, "resume").await.unwrap();
        enqueue(&pool, 1, "resume").await.unwrap();
        let row: (String, String) = sqlx::query_as("SELECT queue_mode,queued_at FROM tasks WHERE queued ORDER BY queued_at LIMIT 1").fetch_one(&pool).await.unwrap();
        assert_eq!(row, ("bootstrap".into(), "2000-01-01 00:00:00".into()));
        dequeue(&pool, 1, false).await.unwrap();
        enqueue(&pool, 1, "resume").await.unwrap();
        let mode: (String,) = sqlx::query_as("SELECT queue_mode FROM tasks WHERE id=1").fetch_one(&pool).await.unwrap();
        assert_eq!(mode.0, "bootstrap");
        set_queued(&pool, 1, false).await.unwrap();
        let row: (bool, String, Option<String>) = sqlx::query_as("SELECT queued,queue_mode,queued_at FROM tasks WHERE id=1").fetch_one(&pool).await.unwrap();
        assert_eq!(row, (false, "".into(), None));
    }

    #[tokio::test]
    async fn first_run_stamps_once_and_extension_requires_positive_budget() {
        let pool = queue_fixture().await;
        assert!(extend_task_timeout(&pool, 1, 0).await.is_err());
        assert_eq!(extend_task_timeout(&pool, 1, 30).await.unwrap(), (30, None));
        let deadline = stamp_first_run(&pool, 1, 30).await.unwrap().unwrap();
        assert_eq!(stamp_first_run(&pool, 1, 90).await.unwrap(), Some(deadline));
        let (budget, extended) = extend_task_timeout(&pool, 1, 5).await.unwrap();
        assert_eq!(budget, 35);
        assert_eq!(extended.unwrap() - deadline, chrono::Duration::seconds(5));
        assert_eq!(stamp_first_run(&pool, 2, 0).await.unwrap(), None);
        assert!(extend_task_timeout(&pool, 2, 1).await.unwrap().1.is_some());
    }
}
