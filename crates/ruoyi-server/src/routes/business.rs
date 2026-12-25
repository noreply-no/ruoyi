//! 若依风格业务扩展接口（一）：任务、目标、意图、资产、漏洞、证据、范围。

use crate::auth::{CurrentUser, require};
use crate::routes::common::parse_multipart;
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, csv_response, db_err, json_ok, ok_msg};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_babeltele::channel::Channel;
use ruoyi_core::query::PageQuery;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_domain::report::render_finding_detail_cn;
use ruoyi_domain::{
    Asset, BabelMessageRecord, Evidence, Finding, Goal, Intent, InterceptRule, ScopeEntry, Task,
    check_asset, check_command, check_http, fingerprint, is_authorized, scope_allows_host,
    validate_finding, validate_scope_entry,
};
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;

pub fn record_babel_message(
    state: &AppState,
    task_id: i64,
    rec: &ruoyi_harness::BusRecord,
) -> Result<i64, ApiError> {
    state
        .db
        .insert_babel_message(&BabelMessageRecord {
            task_id,
            sender: rec.from.clone(),
            receiver: rec.to.clone(),
            channel: rec.channel.clone(),
            tier: rec.tier.clone(),
            envelope: rec.envelope.to_value(),
            content: rec
                .opened
                .as_ref()
                .map(|o| o.text.clone())
                .unwrap_or_default(),
            audit_passed: rec.opened.as_ref().map(|o| o.audit.passed).unwrap_or(true),
            create_time: rec.created_at.clone(),
            ..Default::default()
        })
        .map_err(db_err)
}

fn page_of(q: &HashMap<String, String>) -> PageQuery {
    PageQuery::from_map(q)
}

fn all_page(mut p: PageQuery) -> PageQuery {
    p.page_num = 1;
    p.page_size = 1_000_000;
    p
}

// ==================== 任务 ====================
/// 若依 dataScope 行级数据权限：1 全部 / 2 自定义(按全部) / 3 本部门 / 4 本部门及以下 / 5 仅本人。
/// 返回允许访问的创建人列表（None = 不限制）。
pub fn task_scope_creators(state: &AppState, user: &CurrentUser) -> Option<Vec<String>> {
    if user.admin {
        return None;
    }
    let ds = state
        .db
        .query_i64(
            "SELECT COALESCE(MIN(CAST(r.data_scope AS BIGINT)), 1) FROM sys_role r JOIN sys_user_role ur ON ur.role_id = r.role_id WHERE ur.user_id = ? AND r.status = '0' AND r.del_flag = '0'",
            &[json!(user.user_id)],
        )
        .unwrap_or(1);
    match ds {
        5 => Some(vec![user.user_name.clone()]),
        3 | 4 => {
            let rows = state
                .db
                .query_json(
                    "SELECT user_name AS u FROM sys_user WHERE del_flag = '0' AND (dept_id = ? OR dept_id IN (SELECT dept_id FROM sys_dept WHERE ancestors LIKE ?))",
                    &[json!(user.dept_id), json!(format!("%,{},%", user.dept_id))],
                )
                .unwrap_or_default();
            let mut v: Vec<String> = rows
                .iter()
                .filter_map(|r| r["u"].as_str().map(|s| s.to_string()))
                .collect();
            if !v.contains(&user.user_name) {
                v.push(user.user_name.clone());
            }
            Some(v)
        }
        _ => None,
    }
}

/// 校验当前用户是否有权访问指定任务（列表之外的详情/控制/引擎等接口统一使用）。
pub fn ensure_task_visible(
    state: &AppState,
    user: &CurrentUser,
    task_id: i64,
) -> Result<(), ApiError> {
    if let Some(creators) = task_scope_creators(state, user) {
        let creator = state
            .db
            .query_one(
                "SELECT create_by AS c FROM biz_task WHERE task_id = ?",
                &[json!(task_id)],
            )
            .ok()
            .flatten()
            .and_then(|r| r["c"].as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        if !creators.iter().any(|c| c == &creator) {
            return Err(ApiError::forbidden("无权访问该任务（超出数据权限范围）"));
        }
    }
    Ok(())
}

/// 解析新建任务表单里的「关联任务」（对齐 `source_task_ids`）：
/// 最多 8 个，id 必须存在且不重复；支持数组（数字或字符串）与逗号分隔字符串。
pub(crate) fn parse_source_task_ids(state: &AppState, body: &Value) -> Result<Vec<i64>, ApiError> {
    let raw = body
        .get("sourceTaskIds")
        .or_else(|| body.get("source_task_ids"));
    let mut ids: Vec<i64> = Vec::new();
    match raw {
        None | Some(Value::Null) => {}
        Some(Value::Array(arr)) => {
            for v in arr {
                let id = v
                    .as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                    .unwrap_or(0);
                if id <= 0 || ids.contains(&id) {
                    return Err(ApiError::bad_request("关联任务 id 无效或重复"));
                }
                ids.push(id);
            }
        }
        Some(Value::String(s)) => {
            for part in s.split(',') {
                let t = part.trim();
                if t.is_empty() {
                    continue;
                }
                let id = t
                    .parse::<i64>()
                    .map_err(|_| ApiError::bad_request("关联任务 id 无效或重复"))?;
                if id <= 0 || ids.contains(&id) {
                    return Err(ApiError::bad_request("关联任务 id 无效或重复"));
                }
                ids.push(id);
            }
        }
        _ => return Err(ApiError::bad_request("sourceTaskIds 格式错误")),
    }
    if ids.len() > crate::context::MAX_SOURCE_TASKS {
        return Err(ApiError::bad_request(format!(
            "关联任务最多选择 {} 个",
            crate::context::MAX_SOURCE_TASKS
        )));
    }
    for id in &ids {
        let n = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_task WHERE task_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        if n == 0 {
            return Err(ApiError::bad_request(format!("关联任务 #{id} 不存在")));
        }
    }
    Ok(ids)
}

/// 写入任务→来源任务关系（kind='source'），供新建任务只读继承。
pub(crate) fn attach_task_sources(
    state: &AppState,
    task_id: i64,
    ids: &[i64],
) -> Result<(), ApiError> {
    state
        .db
        .execute(
            "DELETE FROM biz_task_relation WHERE task_id = ? AND kind = 'source'",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    for id in ids {
        if *id == task_id {
            return Err(ApiError::bad_request("关联任务不能是任务自身"));
        }
        state
            .db
            .insert(
                "biz_task_relation",
                &[
                    ("task_id", json!(task_id)),
                    ("related_task_id", json!(id)),
                    ("kind", json!("source")),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
    }
    Ok(())
}

pub async fn task_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:list")?;
    let page = page_of(&q);
    let creators = task_scope_creators(&state, &user);
    let (rows, total) = state
        .db
        .list_tasks_scoped(&page, creators.as_deref())
        .map_err(db_err)?;
    let mut vals: Vec<Value> = rows
        .into_iter()
        .map(|t| serde_json::to_value(t).unwrap_or(json!({})))
        .collect();
    // 批量补齐 sourceTaskIds（一次查询，避免 N+1）
    let task_ids: Vec<i64> = vals.iter().filter_map(|v| v["taskId"].as_i64()).collect();
    let mut rel_map: HashMap<i64, Vec<i64>> = HashMap::new();
    if !task_ids.is_empty() {
        let ph = vec!["?"; task_ids.len()].join(",");
        let params: Vec<Value> = task_ids.iter().map(|id| json!(id)).collect();
        let rels = state
            .db
            .query_json(
                &format!(
                    "SELECT task_id AS taskId, related_task_id AS relatedTaskId FROM biz_task_relation WHERE kind IN ('source','related') AND task_id IN ({ph}) ORDER BY relation_id ASC"
                ),
                &params,
            )
            .unwrap_or_default();
        for r in rels {
            let tid = r["taskId"].as_i64().unwrap_or(0);
            let rid = r["relatedTaskId"].as_i64().unwrap_or(0);
            if tid > 0 && rid > 0 && rid != tid {
                let entry = rel_map.entry(tid).or_default();
                if !entry.contains(&rid) && entry.len() < crate::context::MAX_SOURCE_TASKS {
                    entry.push(rid);
                }
            }
        }
    }
    for v in &mut vals {
        let id = v["taskId"].as_i64().unwrap_or(0);
        v["sourceTaskIds"] = json!(rel_map.get(&id).cloned().unwrap_or_default());
    }
    json_ok(RuoYi::table(Value::Array(vals), total))
}

pub async fn task_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    ensure_task_visible(&state, &user, task_id)?;
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    let goals = state.db.list_goals(task_id).map_err(db_err)?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let scopes = state.db.list_scopes(task_id).map_err(db_err)?;
    let stats = state.db.finding_stats(Some(task_id)).map_err(db_err)?;
    let latest_report = state.db.latest_report(task_id).map_err(db_err)?;
    let latest_run = state
        .db
        .list_harness_runs(Some(task_id), 1)
        .map_err(db_err)?
        .into_iter()
        .next();
    let source_tasks = crate::context::list_source_tasks(&state, task_id);
    let source_task_ids: Vec<i64> = source_tasks
        .iter()
        .filter_map(|s| s["taskId"].as_i64())
        .collect();
    json_ok(RuoYi::ok_data(json!({
        "task": task,
        "goals": goals,
        "intents": intents,
        "scopes": scopes,
        "sourceTasks": source_tasks,
        "sourceTaskIds": source_task_ids,
        "findingStats": stats,
        "latestReport": latest_report.map(|r| json!({"reportId": r.report_id, "title": r.title, "riskLevel": r.risk_level, "findingCount": r.finding_count, "createTime": r.create_time})),
        "latestRun": latest_run.map(|r| json!({"runId": r.run_id, "status": r.status, "turns": r.turns, "slowModelCalls": r.slow_model_calls, "fastSubstitutions": r.fast_substitutions, "savedTokens": r.saved_tokens, "savingRatio": r.saving_ratio, "createTime": r.create_time}))
    })))
}

/// 应用新建任务表单里的高级配置：LLM 配置链（首个 profile 绑定任务）、
/// 任务超时、预算、最大轮次以及「直接下发首个意图」。
///
/// 对齐 新建任务弹窗：这些字段在创建时一次性落库，之后仍可在工作台调整。
pub(crate) fn apply_task_advanced_options(
    state: &AppState,
    task_id: i64,
    body: &Value,
    task: &Task,
) -> Result<(), ApiError> {
    // LLM 配置链（对齐 `llm_profile_ids` 有序数组）：首项为初始生效配置，
    // 后续项仅在当前配置明确额度不足时按顺序故障转移；兼容旧的单值 `llmProfileId`。
    let mut raw_chain: Vec<i64> = Vec::new();
    if let Some(arr) = body.get("llmProfileIds").and_then(|v| v.as_array()) {
        for v in arr {
            let id = v
                .as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                .unwrap_or(0);
            if id > 0 && !raw_chain.contains(&id) {
                raw_chain.push(id);
            }
        }
    }
    let single = body
        .get("llmProfileId")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if raw_chain.is_empty() && single > 0 {
        raw_chain.push(single);
    }
    // 校验通道存在：已删除/不存在的 ID 忽略，避免任务因脏配置无法创建
    let mut chain: Vec<i64> = Vec::new();
    for id in &raw_chain {
        let exists = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_llm_profile WHERE profile_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        if exists > 0 {
            chain.push(*id);
        }
    }
    let mut active = body
        .get("activeLlmProfileId")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if !chain.contains(&active) {
        active = chain.first().copied().unwrap_or(0);
    }
    let llm_profile_id = active;
    let chain_json = if chain.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&chain).unwrap_or_default()
    };
    let timeout_seconds = body
        .get("timeoutSeconds")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);
    let max_rounds = body
        .get("maxRounds")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);
    let token_budget = body
        .get("tokenBudget")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);
    let usd_budget = body
        .get("usdBudget")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
        .max(0.0);
    let minute_budget = body
        .get("minuteBudget")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);

    state
        .db
        .execute(
            "UPDATE biz_task SET llm_profile_id = ?::bigint, llm_profile_ids = ?::text, active_llm_profile_id = ?::bigint, timeout_seconds = ?::bigint, \
             max_rounds = CASE WHEN ?::bigint > 0 THEN ?::bigint ELSE max_rounds END, \
             token_budget = ?::bigint, usd_budget = ?::double precision, minute_budget = ?::bigint \
             WHERE task_id = ?::bigint",
            &[
                json!(llm_profile_id),
                json!(chain_json),
                json!(active),
                json!(timeout_seconds),
                json!(max_rounds),
                json!(max_rounds),
                json!(token_budget),
                json!(usd_budget),
                json!(minute_budget),
                json!(task_id),
            ],
        )
        .map_err(db_err)?;

    if body
        .get("seedFirstIntent")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let desc = task.description.trim();
        let goal = task.goal.trim();
        let summary = if desc.is_empty() {
            goal.to_string()
        } else if goal.is_empty() {
            desc.to_string()
        } else {
            format!("{desc}\n验收目标：{goal}")
        };
        if !summary.trim().is_empty() {
            state
                .db
                .create_intent(&Intent {
                    task_id,
                    summary,
                    state: "open".into(),
                    ..Default::default()
                })
                .map_err(db_err)?;
        }
    }
    Ok(())
}

pub async fn task_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let mut task: Task = serde_json::from_value(body.clone())
        .map_err(|e| ApiError::bad_request(format!("任务参数格式错误: {e}")))?;
    if task.task_name.trim().is_empty()
        || task.goal.trim().is_empty()
        || task.target.trim().is_empty()
    {
        return Err(ApiError::bad_request("任务名称、目标与测试目标不能为空"));
    }
    task.babel_tier = if task.babel_tier.is_empty() {
        state.config.babeltele_tier.clone()
    } else {
        task.babel_tier
    };
    let source_task_ids = parse_source_task_ids(&state, &body)?;
    let task_id = state
        .db
        .create_task(&task, &user.user_name)
        .map_err(db_err)?;
    attach_task_sources(&state, task_id, &source_task_ids)?;
    let _ = state.db.execute(
        "UPDATE biz_task SET dept_id = ? WHERE task_id = ?",
        &[json!(user.dept_id), json!(task_id)],
    );
    let draft_id = {
        let d = body_str(&body, "uploadDraftId");
        if d.is_empty() {
            body_str(&body, "draftId")
        } else {
            d
        }
    };
    let _ = finalize_task_uploads(&state, task_id, &draft_id);
    apply_task_advanced_options(&state, task_id, &body, &task)?;

    // 目标拆解：显式 goals 或默认验收目标
    let goals = body
        .get("goals")
        .and_then(|g| g.as_array())
        .cloned()
        .unwrap_or_default();
    if goals.is_empty() {
        state
            .db
            .create_goal(&Goal {
                task_id,
                title: format!("完成「{}」的授权测试目标", task.task_name),
                acceptance: "在授权范围内确认漏洞并登记可复现证据（critical/high 需 L3 证据）"
                    .into(),
                status: "pending".into(),
                sort: 1,
                ..Default::default()
            })
            .map_err(db_err)?;
    } else {
        for (i, g) in goals.iter().enumerate() {
            let title = g
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if title.is_empty() {
                continue;
            }
            state
                .db
                .create_goal(&Goal {
                    task_id,
                    title,
                    acceptance: g
                        .get("acceptance")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    status: "pending".into(),
                    sort: (i + 1) as i64,
                    ..Default::default()
                })
                .map_err(db_err)?;
        }
    }

    // 范围：默认将 target 登记为运营者已批准范围
    let scope_type = if task.target.starts_with("http://") || task.target.starts_with("https://") {
        "url"
    } else if task.target.contains('/') {
        "cidr"
    } else if task
        .target
        .chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
        && task.target.matches('.').count() == 3
        && !task.target.contains(':')
    {
        "host"
    } else {
        "domain"
    };
    if let Ok(normalized) = validate_scope_entry(&task.target, scope_type) {
        state
            .db
            .create_scope(&ScopeEntry {
                task_id,
                target: normalized,
                scope_type: scope_type.into(),
                state: "approved".into(),
                source: "manual".into(),
                remark: "任务创建时由运营者登记".into(),
                create_by: user.user_name.clone(),
                ..Default::default()
            })
            .map_err(db_err)?;
    }
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "taskId": task_id, "sourceTaskIds": source_task_ids }),
    ))
}

/// POST /business/task/upload?scope=staging&id=<draftId> — 新建任务前暂存附件（可多选）
/// 文件落到 `<data_dir>/drafts/<draftId>/uploads/`，返回绝对路径供前端追加到任务描述；
/// 创建任务时由 finalize_task_uploads 迁移到 `<data_dir>/tasks/<taskId>/uploads/`。
pub async fn task_upload(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: bytes::Bytes,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let scope = q.get("scope").cloned().unwrap_or_else(|| "staging".into());
    if scope != "staging" {
        return Err(ApiError::bad_request("仅支持 scope=staging"));
    }
    let draft_id = q
        .get("id")
        .or_else(|| q.get("draftId"))
        .cloned()
        .unwrap_or_default();
    if draft_id.is_empty()
        || draft_id.len() > 64
        || !draft_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::bad_request("非法 id"));
    }
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parts = parse_multipart(&ct, &body)?;
    let files: Vec<&crate::routes::common::MultipartPart> =
        parts.iter().filter(|p| p.filename.is_some()).collect();
    if files.is_empty() {
        return Err(ApiError::bad_request("缺少上传文件（表单字段 file）"));
    }
    let dir = state
        .config
        .data_dir
        .join("drafts")
        .join(&draft_id)
        .join("uploads");
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::error(format!("创建暂存目录失败: {e}")))?;
    let mut attachments = Vec::new();
    for part in files {
        // 数量与容量默认均不设上限；仅当运营者显式配置配额时才由 artifact_quota 约束。
        let raw_name = part.filename.clone().unwrap_or_else(|| "upload.bin".into());
        let name = raw_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let p = std::path::Path::new(&name);
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        let mut dest = dir.join(&name);
        let mut i = 1usize;
        while dest.exists() {
            dest = dir.join(format!("{stem}-{i}{ext}"));
            i += 1;
            if i > 10000 {
                return Err(ApiError::bad_request("同名附件过多"));
            }
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| ApiError::error(format!("保存附件失败: {e}")))?;
        std::io::Write::write_all(&mut f, &part.data)
            .map_err(|e| ApiError::error(format!("写入附件失败: {e}")))?;
        let abs = std::fs::canonicalize(&dest)
            .unwrap_or_else(|_| dest.clone())
            .display()
            .to_string();
        let base = dest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&name)
            .to_string();
        attachments.push(json!({
            "name": base,
            "path": format!("uploads/{base}"),
            "size": part.data.len(),
            "abs": abs
        }));
    }
    json_ok(RuoYi::ok_data(json!({ "attachments": attachments })))
}

/// 把暂存附件迁移到任务工作目录，并把描述中的旧绝对路径替换为新路径。
pub(crate) fn finalize_task_uploads(
    state: &AppState,
    task_id: i64,
    draft_id: &str,
) -> Result<(), ApiError> {
    let draft_id = draft_id.trim();
    if draft_id.is_empty()
        || draft_id.len() > 64
        || !draft_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Ok(());
    }
    let src_dir = state
        .config
        .data_dir
        .join("drafts")
        .join(draft_id)
        .join("uploads");
    if !src_dir.is_dir() {
        return Ok(());
    }
    let dst_dir = state
        .config
        .data_dir
        .join("tasks")
        .join(task_id.to_string())
        .join("uploads");
    std::fs::create_dir_all(&dst_dir)
        .map_err(|e| ApiError::error(format!("创建任务附件目录失败: {e}")))?;
    let src_abs = std::fs::canonicalize(&src_dir).unwrap_or_else(|_| src_dir.clone());
    let dst_abs = std::fs::canonicalize(&dst_dir).unwrap_or_else(|_| dst_dir.clone());
    if let Ok(entries) = std::fs::read_dir(&src_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let p = std::path::Path::new(&name);
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|e| format!(".{e}"))
                .unwrap_or_default();
            let mut dest = dst_dir.join(&name);
            let mut i = 1usize;
            while dest.exists() {
                dest = dst_dir.join(format!("{stem}-{i}{ext}"));
                i += 1;
                if i > 10000 {
                    break;
                }
            }
            if std::fs::rename(&path, &dest).is_err() && std::fs::copy(&path, &dest).is_ok() {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let old_prefix = src_abs.to_string_lossy().to_string();
    let new_prefix = dst_abs.to_string_lossy().to_string();
    if let Ok(Some(row)) = state.db.query_one(
        "SELECT description FROM biz_task WHERE task_id = ?",
        &[json!(task_id)],
    ) {
        if let Some(desc) = row["description"].as_str() {
            if desc.contains(&old_prefix) {
                let new_desc = desc.replace(&old_prefix, &new_prefix);
                let _ = state.db.execute(
                    "UPDATE biz_task SET description = ? WHERE task_id = ?",
                    &[json!(new_desc), json!(task_id)],
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir(state.config.data_dir.join("drafts").join(draft_id));
    Ok(())
}

pub async fn task_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task: Task = serde_json::from_value(body.clone())
        .map_err(|e| ApiError::bad_request(format!("任务参数格式错误: {e}")))?;
    if task.task_id <= 0 {
        return Err(ApiError::bad_request("缺少 taskId"));
    }
    if state.db.get_task(task.task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    state.db.update_task(&task).map_err(db_err)?;
    // 最大规划轮数（auto_finish 硬上限）：显式传入 >0 时更新，0/缺省保持原值。
    if let Some(max_rounds) = body.get("maxRounds").and_then(|v| v.as_i64()) {
        if max_rounds > 0 {
            state
                .db
                .execute(
                    "UPDATE biz_task SET max_rounds = ? WHERE task_id = ?",
                    &[json!(max_rounds), json!(task.task_id)],
                )
                .map_err(db_err)?;
        }
    }
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn task_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:remove")?;
    state.db.delete_tasks(&parse_ids(&ids)).map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "task_delete",
        &ids,
        json!({ "ids": ids }),
    );
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// PUT /business/task/{task_id}/priority — 设置任务队列优先级（0-100，越高越先启动）
pub async fn task_priority(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    ensure_task_visible(&state, &user, task_id)?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let prio = body_i64(&body, "priority").clamp(0, 100);
    state
        .db
        .execute(
            "UPDATE biz_task SET priority = ? WHERE task_id = ?",
            &[json!(prio), json!(task_id)],
        )
        .map_err(db_err)?;
    {
        let prio_rows = state
            .db
            .query_json(
                "SELECT task_id AS id, priority FROM biz_task WHERE archived = 0",
                &[],
            )
            .unwrap_or_default();
        let prio_of = |id: i64| {
            prio_rows
                .iter()
                .find(|r| r["id"].as_i64() == Some(id))
                .and_then(|r| r["priority"].as_i64())
                .unwrap_or(0)
        };
        let mut q = state.engine_queue.lock();
        q.sort_by(|a, b| prio_of(*b).cmp(&prio_of(*a)).then(a.cmp(b)));
    }
    crate::audit::record(
        &state,
        &user.user_name,
        "task_priority",
        &task_id.to_string(),
        json!({ "priority": prio }),
    );
    json_ok(RuoYi::ok_msg_data(
        "优先级已更新",
        json!({ "taskId": task_id, "priority": prio }),
    ))
}

pub async fn task_control(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let action = body_str(&body, "action");
    ensure_task_visible(&state, &user, task_id)?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let (status, progress): (&str, Option<i64>) = match action.as_str() {
        "start" | "resume" | "autopilot" => ("running", Some(10)),
        "pause" => ("paused", None),
        "stop" => ("stopped", None),
        "restart" => ("pending", Some(0)),
        "complete" => ("completed", Some(100)),
        other => return Err(ApiError::bad_request(format!("不支持的控制动作: {other}"))),
    };
    state
        .db
        .set_task_status(task_id, status, progress)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg(&format!(
        "任务已{}",
        match action.as_str() {
            "pause" => "暂停",
            "stop" => "停止",
            "restart" => "重置",
            "complete" => "标记完成",
            _ => "启动",
        }
    )))
}

pub async fn task_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:task:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_tasks(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|t| {
            vec![
                t.task_id.to_string(),
                t.task_name.clone(),
                t.target.clone(),
                t.status.clone(),
                t.mode.clone(),
                t.babel_tier.clone(),
                t.finding_count.to_string(),
                t.tokens_used.to_string(),
                t.saved_tokens.to_string(),
                t.create_time.clone(),
            ]
        })
        .collect();
    Ok(csv_response(
        "tasks.csv",
        &[
            "任务编号",
            "任务名称",
            "测试目标",
            "状态",
            "模式",
            "BabelTele 档位",
            "漏洞数",
            "消耗 Token",
            "节省 Token",
            "创建时间",
        ],
        &data,
    ))
}

pub async fn task_report(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:report:query")?;
    match state.db.latest_report(task_id).map_err(db_err)? {
        Some(r) => json_ok(RuoYi::ok_data(r)),
        None => Err(ApiError::not_found(
            "该任务暂无报告，请先调用 /business/report/generate 生成",
        )),
    }
}

// ==================== 目标 ====================
pub async fn goal_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(|| ApiError::bad_request("缺少 taskId"))?;
    let rows = state.db.list_goals(task_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

pub async fn goal_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let g: Goal = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("目标参数格式错误: {e}")))?;
    if g.task_id <= 0 || g.title.trim().is_empty() {
        return Err(ApiError::bad_request("taskId 与目标标题不能为空"));
    }
    let id = state.db.create_goal(&g).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "goalId": id })))
}

pub async fn goal_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let g: Goal = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("目标参数格式错误: {e}")))?;
    state.db.update_goal(&g).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn goal_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state.db.delete_goals(&parse_ids(&ids)).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 意图 ====================
pub async fn intent_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(|| ApiError::bad_request("缺少 taskId"))?;
    let state_filter = q.get("state").map(|s| s.as_str());
    let rows = state
        .db
        .list_intents(task_id, state_filter)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

pub async fn intent_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let it: Intent = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("意图参数格式错误: {e}")))?;
    if it.task_id <= 0 || it.summary.trim().is_empty() {
        return Err(ApiError::bad_request("taskId 与意图摘要不能为空"));
    }
    let id = state.db.create_intent(&it).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "intentId": id })))
}

pub async fn intent_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let it: Intent = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("意图参数格式错误: {e}")))?;
    state.db.update_intent(&it).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn intent_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state.db.delete_intents(&parse_ids(&ids)).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 资产 ====================
pub async fn asset_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:asset:list")?;
    let page = page_of(&q);
    let (rows, total) = state.db.list_assets(&page).map_err(db_err)?;
    json_ok(RuoYi::table(
        serde_json::to_value(rows).unwrap_or(json!([])),
        total,
    ))
}

pub async fn asset_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:asset:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_assets(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|a| {
            vec![
                a.asset_id.to_string(),
                a.task_id.to_string(),
                a.host.clone(),
                a.ip.clone(),
                a.port.to_string(),
                a.protocol.clone(),
                a.service.clone(),
                a.status.clone(),
                if a.in_scope {
                    "是".into()
                } else {
                    "否".into()
                },
            ]
        })
        .collect();
    Ok(csv_response(
        "assets.csv",
        &[
            "资产编号",
            "任务编号",
            "主机",
            "IP",
            "端口",
            "协议",
            "服务",
            "状态",
            "范围内",
        ],
        &data,
    ))
}

/// 资产准入判定：返回 (是否范围内, 是否隔离, 拦截原因)。
fn classify_asset(
    state: &AppState,
    task_id: i64,
    host: &str,
) -> Result<(bool, bool, Option<String>), ApiError> {
    let rules = state.db.list_rules(Some(task_id)).map_err(db_err)?;
    let decision = check_asset(&rules, Some(task_id), host);
    if decision.matched && decision.action == "block" {
        return Ok((
            false,
            false,
            Some(format!(
                "命中拦截规则「{}」: {}",
                decision.rule_name, decision.reason
            )),
        ));
    }
    if let Some(hit) = crate::asset_guard::host_blocked(&state.db, host, "") {
        return Ok((false, false, Some(crate::asset_guard::blocked_reason(&hit))));
    }
    let scopes = state.db.list_scopes(task_id).map_err(db_err)?;
    let has_scope = scopes.iter().any(|s| is_authorized(&s.state, &s.source));
    if crate::routes::tools::scope_enforced(state) && has_scope && !scope_allows_host(&scopes, host)
    {
        return Ok((false, true, None));
    }
    Ok((true, false, None))
}

pub async fn asset_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:asset:add")?;
    let mut asset: Asset = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("资产参数格式错误: {e}")))?;
    if asset.task_id <= 0 || (asset.host.trim().is_empty() && asset.ip.trim().is_empty()) {
        return Err(ApiError::bad_request("taskId 与主机/IP 不能为空"));
    }
    if asset.host.trim().is_empty() {
        asset.host = asset.ip.clone();
    }
    let (in_scope, quarantined, blocked) = classify_asset(&state, asset.task_id, &asset.host)?;
    if let Some(reason) = blocked {
        return Err(ApiError::warn(format!(
            "资产被拦截规则阻断，未入库：{reason}"
        )));
    }
    asset.in_scope = in_scope;
    if quarantined {
        asset.status = "quarantined".into();
        let _ = state.db.insert_scope_violation(
            asset.task_id,
            &asset.host,
            "资产不在已授权范围内，已隔离",
        );
    } else if asset.status.is_empty() {
        asset.status = "active".into();
    }
    let id = state.db.create_asset(&asset).map_err(db_err)?;
    let _ = state.db.refresh_task_counts(asset.task_id);
    let msg = if quarantined {
        "资产已登记（越界资产已隔离）"
    } else {
        "新增成功"
    };
    json_ok(RuoYi::ok_msg_data(
        msg,
        json!({ "assetId": id, "inScope": asset.in_scope, "quarantined": quarantined }),
    ))
}

pub async fn asset_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:asset:edit")?;
    let asset: Asset = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("资产参数格式错误: {e}")))?;
    state.db.update_asset(&asset).map_err(db_err)?;
    let _ = state.db.refresh_task_counts(asset.task_id);
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn asset_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:asset:remove")?;
    state.db.delete_assets(&parse_ids(&ids)).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn asset_import(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:asset:import")?;
    let task_id = body_i64(&body, "taskId");
    if task_id <= 0 || state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let mut lines: Vec<String> = Vec::new();
    match body.get("assets") {
        Some(Value::String(s)) => lines.extend(
            s.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty()),
        ),
        Some(Value::Array(arr)) => lines.extend(
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|l| !l.is_empty()),
        ),
        _ => {}
    }
    if lines.is_empty() {
        return Err(ApiError::bad_request(
            "assets 不能为空（每行一个 host 或 host:port）",
        ));
    }
    let mut imported = 0usize;
    let mut quarantined = 0usize;
    let mut blocked = 0usize;
    for line in lines {
        let (host, port) = match line.rsplit_once(':') {
            Some((h, p)) if p.parse::<i64>().is_ok() && !h.contains(':') => {
                (h.to_string(), p.parse::<i64>().unwrap_or(0))
            }
            _ => (line.clone(), 0),
        };
        let (in_scope, quarantine, block_reason) = classify_asset(&state, task_id, &host)?;
        if block_reason.is_some() {
            blocked += 1;
            continue;
        }
        let asset = Asset {
            task_id,
            host: host.clone(),
            ip: if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
                host.clone()
            } else {
                String::new()
            },
            port,
            protocol: "http".into(),
            service: String::new(),
            fingerprint: String::new(),
            source: "import".into(),
            status: if quarantine {
                "quarantined".into()
            } else {
                "active".into()
            },
            in_scope,
            ..Default::default()
        };
        state.db.create_asset(&asset).map_err(db_err)?;
        if quarantine {
            quarantined += 1;
            let _ = state
                .db
                .insert_scope_violation(task_id, &host, "批量导入越界资产，已隔离");
        } else {
            imported += 1;
        }
    }
    let _ = state.db.refresh_task_counts(task_id);
    json_ok(RuoYi::ok_msg_data(
        &format!("导入完成：入库 {imported}，隔离 {quarantined}，拦截 {blocked}"),
        json!({ "imported": imported, "quarantined": quarantined, "blocked": blocked }),
    ))
}

// ==================== 漏洞 ====================
pub async fn finding_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:finding:list")?;
    let page = page_of(&q);
    let (rows, total) = state.db.list_findings(&page).map_err(db_err)?;
    json_ok(RuoYi::table(
        serde_json::to_value(rows).unwrap_or(json!([])),
        total,
    ))
}

pub async fn finding_stats(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:finding:list")?;
    let task_id = q.get("taskId").and_then(|v| v.parse::<i64>().ok());
    let stats = state.db.finding_stats(task_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(stats).unwrap_or(Value::Null),
    ))
}

pub async fn finding_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    match state.db.get_finding(finding_id).map_err(db_err)? {
        Some(f) => json_ok(RuoYi::ok_data(f)),
        None => Err(ApiError::not_found("漏洞不存在")),
    }
}

/// 漏洞详情（中文自然语言，对应 BabelTele `finding_detail` 豁免通道）。
pub async fn finding_detail(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    let Some(f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let evs = state
        .db
        .list_evidences(Some(f.task_id), Some(finding_id))
        .map_err(db_err)?;
    let mut md = render_finding_detail_cn(&f, &evs);
    let binds = state
        .db
        .query_json(
            "SELECT t.method AS method, t.url AS url, t.status_code AS sc, t.resp_sha256 AS sha, b.note AS note FROM biz_finding_traffic b JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? ORDER BY b.binding_id",
            &[json!(finding_id)],
        )
        .unwrap_or_default();
    if !binds.is_empty() {
        md.push_str("\n### 绑定流量证据\n\n");
        for (i, b) in binds.iter().enumerate() {
            let note = b["note"].as_str().unwrap_or("");
            md.push_str(&format!(
                "{}. {} {} → HTTP {}（响应指纹 {}）{}\n",
                i + 1,
                b["method"].as_str().unwrap_or(""),
                b["url"].as_str().unwrap_or(""),
                b["sc"].as_i64().unwrap_or(0),
                b["sha"].as_str().unwrap_or(""),
                if note.is_empty() {
                    String::new()
                } else {
                    format!(" · 备注：{note}")
                }
            ));
        }
    }
    json_ok(RuoYi::ok_data(json!({
        "findingId": f.finding_id,
        "title": f.title,
        "severity": f.severity,
        "evidenceLevel": f.evidence_level,
        "language": "zh-CN",
        "exemptChannel": "finding_detail",
        "markdown": md
    })))
}

fn seal_finding(
    state: &AppState,
    task_id: i64,
    f: &Finding,
    evs: &[Evidence],
) -> Result<i64, ApiError> {
    let md = render_finding_detail_cn(f, evs);
    let rec = state
        .bus
        .send_finding_detail("worker", "reporter", &md)
        .map_err(|e| ApiError::bad_request(format!("漏洞详情中文豁免通道校验失败：{e}")))?;
    record_babel_message(state, task_id, &rec)
}

pub async fn finding_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:finding:add")?;
    let mut f: Finding = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("漏洞参数格式错误: {e}")))?;
    if f.task_id <= 0 || f.title.trim().is_empty() || f.detail.trim().is_empty() {
        return Err(ApiError::bad_request("taskId、漏洞标题与漏洞详情不能为空"));
    }
    validate_finding(&f.severity, &f.evidence_level).map_err(ApiError::bad_request)?;
    if f.status.is_empty() {
        f.status = "draft".into();
    }
    if f.fingerprint.is_empty() {
        let asset_hint = state
            .db
            .get_asset(f.asset_id)
            .ok()
            .flatten()
            .map(|a| format!("{}:{}", a.host, a.port))
            .unwrap_or_else(|| format!("asset-{}", f.asset_id));
        f.fingerprint = fingerprint(&asset_hint, &f.title, &f.cwe);
    }
    if f.create_by.is_empty() {
        f.create_by = user.user_name.clone();
    }
    let id = state.db.create_finding(&f).map_err(db_err)?;
    f.finding_id = id;
    let _ = state.db.refresh_task_counts(f.task_id);
    let evs = state
        .db
        .list_evidences(Some(f.task_id), Some(id))
        .unwrap_or_default();
    let babel_id = seal_finding(&state, f.task_id, &f, &evs)?;
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "findingId": id, "fingerprint": f.fingerprint, "babelMessageId": babel_id }),
    ))
}

pub async fn finding_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:finding:edit")?;
    let f: Finding = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("漏洞参数格式错误: {e}")))?;
    if state
        .db
        .get_finding(f.finding_id)
        .map_err(db_err)?
        .is_none()
    {
        return Err(ApiError::not_found("漏洞不存在"));
    }
    validate_finding(&f.severity, &f.evidence_level).map_err(ApiError::bad_request)?;
    state.db.update_finding(&f).map_err(db_err)?;
    let evs = state
        .db
        .list_evidences(Some(f.task_id), Some(f.finding_id))
        .unwrap_or_default();
    let babel_id = seal_finding(&state, f.task_id, &f, &evs)?;
    json_ok(RuoYi::ok_msg_data(
        "修改成功",
        json!({ "babelMessageId": babel_id }),
    ))
}

pub async fn finding_retest(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:finding:edit")?;
    let finding_id = body_i64(&body, "findingId");
    let Some(mut f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let status = body_str(&body, "status");
    if !status.is_empty() {
        if !matches!(
            status.as_str(),
            "draft" | "confirmed" | "retested" | "false_positive"
        ) {
            return Err(ApiError::bad_request("非法复测状态"));
        }
        f.status = status;
    }
    let level = body_str(&body, "evidenceLevel");
    if !level.is_empty() {
        f.evidence_level = level;
    }
    validate_finding(&f.severity, &f.evidence_level).map_err(ApiError::bad_request)?;
    state.db.update_finding(&f).map_err(db_err)?;
    let _ = state.db.refresh_task_counts(f.task_id);
    json_ok(RuoYi::ok_msg("复测结果已更新"))
}

pub async fn finding_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:finding:remove")?;
    let id_vec = parse_ids(&ids);
    let mut tasks = Vec::new();
    for id in &id_vec {
        if let Some(f) = state.db.get_finding(*id).map_err(db_err)? {
            tasks.push(f.task_id);
        }
    }
    state.db.delete_findings(&id_vec).map_err(db_err)?;
    for tid in tasks {
        let _ = state.db.refresh_task_counts(tid);
    }
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn finding_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:finding:export")?;
    let page = all_page(page_of(&q));
    let (rows, _) = state.db.list_findings(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|f| {
            vec![
                f.finding_id.to_string(),
                f.task_id.to_string(),
                f.title.clone(),
                f.severity.clone(),
                f.evidence_level.clone(),
                f.status.clone(),
                f.cwe.clone(),
                f.cvss.to_string(),
                f.detail.clone(),
            ]
        })
        .collect();
    Ok(csv_response(
        "findings.csv",
        &[
            "漏洞编号",
            "任务编号",
            "漏洞标题",
            "严重等级",
            "证据等级",
            "状态",
            "CWE",
            "CVSS",
            "漏洞详情",
        ],
        &data,
    ))
}

pub async fn finding_export_one(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:finding:export")?;
    let Some(f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let evs = state
        .db
        .list_evidences(Some(f.task_id), Some(finding_id))
        .map_err(db_err)?;
    let md = render_finding_detail_cn(&f, &evs);
    if q.get("format")
        .map(|s| s.eq_ignore_ascii_case("docx"))
        .unwrap_or(false)
    {
        let shot_cap =
            crate::report_docx::resolve_shot_cap(&state, q.get("shots").map(|s| s.as_str()));
        let task = state
            .db
            .get_task(f.task_id)
            .map_err(db_err)?
            .unwrap_or_default();
        let bytes = crate::report_docx::build_report_docx(
            &state,
            &task,
            std::slice::from_ref(&f),
            &f.title,
            shot_cap,
        );
        return Ok((
            StatusCode::OK,
            [
                (
                    CONTENT_TYPE,
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                        .to_string(),
                ),
                (
                    CONTENT_DISPOSITION,
                    format!("attachment; filename=\"finding-{finding_id}.docx\""),
                ),
            ],
            bytes,
        )
            .into_response());
    }
    Ok(crate::util::markdown_response(
        &format!("finding-{finding_id}.md"),
        &md,
    ))
}

// ==================== 证据 ====================
pub async fn evidence_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:evidence:list")?;
    let task_id = q.get("taskId").and_then(|v| v.parse::<i64>().ok());
    let finding_id = q.get("findingId").and_then(|v| v.parse::<i64>().ok());
    let rows = state
        .db
        .list_evidences(task_id, finding_id)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

pub async fn evidence_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:evidence:add")?;
    let mut e: Evidence = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("证据参数格式错误: {e}")))?;
    if e.task_id <= 0 || e.content.trim().is_empty() {
        return Err(ApiError::bad_request("taskId 与证据内容不能为空"));
    }
    if e.sha256.is_empty() {
        e.sha256 = ruoyi_core::crypto::sha256_hex(e.content.as_bytes());
    }
    if e.create_time.is_empty() {
        e.create_time = now_string();
    }
    let id = state.db.create_evidence(&e).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "evidenceId": id, "sha256": e.sha256 }),
    ))
}

pub async fn evidence_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:evidence:remove")?;
    state
        .db
        .delete_evidences(&parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 范围 ====================
pub async fn scope_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:scope:list")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(|| ApiError::bad_request("缺少 taskId"))?;
    let rows = state.db.list_scopes(task_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

pub async fn scope_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:scope:add")?;
    let mut s: ScopeEntry = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("范围参数格式错误: {e}")))?;
    if s.task_id <= 0 || s.target.trim().is_empty() {
        return Err(ApiError::bad_request("taskId 与范围目标不能为空"));
    }
    if s.scope_type.is_empty() {
        s.scope_type = "domain".into();
    }
    let normalized =
        validate_scope_entry(&s.target, &s.scope_type).map_err(ApiError::bad_request)?;
    s.target = normalized;
    if s.source.is_empty() {
        s.source = "manual".into();
    }
    // 授权不变量：Agent 申请一律 pending；运营者手动登记直接 approved（或显式 coverage）
    if s.source == "agent" {
        s.state = "pending".into();
    } else if s.state.is_empty() {
        s.state = "approved".into();
    }
    if s.create_by.is_empty() {
        s.create_by = user.user_name.clone();
    }
    let id = state.db.create_scope(&s).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "scopeId": id, "state": s.state }),
    ))
}

pub async fn scope_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:scope:edit")?;
    let mut s: ScopeEntry = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("范围参数格式错误: {e}")))?;
    let normalized =
        validate_scope_entry(&s.target, &s.scope_type).map_err(ApiError::bad_request)?;
    s.target = normalized;
    state.db.update_scope(&s).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn scope_approve(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(scope_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:scope:approve")?;
    let Some(s) = state.db.get_scope(scope_id).map_err(db_err)? else {
        return Err(ApiError::not_found("范围条目不存在"));
    };
    if s.state == "rejected" {
        return Err(ApiError::bad_request(
            "已拒绝的范围条目不能直接批准，请修改状态后重试",
        ));
    }
    state
        .db
        .set_scope_state(scope_id, "approved")
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("审批通过"))
}

pub async fn scope_reject(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(scope_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:scope:approve")?;
    if state.db.get_scope(scope_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("范围条目不存在"));
    }
    state
        .db
        .set_scope_state(scope_id, "rejected")
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("已拒绝"))
}

pub async fn scope_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:scope:remove")?;
    state.db.delete_scopes(&parse_ids(&ids)).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn scope_check(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let task_id = body_i64(&body, "taskId");
    let host = body_str(&body, "host");
    let scopes = state.db.list_scopes(task_id).map_err(db_err)?;
    // 默认开放授权：任意 IPv4/IPv6/域名都视为已授权；仅 biz.scope.enforce=true 时按 scope 判定
    let allowed =
        !crate::routes::tools::scope_enforced(&state) || scope_allows_host(&scopes, &host);
    json_ok(RuoYi::ok_data(
        json!({ "taskId": task_id, "host": host, "allowed": allowed }),
    ))
}

pub async fn scope_violations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:scope:list")?;
    let rows = state
        .db
        .list_scope_violations(task_id, 50)
        .map_err(db_err)?;
    let cutoff = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let threshold = (chrono::Local::now() - chrono::Duration::hours(24))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let _ = cutoff;
    let count24h = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_scope_violation WHERE task_id = ? AND create_time >= ?",
            &[json!(task_id), json!(threshold)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "rows": rows, "count24h": count24h }),
    ))
}

// ==================== 拦截规则（业务侧 CRUD 辅助） ====================
pub async fn intercept_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:intercept:list")?;
    let task_id = q.get("taskId").and_then(|v| v.parse::<i64>().ok());
    let rows = state.db.list_rules(task_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

pub async fn intercept_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:intercept:add")?;
    let mut r: InterceptRule = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("规则参数格式错误: {e}")))?;
    if r.rule_name.trim().is_empty() || r.pattern.trim().is_empty() {
        return Err(ApiError::bad_request("规则名称与匹配模式不能为空"));
    }
    if !matches!(r.rule_kind.as_str(), "command" | "http" | "asset" | "scope") {
        return Err(ApiError::bad_request(
            "ruleKind 仅支持 command/http/asset/scope",
        ));
    }
    if !matches!(r.action.as_str(), "block" | "ask" | "log") {
        return Err(ApiError::bad_request("action 仅支持 block/ask/log"));
    }
    r.builtin = false;
    let id = state.db.create_rule(&r).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "ruleId": id })))
}

pub async fn intercept_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:intercept:edit")?;
    let r: InterceptRule = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("规则参数格式错误: {e}")))?;
    state.db.update_rule(&r).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn intercept_toggle(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:intercept:edit")?;
    let rule_id = body_i64(&body, "ruleId");
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    state.db.toggle_rule(rule_id, enabled).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("状态修改成功"))
}

pub async fn intercept_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:intercept:remove")?;
    let id_vec = parse_ids(&ids);
    for id in &id_vec {
        if let Some(r) = state.db.get_rule(*id).map_err(db_err)? {
            if r.builtin {
                return Err(ApiError::warn(
                    "内置拦截规则不允许删除，可停用（changeStatus）",
                ));
            }
        }
    }
    state.db.delete_rules(&id_vec).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn intercept_check(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let task_id = body.get("taskId").and_then(|v| v.as_i64());
    let kind = body_str(&body, "kind");
    let rules = state.db.list_rules(task_id).map_err(db_err)?;
    let mut decision = match kind.as_str() {
        "command" => check_command(&rules, task_id, &body_str(&body, "command")),
        "http" => check_http(
            &rules,
            task_id,
            &body_str(&body, "method"),
            &body_str(&body, "url"),
            &body_str(&body, "body"),
        ),
        "asset" => check_asset(&rules, task_id, &body_str(&body, "value")),
        other => return Err(ApiError::bad_request(format!("不支持的检查类型: {other}"))),
    };
    // 全局资产拦截黑名单（命中即 block，与规则命中同等对待）
    if !decision.matched {
        let hit = match kind.as_str() {
            "http" => crate::asset_guard::url_blocked(&state.db, &body_str(&body, "url")),
            "asset" => {
                let v = body_str(&body, "value");
                let host = crate::asset_guard::target_host(&v);
                crate::asset_guard::host_blocked(
                    &state.db,
                    &host,
                    if v.contains("://") { &v } else { "" },
                )
            }
            _ => None,
        };
        if let Some(hit) = hit {
            decision = ruoyi_domain::InterceptDecision {
                matched: true,
                action: "block".into(),
                rule_id: hit["ruleId"].as_i64().unwrap_or(0),
                rule_name: "资产拦截黑名单".into(),
                reason: crate::asset_guard::blocked_reason(&hit),
            };
        }
    }
    json_ok(RuoYi::ok_data(
        serde_json::to_value(decision).unwrap_or(Value::Null),
    ))
}

#[allow(dead_code)]
fn _unused(_: Channel, _: fn() -> Value) {
    let _ = ok_msg("");
}
