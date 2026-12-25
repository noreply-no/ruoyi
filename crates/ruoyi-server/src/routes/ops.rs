//! 成熟平台运营接口：主智能体对话/纠偏/广播/重启、双图总览、范围自动审批、证据回归回放与自检、
//! 命令审计、实时日志、诊断包、流量保留清理、任务批量/分类/关系、调度峰谷、设置聚合、
//! 宿主工具目录、LLM 角色与定价、漏洞情报资产匹配/版本判定、MCP 健康检查、WebShell 台账、
//! 报告版本与一漏洞一 docx 批量导出。

use crate::auth::{CurrentUser, require};
use crate::context::{build_index, build_summary, graph_json, graph_overview};
use crate::engine::{record_activity, start_engine};
use crate::llm::has_real_llm;
use crate::routes::business::record_babel_message;
use crate::routes::tools::{
    evaluate_action, load_cookies, pick_proxy, record_egress_fallback, record_proxy_failure,
    save_cookies, scope_guard,
};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_domain::{
    ConversationMessage, Task, render_finding_detail_cn, validate_scope_entry, version_in_range,
};
use ruoyi_harness::http::{HttpRequestSpec, cookie_header, merge_set_cookies, send_http_resilient};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Instant;

fn set_config(
    state: &AppState,
    key: &str,
    value: &str,
    name: &str,
    user: &str,
) -> Result<(), ApiError> {
    let sensitive = crate::secret::is_sensitive_key(key);
    let old_value = state
        .db
        .query_one(
            "SELECT config_value AS v FROM sys_config WHERE config_key = ?",
            &[json!(key)],
        )
        .ok()
        .flatten()
        .and_then(|r| {
            r["v"]
                .as_str()
                .map(|x| crate::secret::decrypt(&state.config, x))
        })
        .unwrap_or_default();
    let db_value = if sensitive {
        crate::secret::encrypt(&state.config, value)
    } else {
        value.to_string()
    };
    let exists = state
        .db
        .query_one(
            "SELECT config_id AS id FROM sys_config WHERE config_key = ?",
            &[json!(key)],
        )
        .map_err(db_err)?;
    if exists.is_some() {
        state
            .db
            .execute(
                "UPDATE sys_config SET config_value = ? WHERE config_key = ?",
                &[json!(db_value), json!(key)],
            )
            .map_err(db_err)?;
    } else {
        state
            .db
            .insert(
                "sys_config",
                &[
                    ("config_name", json!(name)),
                    ("config_key", json!(key)),
                    ("config_value", json!(db_value)),
                    ("config_type", json!("N")),
                    ("create_by", json!(user)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
    }
    state
        .settings
        .lock()
        .insert(key.to_string(), value.to_string());
    if old_value != value {
        let (ov, nv) = if sensitive {
            (
                crate::secret::mask_secret(&old_value),
                crate::secret::mask_secret(value),
            )
        } else {
            (
                crate::context::truncate_bytes(&old_value, 1000),
                crate::context::truncate_bytes(value, 1000),
            )
        };
        let _ = state.db.insert(
            "biz_config_audit",
            &[
                ("config_key", json!(key)),
                ("old_value", json!(ov)),
                ("new_value", json!(nv)),
                ("actor", json!(user)),
                ("create_time", json!(now_string())),
            ],
        );
    }
    Ok(())
}

fn config_val(state: &AppState, key: &str) -> String {
    state
        .db
        .config_by_key(key)
        .ok()
        .flatten()
        .unwrap_or_default()
}

// ==================== 主智能体对话 / 纠偏 / 广播 / 重启 ====================

/// POST /business/task/{task_id}/chat — 与主智能体对话（走 BabelTele 通道），并把指令作为纠偏 hint 注入引擎
pub async fn task_chat(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let message = body_str(&body, "message");
    if message.trim().is_empty() {
        return Err(ApiError::bad_request("message 不能为空"));
    }
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    let tier = ruoyi_babeltele::Tier::parse(&body_str(&body, "tier"))
        .or_else(|| ruoyi_babeltele::Tier::parse(&task.babel_tier))
        .or_else(|| ruoyi_babeltele::Tier::parse(&state.config.babeltele_tier))
        .unwrap_or(ruoyi_babeltele::Tier::L2);
    // 复用或创建任务会话
    let conv_id = if let Some(row) = state
        .db
        .query_one("SELECT conversation_id AS id FROM biz_conversation WHERE task_id = ? ORDER BY conversation_id DESC LIMIT 1", &[json!(task_id)])
        .map_err(db_err)?
    {
        row["id"].as_i64().unwrap_or(0)
    } else {
        state
            .db
            .insert(
                "biz_conversation",
                &[
                    ("task_id", json!(task_id)),
                    ("title", json!(format!("任务 #{} 主智能体对话", task_id))),
                    ("create_by", json!(user.user_name)),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?
    };
    // 用户消息：优先经 BabelTele 通道封缄；若为纯中文自然语言（协议要求压缩表达）则回退为人类侧普通消息
    let user_msg_id = match state.bus.send_agent(&user.user_name, "mainagent", &message, Some(tier)) {
        Ok(user_rec) => {
            let id = state
                .db
                .create_conversation_message(&ConversationMessage {
                    conversation_id: conv_id,
                    sender: user_rec.from.clone(),
                    receiver: user_rec.to.clone(),
                    channel: user_rec.channel.clone(),
                    tier: user_rec.tier.clone(),
                    envelope: user_rec.envelope.to_value(),
                    content: user_rec.opened.as_ref().map(|o| o.text.clone()).unwrap_or_else(|| message.clone()),
                    create_time: user_rec.created_at.clone(),
                    ..Default::default()
                })
                .map_err(db_err)?;
            let _ = record_babel_message(&state, task_id, &user_rec);
            id
        }
        Err(_) => state
            .db
            .create_conversation_message(&ConversationMessage {
                conversation_id: conv_id,
                sender: user.user_name.clone(),
                receiver: "mainagent".into(),
                channel: "chat".into(),
                tier: tier.as_str().into(),
                envelope: json!({ "schema": "human-chat/1.0", "note": "人类侧消息（非 Agent 间通信），原文直存" }),
                content: message.clone(),
                create_time: now_string(),
                ..Default::default()
            })
            .map_err(db_err)?,
    };

    let index = build_index(&state, task_id);
    let goals = state.db.list_goals(task_id).unwrap_or_default();
    let findings = state.db.list_findings_by_task(task_id).unwrap_or_default();
    let assets = state.db.list_assets_by_task(task_id).unwrap_or_default();
    let intents = state.db.list_intents(task_id, None).unwrap_or_default();
    let reply = if task.mode == "llm" && has_real_llm(&state) {
        crate::hostenv::warm_cache(&state).await;
        let allowed = crate::engine::mainagent_allowed_tools(&state, false);
        let tools = crate::agent_tools::specs_for_tool_names(&state, &allowed);
        let system = format!(
            "你是 ruoyi 主智能体（MainAgent）。可调用只读查询工具与任务编排工具（add_intent/steer_work/add_hint/add_task_hint/set_goals/send_agent_message）辅助回答与纠偏；不能发包、不能执行 bash、不能直接写回资产/事实/漏洞。用简洁中文回答运营者的问题，结合任务图谱索引说明当前进展、未达成目标与下一步建议；必要时指出需要运营者审批的动作。\n{}",
            crate::routes::p1::agent_tool_note_for_mode(&state, "mainagent", false)
        );
        let user_prompt = format!(
            "任务目标：{}\n{}\n运营者消息：{}\n请回复。",
            task.goal, index, message
        );
        let tag = format!(
            "mainagent-taskchat-{}-{}",
            task_id,
            ruoyi_core::time::now_millis()
        );
        match crate::engine::run_agent_tool_loop(
            &state,
            task_id,
            "mainagent",
            system,
            user_prompt,
            allowed,
            tools,
            6,
            120,
            &tag,
        )
        .await
        {
            Ok(out) if !out.text.trim().is_empty() => out.text.trim().to_string(),
            Ok(_) => "（LLM 未返回内容，使用确定性摘要）".to_string(),
            Err(e) => format!("（LLM 不可用，使用确定性摘要）{}", e),
        }
    } else {
        String::new()
    };
    let reply = if reply.is_empty() {
        let done = intents.iter().filter(|i| i.state == "done").count();
        let met = goals.iter().filter(|g| g.goal_met).count();
        format!(
            "已收到指令「{}」。当前任务目标：{}；资产 {} 个、确认漏洞 {} 个、意图 {}/{} 完成、验收目标 {}/{} 达成。该指令已作为纠偏提示注入引擎，下一轮规划将优先处理。",
            crate::context::truncate_bytes(&message, 80),
            task.goal,
            assets.len(),
            findings.len(),
            done,
            intents.len(),
            met,
            goals.len()
        )
    } else {
        reply
    };
    // 主智能体回复面向人类（自然语言直存，避免 Agent 间通道的纯中文拒收）；Agent 内部消息仍强制 BabelTele
    let reply_msg_id = state
        .db
        .create_conversation_message(&ConversationMessage {
            conversation_id: conv_id,
            sender: "mainagent".into(),
            receiver: user.user_name.clone(),
            channel: "chat".into(),
            tier: tier.as_str().into(),
            envelope: json!({ "schema": "human-chat/1.0", "note": "主智能体面向人类运营者的回复（自然语言）" }),
            content: reply.clone(),
            create_time: now_string(),
            ..Default::default()
        })
        .map_err(db_err)?;
    let hint_id = state
        .db
        .insert(
            "biz_task_hint",
            &[
                ("task_id", json!(task_id)),
                ("kind", json!("chat")),
                ("content", json!(message)),
                ("actor", json!(user.user_name)),
                ("consumed", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "mainagent_chat",
        &user.user_name,
        &format!(
            "主智能体对话：{}",
            crate::context::truncate_bytes(&message, 80)
        ),
        json!({ "conversationId": conv_id, "hintId": hint_id }),
    );
    let mentions: Vec<String> = message
        .split(|c: char| c.is_whitespace() || c == ',' || c == '，')
        .filter(|w| w.starts_with('@') && w.len() > 1)
        .map(|w| w.trim_start_matches('@').to_string())
        .collect();
    json_ok(RuoYi::ok_data(json!({
        "conversationId": conv_id,
        "userMessageId": user_msg_id,
        "replyMessageId": reply_msg_id,
        "reply": reply,
        "hintId": hint_id,
        "mentions": mentions,
        "babelTele": { "tier": tier.as_str(), "channel": "agent" }
    })))
}

/// POST /business/task/{task_id}/steer — 人工实时纠偏（注入 hint，下一轮规划/执行前消费）
pub async fn task_steer(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let content = body_str(&body, "content");
    if content.trim().is_empty() {
        return Err(ApiError::bad_request("content 不能为空"));
    }
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() { "hint".into() } else { k }
    };
    let id = state
        .db
        .insert(
            "biz_task_hint",
            &[
                ("task_id", json!(task_id)),
                ("kind", json!(kind)),
                ("content", json!(content)),
                ("actor", json!(user.user_name)),
                ("consumed", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "steer",
        &user.user_name,
        &format!(
            "人工纠偏（{kind}）：{}",
            crate::context::truncate_bytes(&content, 100)
        ),
        json!({ "hintId": id }),
    );
    json_ok(RuoYi::ok_msg_data(
        "纠偏提示已注入",
        json!({ "hintId": id, "kind": kind }),
    ))
}

/// GET /business/task/{task_id}/hints
pub async fn task_hints(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT hint_id AS hintId, task_id AS taskId, kind, content, actor, consumed, create_time AS createTime FROM biz_task_hint WHERE task_id = ? ORDER BY hint_id DESC LIMIT 100", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// POST /business/task/{task_id}/broadcast — 向任务全体 worker 广播消息
pub async fn task_broadcast(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let content = body_str(&body, "content");
    if content.trim().is_empty() {
        return Err(ApiError::bad_request("content 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_task_hint",
            &[
                ("task_id", json!(task_id)),
                ("kind", json!("broadcast")),
                ("content", json!(content)),
                ("actor", json!(user.user_name)),
                ("consumed", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "broadcast",
        &user.user_name,
        &format!(
            "任务广播：{}",
            crate::context::truncate_bytes(&content, 100)
        ),
        json!({ "hintId": id }),
    );
    json_ok(RuoYi::ok_msg_data("广播已发送", json!({ "hintId": id })))
}

/// POST /business/task/{task_id}/restart — 原地重启（保留上下文/意图/证据，仅重置未完成状态并重新启动引擎）
pub async fn task_restart(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:run")?;
    if state.engine.get(task_id).is_some() {
        return Err(ApiError::warn("任务引擎正在运行，请先停止或等待结束"));
    }
    let Some(_task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    // claimed 状态回退为 open（原地重启上下文零丢失：transcript 文件与证据保留）
    let _ = state.db.execute(
        "UPDATE biz_intent SET state = 'open', worker = '' WHERE task_id = ? AND state = 'claimed'",
        &[json!(task_id)],
    );
    let _ = state.db.execute(
        "UPDATE biz_task SET status = 'pending', progress = 5, stop_reason = '' WHERE task_id = ?",
        &[json!(task_id)],
    );
    record_activity(
        &state,
        task_id,
        "task_restart",
        &user.user_name,
        "任务原地重启（保留上下文与已完成意图）",
        json!({}),
    );
    let autopilot = body
        .get("autopilot")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let v = start_engine(state.clone(), task_id, user.user_name.clone(), autopilot).await?;
    json_ok(RuoYi::ok_msg_data("任务已原地重启", v))
}

/// POST /business/task/{task_id}/side-question — 侧问（不打断主流程的即时问答）
pub async fn task_side_question(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let question = body_str(&body, "question");
    if question.trim().is_empty() {
        return Err(ApiError::bad_request("question 不能为空"));
    }
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    let index = build_index(&state, task_id);
    let answer = if task.mode == "llm" && has_real_llm(&state) {
        crate::hostenv::warm_cache(&state).await;
        let allowed = crate::engine::mainagent_allowed_tools(&state, true);
        let tools = crate::agent_tools::specs_for_tool_names(&state, &allowed);
        let system = format!(
            "你是 ruoyi 主智能体的侧问助手。只允许调用只读查询工具，只回答运营者的问题，不改变任务计划；用中文简洁回答。\n{}",
            crate::routes::p1::agent_tool_note_for_mode(&state, "mainagent", false)
        );
        let user_prompt = format!("{}\n侧问：{}", index, question);
        let tag = format!(
            "mainagent-side-{}-{}",
            task_id,
            ruoyi_core::time::now_millis()
        );
        match crate::engine::run_agent_tool_loop(
            &state,
            task_id,
            "mainagent",
            system,
            user_prompt,
            allowed,
            tools,
            4,
            90,
            &tag,
        )
        .await
        {
            Ok(out) => out.text,
            Err(e) => format!("（LLM 不可用）{}", e),
        }
    } else {
        let findings = state.db.list_findings_by_task(task_id).unwrap_or_default();
        let assets = state.db.list_assets_by_task(task_id).unwrap_or_default();
        format!(
            "当前任务「{}」：资产 {} 个、漏洞 {} 个。基于图谱索引：{}。针对问题「{}」，建议结合未完成意图继续验证并留存证据。",
            task.task_name,
            assets.len(),
            findings.len(),
            index.lines().take(4).collect::<Vec<_>>().join(" / "),
            crate::context::truncate_bytes(&question, 60)
        )
    };
    let id = state
        .db
        .insert(
            "biz_side_question",
            &[
                ("task_id", json!(task_id)),
                ("question", json!(question)),
                ("answer", json!(answer)),
                ("create_by", json!(user.user_name)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "侧问已回复",
        json!({ "questionId": id, "answer": answer }),
    ))
}

/// GET /business/task/{task_id}/side-questions
pub async fn task_side_questions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT question_id AS questionId, task_id AS taskId, question, answer, create_by AS createBy, create_time AS createTime FROM biz_side_question WHERE task_id = ? ORDER BY question_id DESC LIMIT 100", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// GET /business/task/{task_id}/scripts — 列出任务脚本
pub async fn task_scripts_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let dir = state
        .config
        .data_dir
        .join("tasks")
        .join(task_id.to_string())
        .join("scripts");
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() {
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                let content = std::fs::read_to_string(&p).unwrap_or_default();
                out.push(json!({ "name": name, "size": size, "content": crate::context::truncate_bytes(&content, 2000) }));
            }
        }
    }
    json_ok(RuoYi::ok_data(json!({ "taskId": task_id, "scripts": out })))
}

/// POST /business/task/{task_id}/scripts — 保存任务脚本（仅文件名）
pub async fn task_scripts_save(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = body_str(&body, "name");
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.len() > 80
    {
        return Err(ApiError::bad_request("非法脚本名"));
    }
    let content = body_str(&body, "content");
    let dir = state
        .config
        .data_dir
        .join("tasks")
        .join(task_id.to_string())
        .join("scripts");
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::error(e.to_string()))?;
    std::fs::write(dir.join(&name), content.as_bytes())
        .map_err(|e| ApiError::error(e.to_string()))?;
    json_ok(RuoYi::ok_msg_data(
        "脚本已保存",
        json!({ "name": name, "bytes": content.len() }),
    ))
}

/// GET /business/task/{task_id}/jobs — 后台作业列表
pub async fn task_jobs_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT job_id AS jobId, task_id AS taskId, command, status, pid, log_path AS logPath, output, create_time AS createTime, update_time AS updateTime FROM biz_task_job WHERE task_id = ? ORDER BY job_id DESC LIMIT 100", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== 双图总览 ====================

/// GET /business/graph/overview?taskId=&view=index|summary|full
pub async fn graph_overview_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(|| ApiError::bad_request("缺少 taskId"))?;
    let view = q.get("view").cloned().unwrap_or_else(|| "summary".into());
    let text = graph_overview(&state, task_id, &view);
    let index = build_index(&state, task_id);
    let summary = build_summary(&state, task_id);
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "view": view,
        "text": text,
        "bytes": text.len(),
        "index": index,
        "indexBytes": index.len(),
        "summaryBytes": summary.len(),
        "budget": { "indexBytes": crate::context::INDEX_BUDGET_BYTES, "summaryBytes": crate::context::SUMMARY_BUDGET_BYTES },
        "graph": graph_json(&state, task_id)
    })))
}

// ==================== 范围自动审批策略 ====================

/// GET /business/scope/policy
pub async fn scope_policy_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:scope:list")?;
    let mode = {
        let m = config_val(&state, "biz.scope.auto_approve");
        if m.is_empty() { "all".into() } else { m }
    };
    json_ok(RuoYi::ok_data(json!({
        "mode": mode,
        "scopeEnforced": crate::routes::tools::scope_enforced(&state),
        "options": ["all", "covered", "off"],
        "description": "all=Agent 申请即批准（默认，所有输入默认已授权）；covered=仅已覆盖/已登记资产自动批准；off=人工逐条审批。仅在 biz.scope.enforce=true 的严格模式下 scope 才会拦截发包"
    })))
}

/// PUT /business/scope/policy
pub async fn scope_policy_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:scope:approve")?;
    let mode = body_str(&body, "mode").to_lowercase();
    if !matches!(mode.as_str(), "all" | "covered" | "off") {
        return Err(ApiError::bad_request("mode 仅支持 all/covered/off"));
    }
    set_config(
        &state,
        "biz.scope.auto_approve",
        &mode,
        "范围自动审批策略",
        &user.user_name,
    )?;
    json_ok(RuoYi::ok_msg_data(
        "范围自动审批策略已保存",
        json!({ "mode": mode }),
    ))
}

/// POST /business/task/{task_id}/scope/apply — 按策略申请扩范围
pub async fn task_scope_apply(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:scope:add")?;
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    let target = body_str(&body, "target");
    let scope_type = {
        let t = body_str(&body, "scopeType");
        if t.is_empty() { "domain".into() } else { t }
    };
    let normalized = validate_scope_entry(&target, &scope_type).map_err(ApiError::bad_request)?;
    let base = ruoyi_domain::scope::normalize_host(&task.target);
    if !base.is_empty() && normalized != base {
        let dist = edit_distance(&normalized, &base);
        if dist <= 2 && normalized.len().abs_diff(base.len()) <= 2 {
            return Err(ApiError::bad_request(format!(
                "拒绝：{normalized} 与任务目标 {base} 过于接近（疑似拼写变体）"
            )));
        }
    }
    let policy = {
        let m = config_val(&state, "biz.scope.auto_approve");
        if m.is_empty() { "all".into() } else { m }
    };
    let state_str = match policy.as_str() {
        "all" => "approved",
        "covered" => {
            let scopes = state.db.list_scopes(task_id).unwrap_or_default();
            let covered = !crate::routes::tools::scope_enforced(&state)
                || ruoyi_domain::scope_allows_host(&scopes, &normalized)
                || state
                    .db
                    .list_assets_by_task(task_id)
                    .unwrap_or_default()
                    .iter()
                    .any(|a| a.host.eq_ignore_ascii_case(&normalized));
            if covered { "approved" } else { "pending" }
        }
        _ => "pending",
    };
    let id = state
        .db
        .create_scope(&ruoyi_domain::ScopeEntry {
            task_id,
            target: normalized.clone(),
            scope_type,
            state: state_str.into(),
            source: "agent".into(),
            remark: format!("运营者/Agent 申请扩范围（策略 {policy}）"),
            create_by: user.user_name.clone(),
            create_time: now_string(),
            update_time: now_string(),
            ..Default::default()
        })
        .map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "scope_requested",
        &user.user_name,
        &format!("申请范围 {normalized}（{state_str}）"),
        json!({ "scopeId": id, "policy": policy }),
    );
    json_ok(RuoYi::ok_msg_data(
        if state_str == "approved" {
            "范围已自动批准"
        } else {
            "范围申请已提交（待审批）"
        },
        json!({ "scopeId": id, "target": normalized, "state": state_str, "policy": policy }),
    ))
}

fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut dp: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut prev = dp[0];
        dp[0] = i;
        for j in 1..=b.len() {
            let tmp = dp[j];
            dp[j] = if a[i - 1] == b[j - 1] {
                prev
            } else {
                1 + prev.min(dp[j]).min(dp[j - 1])
            };
            prev = tmp;
        }
    }
    dp[b.len()]
}

// ==================== 证据回归回放 / 对抗式自检 ====================

fn write_method(m: &str) -> bool {
    matches!(
        m.to_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    )
}

fn assertion_eval(
    proof_status: i64,
    proof_body: &str,
    baseline_body: &str,
    new_status: i64,
    new_body: &str,
) -> Value {
    let token_pass = {
        let tokens: Vec<String> = proof_body
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .filter(|t| t.len() >= 6)
            .map(|t| t.to_string())
            .collect();
        if tokens.is_empty() {
            None
        } else {
            Some(tokens.iter().any(|t| new_body.contains(t)))
        }
    };
    let diff_pass = if baseline_body.is_empty() {
        None
    } else {
        Some((proof_body != baseline_body) && (new_body != baseline_body))
    };
    let status_pass = Some(new_status == proof_status);
    let (status, chosen) = if let Some(v) = token_pass {
        (if v { "pass" } else { "fail" }, "token")
    } else if let Some(v) = diff_pass {
        (if v { "pass" } else { "fail" }, "diff")
    } else if let Some(v) = status_pass {
        (if v { "pass" } else { "fail" }, "status")
    } else {
        ("inconclusive", "none")
    };
    json!({
        "status": status,
        "priority": chosen,
        "assertions": [
            { "name": "token", "available": token_pass.is_some(), "passed": token_pass, "priority": 1 },
            { "name": "diff", "available": diff_pass.is_some(), "passed": diff_pass, "priority": 2 },
            { "name": "status", "available": status_pass.is_some(), "passed": status_pass, "priority": 3 }
        ]
    })
}

/// POST /business/finding/{finding_id}/regression/replay — 回放绑定流量并按 token>diff>status 断言
pub async fn finding_regression_replay(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    let Some(f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let binding = state
        .db
        .query_one(
            "SELECT b.traffic_id AS trafficId, b.role, t.method, t.url, t.req_headers AS reqHeaders, t.req_body AS reqBody, t.resp_body AS respBody, t.status_code AS statusCode, t.session FROM biz_finding_traffic b JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? ORDER BY CASE WHEN b.role = 'proof' THEN 0 ELSE 1 END, b.binding_id DESC LIMIT 1",
            &[json!(finding_id)],
        )
        .map_err(db_err)?;
    let Some(b) = binding else {
        return json_ok(RuoYi::ok_data(
            json!({ "findingId": finding_id, "status": "not_replayable", "passed": false, "assertions": [], "note": "未绑定可回放流量" }),
        ));
    };
    let method = b["method"].as_str().unwrap_or("GET").to_string();
    let allow_write = body
        .get("allowWrite")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if write_method(&method) && !allow_write {
        return Err(ApiError::bad_request(
            "回放写方法（POST/PUT/PATCH/DELETE）必须显式传 allowWrite=true",
        ));
    }
    let url = b["url"].as_str().unwrap_or("").to_string();
    scope_guard(&state, f.task_id, &url)?;
    let outcome = evaluate_action(
        &state,
        f.task_id,
        "http",
        &format!("{method} {url}"),
        &user.user_name,
        true,
        body.get("approvalId").and_then(|v| v.as_i64()),
    )?;
    if outcome.action != "allow" {
        return Err(ApiError::warn(format!(
            "回放被拦截/待审批：{}（pendingId={}）",
            outcome.reason,
            outcome.pending_id.unwrap_or(0)
        )));
    }
    let headers: Vec<(String, String)> = b["reqHeaders"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let req_body = b["reqBody"].as_str().unwrap_or("").to_string();
    let session = b["session"].as_str().unwrap_or("").to_string();
    let spec = HttpRequestSpec {
        method: method.clone(),
        url: url.clone(),
        headers,
        body: if req_body.is_empty() {
            None
        } else {
            Some(req_body.clone())
        },
        timeout_s: 15,
    };
    let proxy = pick_proxy(&state)?;
    let mut jar = load_cookies(&state, f.task_id, &session);
    let cookie = if jar.is_empty() {
        None
    } else {
        Some(cookie_header(&jar))
    };
    let receipt = match send_http_resilient(&spec, cookie.as_deref(), proxy.as_deref()).await {
        Ok((r, fallback)) => {
            if let Some(reason) = fallback {
                record_egress_fallback(&state, f.task_id, "verifier", proxy.as_deref(), &reason);
            }
            r
        }
        Err(e) => {
            if let Some(p) = proxy.as_deref() {
                record_proxy_failure(&state, p);
            }
            return Err(ApiError::error(format!("回归回放失败: {e}")));
        }
    };
    if !session.is_empty() && !receipt.set_cookies.is_empty() {
        merge_set_cookies(&mut jar, &receipt.set_cookies);
        save_cookies(&state, f.task_id, &session, &jar);
    }
    let new_id = crate::routes::tools::persist_traffic_with_role(
        &state,
        f.task_id,
        &session,
        &spec,
        &receipt,
        &req_body,
        "regression",
        "verification",
    )?;
    let proof_status = b["statusCode"].as_i64().unwrap_or(0);
    let proof_body = b["respBody"].as_str().unwrap_or("");
    // 基线流量（如存在 baseline 绑定）用于 diff 断言
    let baseline_body = state
        .db
        .query_one(
            "SELECT t.resp_body AS body FROM biz_finding_traffic b JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? AND b.role = 'baseline' ORDER BY b.binding_id DESC LIMIT 1",
            &[json!(finding_id)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["body"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let eval = assertion_eval(
        proof_status,
        proof_body,
        &baseline_body,
        receipt.status_code as i64,
        &receipt.body,
    );
    let status = eval["status"].as_str().unwrap_or("inconclusive");
    record_activity(
        &state,
        f.task_id,
        "finding_regression_replay",
        &user.user_name,
        &format!(
            "漏洞 #{} 回归回放：{status}（断言优先级 {}）",
            finding_id,
            eval["priority"].as_str().unwrap_or("-")
        ),
        json!({ "findingId": finding_id, "trafficId": new_id, "status": status }),
    );
    json_ok(RuoYi::ok_data(json!({
        "findingId": finding_id,
        "status": status,
        "passed": status == "pass",
        "priority": eval["priority"],
        "assertions": eval["assertions"],
        "replayedTrafficId": new_id,
        "sourceTrafficId": b["trafficId"],
        "role": b["role"],
        "newStatusCode": receipt.status_code,
        "newBodySha256": receipt.body_sha256
    })))
}

/// POST /business/finding/{finding_id}/self-check — 对抗式自检（换身份/换参数顺序/换客户端思路的确定性检查）
pub async fn finding_self_check(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    let Some(f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let bindings = state
        .db
        .query_json(
            "SELECT b.role, b.version, t.traffic_id AS trafficId, t.method, t.url, t.status_code AS statusCode, t.resp_body AS respBody, t.resp_sha256 AS respSha256 FROM biz_finding_traffic b JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? ORDER BY b.binding_id DESC",
            &[json!(finding_id)],
        )
        .map_err(db_err)?;
    let has_proof = bindings.iter().any(|b| b["role"].as_str() == Some("proof"));
    let has_baseline = bindings
        .iter()
        .any(|b| b["role"].as_str() == Some("baseline"));
    let proof = bindings
        .iter()
        .find(|b| b["role"].as_str() == Some("proof"))
        .or_else(|| bindings.first());
    let baseline = bindings
        .iter()
        .find(|b| b["role"].as_str() == Some("baseline"));
    let mut checks = Vec::new();
    checks.push(json!({ "name": "proof_bound", "passed": has_proof, "detail": if has_proof { "已绑定 proof 流量" } else { "未绑定 proof 角色流量" } }));
    checks.push(json!({ "name": "baseline_contrast", "passed": has_baseline, "detail": if has_baseline { "存在 baseline 对照流量" } else { "建议绑定 baseline 正常对照流量以做差异断言" } }));
    let evidence_ok = ruoyi_domain::triage::level_rank(&f.evidence_level) >= 2;
    checks.push(json!({ "name": "evidence_level", "passed": evidence_ok, "detail": format!("证据等级 {}", f.evidence_level) }));
    if let (Some(p), Some(bl)) = (proof, baseline) {
        let pb = p["respBody"].as_str().unwrap_or("");
        let bb = bl["respBody"].as_str().unwrap_or("");
        let differs = pb != bb && p["respSha256"].as_str() != bl["respSha256"].as_str();
        checks.push(json!({ "name": "response_differs_from_baseline", "passed": differs, "detail": if differs { "proof 与 baseline 响应存在差异" } else { "proof 与 baseline 响应一致，需换参数顺序/身份复测" } }));
    }
    let passed_all = checks
        .iter()
        .all(|c| c["passed"].as_bool().unwrap_or(false));
    let status = if has_proof && evidence_ok && passed_all {
        "pass"
    } else if !has_proof {
        "inconclusive"
    } else {
        "needs_more_evidence"
    };
    json_ok(RuoYi::ok_data(json!({
        "findingId": finding_id,
        "status": status,
        "passed": passed_all,
        "checks": checks,
        "bindings": bindings.len(),
        "note": "对抗式自检：建议在授权范围内换身份/换参数顺序/换客户端复现后再确认定级"
    })))
}

/// POST /business/traffic/{traffic_id}/role — 设置流量证据角色
pub async fn traffic_set_role(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(traffic_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let role = ruoyi_domain::normalize_traffic_role(&body_str(&body, "role"));
    state
        .db
        .execute(
            "UPDATE biz_traffic SET evidence_role = ? WHERE traffic_id = ?",
            &[json!(role), json!(traffic_id)],
        )
        .map_err(db_err)?;
    let _ = state.db.execute(
        "UPDATE biz_finding_traffic SET role = ? WHERE traffic_id = ?",
        &[json!(role), json!(traffic_id)],
    );
    json_ok(RuoYi::ok_msg_data(
        "证据角色已更新",
        json!({ "trafficId": traffic_id, "role": role }),
    ))
}

// ==================== 命令审计 / 实时日志 / 诊断包 ====================

/// GET /business/audit/tools?taskId=&tool=&status=&limit=
pub async fn tool_audit_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(t));
    }
    if let Some(tool) = q.get("tool") {
        if !tool.trim().is_empty() {
            where_sql.push_str(" AND tool LIKE ?");
            params.push(json!(format!("%{}%", tool.trim())));
        }
    }
    if let Some(st) = q.get("status") {
        if !st.trim().is_empty() {
            where_sql.push_str(" AND status = ?");
            params.push(json!(st.trim()));
        }
    }
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let sql = format!(
        "SELECT audit_id AS auditId, task_id AS taskId, agent, tool, arguments, result, status, latency_ms AS latencyMs, create_time AS createTime FROM biz_tool_audit WHERE {where_sql} ORDER BY audit_id DESC LIMIT ?"
    );
    params.push(json!(limit));
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// GET /business/logs/recent?since=&limit=
pub async fn logs_recent(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let since = q
        .get("since")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 500);
    let logs = state.logs.list(since, limit);
    json_ok(RuoYi::ok_data(
        json!({ "lastSeq": state.logs.last_seq(), "logs": logs }),
    ))
}

/// GET /business/logs/history?before=<dbId>&limit=200
/// 从 `biz_app_log` 读取更早的持久化日志（按时间升序返回，`hasMore` 表示还有更早的行）。
pub async fn logs_history(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let before = q
        .get("before")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(200)
        .clamp(1, 500);
    let rows = if before > 0 {
        state.db.query_json(
            "SELECT log_id AS dbId, seq, level, target, message, create_time AS ct FROM biz_app_log WHERE log_id < ? ORDER BY log_id DESC LIMIT ?",
            &[json!(before), json!(limit + 1)],
        )
    } else {
        state.db.query_json(
            "SELECT log_id AS dbId, seq, level, target, message, create_time AS ct FROM biz_app_log ORDER BY log_id DESC LIMIT ?",
            &[json!(limit + 1)],
        )
    }
    .map_err(db_err)?;
    let has_more = rows.len() as i64 > limit;
    let mut items: Vec<Value> = rows.into_iter().take(limit as usize).collect();
    items.reverse();
    let items: Vec<Value> = items
        .into_iter()
        .map(|r| {
            let target = r["target"].as_str().unwrap_or("").to_string();
            let msg = r["message"].as_str().unwrap_or("").to_string();
            let tag = if target.trim().is_empty() {
                msg.strip_prefix('[')
                    .and_then(|x| x.split_once(']'))
                    .map(|(t, _)| t.trim().to_string())
                    .unwrap_or_default()
            } else {
                target.trim().replace(':', "-")
            };
            let ct = r["ct"].as_str().unwrap_or("").to_string();
            json!({
                "dbId": r["dbId"],
                "seq": 0,
                "level": r["level"],
                "target": target,
                "tag": tag,
                "message": msg,
                "text": msg,
                "time": ct,
                "ts": ct
            })
        })
        .collect();
    json_ok(RuoYi::ok_data(
        json!({ "items": items, "hasMore": has_more }),
    ))
}

/// GET /business/diagnostics/export — 一键导出诊断包 zip（配置脱敏，不含密钥）
pub async fn diagnostics_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Response, ApiError> {
    require(&user, "business:task:query")?;
    let plain_mode = crate::routes::backup::plain_enabled(&state);
    let version = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "startedAt": state.started_time,
        "uptimeSeconds": state.started_at.elapsed().as_secs(),
        "adminHostAllow": state.config.admin_host_allow,
        "adminPathPrefix": state.config.admin_path_prefix,
        "babelteleTier": state.config.babeltele_tier,
        "otelEndpoint": state.config.otel_endpoint,
        "updateUrl": state.config.update_url,
        "hostdEnabled": state.config.hostd_enabled,
        "dataDir": state.config.data_dir.display().to_string(),
        "note": if plain_mode {
            "明文备份模式：诊断包含明文配置（已解密，未脱敏）"
        } else {
            "敏感配置（JWT secret / LLM api key / 凭据）已脱敏，不进入诊断包"
        }
    });
    let metrics = state.telemetry.snapshot();
    let tasks = state.db.query_json("SELECT task_id AS taskId, task_name AS taskName, target, status, mode, progress, tokens_used AS tokensUsed, finding_count AS findingCount, create_time AS createTime FROM biz_task ORDER BY task_id DESC LIMIT 50", &[]).unwrap_or_default();
    let findings = state.db.query_json("SELECT finding_id AS findingId, task_id AS taskId, title, severity, status, evidence_level AS evidenceLevel, create_time AS createTime FROM biz_finding ORDER BY finding_id DESC LIMIT 100", &[]).unwrap_or_default();
    let logs = state.logs.list(0, 500);
    let mut configs = state.db.query_json("SELECT config_key AS configKey, config_value AS configValue FROM sys_config WHERE config_key LIKE 'biz.%' ORDER BY config_key", &[]).unwrap_or_default();
    if plain_mode {
        let mut failures = 0u64;
        for c in configs.iter_mut() {
            crate::routes::backup::decrypt_deep(&state.config, c, &mut failures);
        }
    } else {
        for c in configs.iter_mut() {
            if let Some(o) = c.as_object_mut() {
                let key = o
                    .get("configKey")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if crate::secret::is_sensitive_key(&key) {
                    let raw = o
                        .get("configValue")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let plain = crate::secret::decrypt(&state.config, &raw);
                    o.insert(
                        "configValue".into(),
                        json!(crate::secret::mask_secret(&plain)),
                    );
                }
            }
        }
    }
    let files: Vec<(&str, Vec<u8>)> = vec![
        (
            "version.json",
            serde_json::to_vec_pretty(&version).unwrap_or_default(),
        ),
        (
            "metrics.json",
            serde_json::to_vec_pretty(&metrics).unwrap_or_default(),
        ),
        (
            "tasks.json",
            serde_json::to_vec_pretty(&tasks).unwrap_or_default(),
        ),
        (
            "findings.json",
            serde_json::to_vec_pretty(&findings).unwrap_or_default(),
        ),
        (
            "logs.json",
            serde_json::to_vec_pretty(&logs).unwrap_or_default(),
        ),
        (
            "configs.json",
            serde_json::to_vec_pretty(&configs).unwrap_or_default(),
        ),
    ];
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, b.as_slice())).collect();
    let bytes = ruoyi_domain::build_stored_zip(&refs);
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/zip".to_string()),
            (
                CONTENT_DISPOSITION,
                format!(
                    "attachment; filename=\"ruoyi-diagnostics-{}.zip\"",
                    ruoyi_core::time::now_ts()
                ),
            ),
        ],
        bytes,
    )
        .into_response())
}

// ==================== 流量保留清理 ====================

fn retention_days(state: &AppState) -> i64 {
    config_val(state, "biz.traffic.retention_days")
        .parse::<i64>()
        .unwrap_or(0)
}

/// GET /business/traffic/retention/status?days=
pub async fn traffic_retention_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let days = q
        .get("days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(|| retention_days(&state));
    if days <= 0 {
        return json_ok(RuoYi::ok_data(
            json!({ "enabled": false, "days": 0, "note": "未开启流量保留清理（设置 biz.traffic.retention_days > 0 启用）", "candidates": 0, "protected": 0 }),
        ));
    }
    let cutoff = (chrono::Local::now() - chrono::Duration::days(days))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let candidates = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_traffic WHERE create_time < ? AND traffic_id NOT IN (SELECT traffic_id FROM biz_finding_traffic)", &[json!(cutoff)])
        .unwrap_or(0);
    let protected = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_traffic WHERE create_time < ? AND traffic_id IN (SELECT traffic_id FROM biz_finding_traffic)", &[json!(cutoff)])
        .unwrap_or(0);
    json_ok(RuoYi::ok_data(
        json!({ "enabled": true, "days": days, "cutoff": cutoff, "candidates": candidates, "protected": protected, "note": "dry-run 预览：只清理未被 finding 绑定且超过保留期的流量" }),
    ))
}

/// POST /business/traffic/retention/cleanup — body {days?, dryRun?}（默认 dryRun=true）
pub async fn traffic_retention_cleanup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let days = body
        .get("days")
        .and_then(|v| v.as_i64())
        .unwrap_or_else(|| retention_days(&state));
    if days <= 0 {
        return Err(ApiError::bad_request(
            "未开启保留清理：请传 days > 0 或设置 biz.traffic.retention_days",
        ));
    }
    let dry_run = body.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(true);
    let cutoff = (chrono::Local::now() - chrono::Duration::days(days))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let candidates = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_traffic WHERE create_time < ? AND traffic_id NOT IN (SELECT traffic_id FROM biz_finding_traffic)", &[json!(cutoff)])
        .unwrap_or(0);
    let deleted = if dry_run {
        0
    } else {
        state
            .db
            .execute("DELETE FROM biz_traffic WHERE create_time < ? AND traffic_id NOT IN (SELECT traffic_id FROM biz_finding_traffic)", &[json!(cutoff)])
            .map_err(db_err)?
    };
    let _ = state.db.insert(
        "biz_cleanup_log",
        &[
            ("kind", json!("traffic")),
            ("detail", json!(format!("cutoff={cutoff} days={days}"))),
            ("deleted", json!(deleted as i64)),
            ("dry_run", json!(if dry_run { 1 } else { 0 })),
            ("create_by", json!(user.user_name)),
            ("create_time", json!(now_string())),
        ],
    );
    let msg = if dry_run {
        format!("dry-run：将清理 {candidates} 条超期流量（未删除）")
    } else {
        format!("已清理 {deleted} 条超期流量")
    };
    json_ok(RuoYi::ok_msg_data(
        &msg,
        json!({ "days": days, "cutoff": cutoff, "dryRun": dry_run, "candidates": candidates, "deleted": deleted }),
    ))
}

// ==================== 任务批量 / 分类 / 元数据 / 关系 ====================

/// POST /business/task/batch — 批量创建任务（同一 goal/mode，多个 target）
pub async fn task_batch(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let targets: Vec<String> = match body.get("targets") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        _ => vec![],
    };
    if targets.is_empty() {
        return Err(ApiError::bad_request("targets 不能为空"));
    }
    if targets.len() > 50 {
        return Err(ApiError::bad_request("单次批量创建最多 50 个任务"));
    }
    let goal = {
        let g = body_str(&body, "goal");
        if g.is_empty() {
            "对授权目标完成资产梳理与安全测试并输出中文报告".into()
        } else {
            g
        }
    };
    let mode = {
        let m = body_str(&body, "mode");
        if m.is_empty() { "llm".into() } else { m }
    };
    let category = {
        let c = body_str(&body, "category");
        if c.is_empty() { "默认".into() } else { c }
    };
    let base_name = body_str(&body, "taskName");
    let mut ids = Vec::new();
    for (i, t) in targets.iter().enumerate() {
        let name = if base_name.is_empty() {
            format!("批量任务 {} · {}", i + 1, t)
        } else {
            format!("{base_name} {}", i + 1)
        };
        let id = state
            .db
            .create_task(
                &Task {
                    task_name: name,
                    target: t.clone(),
                    goal: goal.clone(),
                    mode: mode.clone(),
                    category: category.clone(),
                    babel_tier: state.config.babeltele_tier.clone(),
                    ..Default::default()
                },
                &user.user_name,
            )
            .map_err(db_err)?;
        let _ = state.db.create_goal(&ruoyi_domain::Goal {
            task_id: id,
            title: goal.clone(),
            acceptance: "在授权范围内确认漏洞并登记可复现证据（critical/high 需 L3 证据）".into(),
            status: "pending".into(),
            create_time: now_string(),
            update_time: now_string(),
            ..Default::default()
        });
        ids.push(id);
    }
    json_ok(RuoYi::ok_msg_data(
        &format!("已批量创建 {} 个任务", ids.len()),
        json!({ "taskIds": ids }),
    ))
}

/// GET /business/task/categories — 任务分类统计
pub async fn task_categories(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut rows = state
        .db
        .query_json(
            "SELECT c.category_id AS categoryId, c.name, c.sort, c.remark, COALESCE(t.cnt, 0)::BIGINT AS count FROM biz_task_category c LEFT JOIN (SELECT category, COUNT(*) AS cnt FROM biz_task GROUP BY category) t ON t.category = c.name ORDER BY c.sort, c.category_id",
            &[],
        )
        .map_err(db_err)?;
    // 兼容旧数据：任务里已使用但未登记到分类表的分类也返回
    let extra = state
        .db
        .query_json(
            "SELECT category AS name, COUNT(*)::BIGINT AS count FROM biz_task WHERE category <> '' AND category NOT IN (SELECT name FROM biz_task_category) GROUP BY category ORDER BY count DESC",
            &[],
        )
        .unwrap_or_default();
    for e in extra {
        rows.push(json!({
            "categoryId": 0,
            "name": e["name"],
            "sort": 999,
            "remark": "任务中已使用（未登记）",
            "count": e["count"]
        }));
    }
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// PUT /business/task/{task_id}/meta — 更新分类/标签/备注
pub async fn task_meta_update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    if let Some(c) = body.get("category").and_then(|v| v.as_str()) {
        state
            .db
            .execute(
                "UPDATE biz_task SET category = ? WHERE task_id = ?",
                &[json!(c), json!(task_id)],
            )
            .map_err(db_err)?;
    }
    if let Some(t) = body.get("tags").and_then(|v| v.as_str()) {
        state
            .db
            .execute(
                "UPDATE biz_task SET tags = ? WHERE task_id = ?",
                &[json!(t), json!(task_id)],
            )
            .map_err(db_err)?;
    }
    if let Some(r) = body.get("remark").and_then(|v| v.as_str()) {
        state
            .db
            .execute(
                "UPDATE biz_task SET remark = ? WHERE task_id = ?",
                &[json!(r), json!(task_id)],
            )
            .map_err(db_err)?;
    }
    let row = state
        .db
        .query_one(
            "SELECT task_id AS taskId, category, tags, remark FROM biz_task WHERE task_id = ?",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "任务元数据已更新",
        row.unwrap_or(json!({})),
    ))
}

/// GET /business/task/{task_id}/relations
pub async fn task_relations_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT relation_id AS relationId, task_id AS taskId, related_task_id AS relatedTaskId, kind, create_time AS createTime FROM biz_task_relation WHERE task_id = ? ORDER BY relation_id DESC", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// POST /business/task/{task_id}/relations
pub async fn task_relations_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let related = body_i64(&body, "relatedTaskId");
    if related <= 0 || related == task_id {
        return Err(ApiError::bad_request("relatedTaskId 非法"));
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() { "related".into() } else { k }
    };
    let id = state
        .db
        .insert(
            "biz_task_relation",
            &[
                ("task_id", json!(task_id)),
                ("related_task_id", json!(related)),
                ("kind", json!(kind)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "关系已添加",
        json!({ "relationId": id }),
    ))
}

/// DELETE /business/task/relations/{relation_id}
pub async fn task_relations_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(relation_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_task_relation", "relation_id", &[relation_id])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 调度 / 设置聚合 ====================

/// GET /business/scheduler/status
pub async fn scheduler_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let raw = config_val(&state, "biz.scheduler.peak_valley");
    let pv: Value = if raw.is_empty() {
        json!({ "enabled": false, "peakStart": "09:00", "peakEnd": "18:00" })
    } else {
        serde_json::from_str(&raw).unwrap_or(json!({ "enabled": false }))
    };
    let running = state
        .db
        .query_json("SELECT task_id AS taskId, task_name AS taskName, status FROM biz_task WHERE status IN ('running','paused') ORDER BY task_id DESC LIMIT 50", &[])
        .map_err(db_err)?;
    let hour = chrono::Local::now().format("%H:%M").to_string();
    let g = |k: &str| state.settings.lock().get(k).cloned().unwrap_or_default();
    let (cc_enabled, max_tasks, per_task_limit) = crate::engine::resource_limits(&state);
    json_ok(RuoYi::ok_data(json!({
        "peakValley": pv,
        "currentTime": hour,
        "runningTasks": running,
        "queue": { "length": state.engine_queue.lock().len(), "concurrencyEnabled": cc_enabled, "maxConcurrentTasks": max_tasks, "perTaskHttpLimit": per_task_limit },
        "auto": {
            "gcEnabled": g("biz.auto_gc.enabled") == "true",
            "gcDays": g("biz.auto_gc.days").parse::<i64>().ok().unwrap_or(30),
            "retentionDays": g("biz.traffic.retention_days").parse::<i64>().ok().unwrap_or(0),
            "intelAutoSyncMinutes": g("biz.vulnintel.auto_sync_minutes").parse::<i64>().ok().unwrap_or(0),
            "enrichEnabled": g("biz.enrich.enabled") != "false",
            "schedulerIntervalSecs": std::env::var("RUOYI_SCHEDULER_INTERVAL_SECS").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(20)
        },
        "instanceId": state.instance_id,
        "note": "峰谷时段内新启动/续跑的任务会暂停等待（RUOYI_PEAK_VALLEY 生效需 enabled=true）；调度循环处理引擎队列、定时触发器、通知重试、自动 GC/保留清理/资产补全/情报刷新"
    })))
}

/// PUT /business/scheduler/peak-valley — body {enabled, peakStart, peakEnd}
pub async fn scheduler_peak_valley_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let peak_start = {
        let s = body_str(&body, "peakStart");
        if s.is_empty() { "09:00".into() } else { s }
    };
    let peak_end = {
        let s = body_str(&body, "peakEnd");
        if s.is_empty() { "18:00".into() } else { s }
    };
    let v = json!({ "enabled": enabled, "peakStart": peak_start, "peakEnd": peak_end });
    set_config(
        &state,
        "biz.scheduler.peak_valley",
        &v.to_string(),
        "峰谷时段调度配置",
        &user.user_name,
    )?;
    json_ok(RuoYi::ok_msg_data("峰谷调度配置已保存", v))
}

/// PUT /business/settings/traffic-retention — 设置流量保留天数（0=关闭）
pub async fn settings_retention_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let days = body
        .get("days")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0);
    set_config(
        &state,
        "biz.traffic.retention_days",
        &days.to_string(),
        "流量保留天数（0=关闭）",
        &user.user_name,
    )?;
    json_ok(RuoYi::ok_msg_data(
        "流量保留策略已保存",
        json!({ "retentionDays": days }),
    ))
}

/// GET /business/settings/all — 前端设置页聚合
pub async fn settings_all(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let pv_raw = config_val(&state, "biz.scheduler.peak_valley");
    let pv: Value = if pv_raw.is_empty() {
        json!({ "enabled": false, "peakStart": "09:00", "peakEnd": "18:00" })
    } else {
        serde_json::from_str(&pv_raw).unwrap_or(json!({ "enabled": false }))
    };
    let retention = retention_days(&state);
    let scope_policy = {
        let m = config_val(&state, "biz.scope.auto_approve");
        if m.is_empty() { "all".into() } else { m }
    };
    let mfa_enabled = state
        .db
        .query_i64("SELECT COUNT(*) FROM sys_user WHERE mfa_enabled = 1", &[])
        .unwrap_or(0);
    let locales = crate::routes::p2::i18n_locale_list();
    json_ok(RuoYi::ok_data(json!({
        "security": {
            "adminHostAllow": state.config.admin_host_allow,
            "adminPathPrefix": state.config.admin_path_prefix,
            "captchaEnabled": state.config.captcha_enabled,
            "mfaEnabledUsers": mfa_enabled,
            "publicBaseUrl": state.config.public_base_url,
            "corsOrigins": state.config.cors_origins
        },
        "runtime": {
            "babelteleTier": state.config.babeltele_tier,
            "otelEndpoint": state.config.otel_endpoint,
            "updateUrl": state.config.update_url,
            "updateExec": state.config.update_exec,
            "hostdEnabled": state.config.hostd_enabled,
            "allowInstall": state.config.allow_install,
            "dataDir": state.config.data_dir.display().to_string()
        },
        "scope": { "autoApprove": scope_policy, "enforced": crate::routes::tools::scope_enforced(&state), "options": ["all", "covered", "off"] },
        "traffic": { "retentionDays": retention },
        "scheduler": { "peakValley": pv },
        "i18n": { "locales": locales, "default": "zh-CN" },
        "user": { "userName": user.user_name, "nickName": user.nick_name, "roles": user.roles }
    })))
}

// ==================== 宿主工具目录（92 项） ====================

/// GET /business/hostenv/catalog — 92 项宿主工具/协议库环境检测（?refresh=1 强制刷新）
pub async fn hostenv_catalog(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let refresh = q
        .get("refresh")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let inv = crate::hostenv::inventory(&state, refresh).await;
    json_ok(RuoYi::ok_data(inv))
}

/// GET /business/capabilities/status — 环境依赖能力探测（联网搜索/视觉/小程序解包/SSH 隧道）
pub async fn capabilities_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let caps = crate::capabilities::capabilities(&state).await;
    let hostd = crate::hostenv::hostd_info(&state);
    json_ok(RuoYi::ok_data(json!({
        "capabilities": caps,
        "hostd": hostd,
        "note": "能力与宿主工具一样按环境/凭据/工具自动探测：可用则真实执行，缺失返回可操作提示"
    })))
}

/// POST /business/tool/web-search — 联网搜索（按环境/配置自动选择 DeepSeek/Tavily/Serper/Brave/通用网关）
pub async fn tool_web_search(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let query = body_str(&body, "query");
    let count = body.get("count").and_then(|v| v.as_u64()).unwrap_or(5) as usize;
    let need_content = body
        .get("needContent")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let v = crate::capabilities::web_search(&state, &query, count, need_content).await?;
    json_ok(RuoYi::ok_data(v))
}

/// POST /business/tool/vision — 视觉分析（图片路径/data URL/URL；按环境/LLM 通道探测视觉模型）
pub async fn tool_vision(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = body_i64(&body, "taskId");
    let images: Vec<String> = body
        .get("images")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let prompt = body_str(&body, "prompt");
    let v = crate::capabilities::vision_analyze(&state, task_id, &images, &prompt).await?;
    json_ok(RuoYi::ok_data(v))
}

/// POST /business/miniapp/unpack — 小程序包解包（base64 内容或 dataDir 内路径；自动探测 bash+python3 / Rust 回退）
pub async fn miniapp_unpack_handler(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    use base64::Engine as _;
    let task_id = body_i64(&body, "taskId");
    let filename = {
        let f = body_str(&body, "filename");
        if f.is_empty() {
            "package.wxapkg".into()
        } else {
            f
        }
    };
    let appid = body_str(&body, "appid");
    let data: Vec<u8> = if let Some(b64) = body.get("contentBase64").and_then(|v| v.as_str()) {
        if b64.trim().is_empty() {
            return Err(ApiError::bad_request("contentBase64 不能为空"));
        }
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim().as_bytes())
            .map_err(|e| ApiError::bad_request(format!("contentBase64 不是合法 base64: {e}")))?
    } else if let Some(path) = body.get("path").and_then(|v| v.as_str()) {
        let root = state
            .config
            .data_dir
            .canonicalize()
            .unwrap_or_else(|_| state.config.data_dir.clone());
        let p = std::path::PathBuf::from(path);
        let target = if p.is_absolute() {
            p
        } else {
            state.config.data_dir.join(p)
        };
        let canon = target
            .canonicalize()
            .map_err(|e| ApiError::bad_request(format!("路径不存在: {e}")))?;
        if !canon.starts_with(&root) {
            return Err(ApiError::bad_request(
                "路径必须位于数据目录（任务工作目录）内",
            ));
        }
        std::fs::read(&canon).map_err(|e| ApiError::error(format!("读取包文件失败: {e}")))?
    } else {
        return Err(ApiError::bad_request(
            "需要 contentBase64 或 path（dataDir 内路径）",
        ));
    };
    let v = crate::capabilities::miniapp_unpack(&state, task_id, &filename, &data, &appid).await?;
    json_ok(RuoYi::ok_data(v))
}

/// POST /business/egress/ssh/{egress_id}/tunnel/start — 启动 SSH 跳板隧道（socks5 / reverse）
pub async fn egress_tunnel_start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(egress_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let mode = body_str(&body, "mode");
    let local_port = body.get("localPort").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    let remote_port = body.get("remotePort").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    let v = crate::capabilities::tunnel_start(&state, egress_id, &mode, local_port, remote_port)
        .await?;
    json_ok(RuoYi::ok_data(v))
}

/// POST /business/egress/ssh/{egress_id}/tunnel/stop
pub async fn egress_tunnel_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(egress_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let v = crate::capabilities::tunnel_stop(&state, egress_id).await;
    json_ok(RuoYi::ok_data(v))
}

/// GET /business/egress/tunnels — 运行中的 SSH 隧道列表
pub async fn egress_tunnels(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(Value::Array(
        crate::capabilities::tunnel_list(&state),
    )))
}

// ==================== LLM 角色路由 / 定价 ====================

/// PUT /business/llm/profile/{profile_id}/role — 绑定通道角色（planner/worker/mainagent/judge/reporter/空=通用）
pub async fn llm_role_set(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(profile_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:llm:edit")?;
    let role = body_str(&body, "role").to_lowercase();
    if !matches!(
        role.as_str(),
        "" | "planner" | "worker" | "mainagent" | "judge" | "reporter" | "default"
    ) {
        return Err(ApiError::bad_request(
            "role 仅支持 planner/worker/mainagent/judge/reporter/空",
        ));
    }
    let role = if role == "default" {
        String::new()
    } else {
        role
    };
    state
        .db
        .update(
            "biz_llm_profile",
            "profile_id",
            profile_id,
            &[("role", json!(role))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "通道角色已更新",
        json!({ "profileId": profile_id, "role": role }),
    ))
}

/// GET /business/llm/pricing
pub async fn llm_pricing_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:llm:list")?;
    let rows = state
        .db
        .query_json("SELECT model, input_per_m AS inputPerM, output_per_m AS outputPerM, cache_read_per_m AS cacheReadPerM, update_time AS updateTime FROM biz_model_price ORDER BY model", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// PUT /business/llm/pricing — body {model, inputPerM, outputPerM, cacheReadPerM}
pub async fn llm_pricing_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:llm:edit")?;
    let model = body_str(&body, "model");
    if model.is_empty() {
        return Err(ApiError::bad_request("model 不能为空"));
    }
    let input = body
        .get("inputPerM")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let output = body
        .get("outputPerM")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let cache = body
        .get("cacheReadPerM")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let exists = state
        .db
        .query_one(
            "SELECT model FROM biz_model_price WHERE model = ?",
            &[json!(model)],
        )
        .map_err(db_err)?;
    if exists.is_some() {
        state
            .db
            .execute("UPDATE biz_model_price SET input_per_m = ?, output_per_m = ?, cache_read_per_m = ?, update_time = ? WHERE model = ?", &[json!(input), json!(output), json!(cache), json!(now_string()), json!(model)])
            .map_err(db_err)?;
    } else {
        state
            .db
            .insert(
                "biz_model_price",
                &[
                    ("model", json!(model)),
                    ("input_per_m", json!(input)),
                    ("output_per_m", json!(output)),
                    ("cache_read_per_m", json!(cache)),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
    }
    json_ok(RuoYi::ok_msg_data(
        "模型定价已保存",
        json!({ "model": model, "inputPerM": input, "outputPerM": output, "cacheReadPerM": cache }),
    ))
}

// ==================== 漏洞情报：同步水位 / 资产指纹反查 / 版本判定 ====================

/// GET /business/vulnintel/sync-state
pub async fn vulnintel_sync_state(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT source, last_sync AS lastSync, last_url AS lastUrl, last_count AS lastCount, last_error AS lastError FROM biz_vuln_sync_state ORDER BY source", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// POST /business/vulnintel/match-assets — 资产指纹反查漏洞情报并挂任务 hint
pub async fn vulnintel_match_assets(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_filter = body.get("taskId").and_then(|v| v.as_i64());
    let intels = state
        .db
        .query_json("SELECT intel_id AS intelId, cve, title, severity, summary, version_start AS versionStart, version_end AS versionEnd, cvss FROM biz_vuln_intel ORDER BY intel_id DESC LIMIT 500", &[])
        .map_err(db_err)?;
    let assets = if let Some(tid) = task_filter {
        state.db.list_assets_by_task(tid).map_err(db_err)?
    } else {
        state
            .db
            .list_assets(&ruoyi_core::query::PageQuery {
                page_num: 1,
                page_size: 500,
                ..Default::default()
            })
            .map_err(db_err)?
            .0
    };
    let mut matches = Vec::new();
    let mut hints_created = 0usize;
    for intel in &intels {
        let hay = format!(
            "{} {} {}",
            intel["cve"].as_str().unwrap_or(""),
            intel["title"].as_str().unwrap_or(""),
            intel["summary"].as_str().unwrap_or("")
        )
        .to_lowercase();
        let keywords: Vec<String> = hay
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_'))
            .filter(|w| w.len() >= 4)
            .map(|w| w.to_string())
            .collect();
        let mut matched = 0i64;
        for a in &assets {
            let af = format!("{} {} {}", a.host, a.service, a.fingerprint).to_lowercase();
            if af.trim().is_empty() {
                continue;
            }
            let hit = keywords.iter().any(|k| af.contains(k));
            if hit {
                matched += 1;
                matches.push(json!({
                    "cve": intel["cve"],
                    "title": intel["title"],
                    "severity": intel["severity"],
                    "assetId": a.asset_id,
                    "taskId": a.task_id,
                    "host": a.host,
                    "fingerprint": a.fingerprint
                }));
                if let Some(tid) = task_filter.or(Some(a.task_id)) {
                    let exists = state
                        .db
                        .query_i64("SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND kind = 'vuln_intel' AND content LIKE ?", &[json!(tid), json!(format!("%{}%", intel["cve"].as_str().unwrap_or("")))])
                        .unwrap_or(0);
                    if exists == 0 {
                        let _ = state.db.insert(
                            "biz_task_hint",
                            &[
                                ("task_id", json!(tid)),
                                ("kind", json!("vuln_intel")),
                                (
                                    "content",
                                    json!(format!(
                                        "资产 {} 指纹命中情报 {}（{}）：{}",
                                        a.host,
                                        intel["cve"].as_str().unwrap_or(""),
                                        intel["severity"].as_str().unwrap_or(""),
                                        intel["title"].as_str().unwrap_or("")
                                    )),
                                ),
                                ("actor", json!("vulnintel")),
                                ("consumed", json!(0)),
                                ("create_time", json!(now_string())),
                            ],
                        );
                        hints_created += 1;
                    }
                }
            }
        }
        if matched > 0 {
            let _ = state.db.execute(
                "UPDATE biz_vuln_intel SET matched_assets = ? WHERE intel_id = ?",
                &[json!(matched), intel["intelId"].clone()],
            );
        }
    }
    json_ok(RuoYi::ok_data(
        json!({ "matched": matches.len(), "matches": matches, "hintsCreated": hints_created }),
    ))
}

/// GET /business/vulnintel/check-version?cve=&version=
pub async fn vulnintel_check_version(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let cve = q.get("cve").cloned().unwrap_or_default();
    let version = q.get("version").cloned().unwrap_or_default();
    if cve.is_empty() || version.is_empty() {
        return Err(ApiError::bad_request("cve 与 version 不能为空"));
    }
    let row = state
        .db
        .query_one("SELECT cve, version_start AS versionStart, version_end AS versionEnd, title FROM biz_vuln_intel WHERE cve ILIKE ? ORDER BY intel_id DESC LIMIT 1", &[json!(cve)])
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("未找到该 CVE 情报"))?;
    let vs = row["versionStart"].as_str().unwrap_or("");
    let ve = row["versionEnd"].as_str().unwrap_or("");
    let in_range = if vs.is_empty() && ve.is_empty() {
        Value::Null
    } else {
        match version_in_range(&version, vs, ve) {
            Some(true) => json!(true),
            Some(false) => json!(false),
            None => json!("unknown"),
        }
    };
    json_ok(RuoYi::ok_data(json!({
        "cve": row["cve"],
        "title": row["title"],
        "version": version,
        "versionStart": vs,
        "versionEnd": ve,
        "versionInRange": in_range,
        "note": if in_range.is_null() { "情报未提供版本区间（保守判定：可能受影响）" } else { "按区间保守判定" }
    })))
}

// ==================== MCP 健康检查 ====================

pub(crate) async fn check_one_mcp(state: &AppState, row: &Value) -> Value {
    let server_id = row["serverId"].as_i64().unwrap_or(0);
    let name = row["name"].as_str().unwrap_or("").to_string();
    let transport = row["transport"].as_str().unwrap_or("stdio").to_string();
    let url = row["url"].as_str().unwrap_or("").to_string();
    let command = row["command"].as_str().unwrap_or("").to_string();
    let now = ruoyi_core::time::now_ts();
    let cooldown_until = row["cooldownUntil"].as_i64().unwrap_or(0);
    if cooldown_until > now {
        return json!({ "serverId": server_id, "name": name, "status": "cooldown", "skipped": true });
    }
    let started = Instant::now();
    let (status, tools_count, err) = if transport == "http" && !url.is_empty() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .build();
        match client {
            Ok(c) => {
                let mut req = c.post(&url).json(
                    &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
                );
                if let Ok(Value::Object(map)) =
                    serde_json::from_str::<Value>(row["headers"].as_str().unwrap_or("{}"))
                {
                    for (k, v) in map {
                        if let Some(s) = v.as_str() {
                            req = req.header(k, s);
                        }
                    }
                }
                match req.send().await {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        match resp.json::<Value>().await {
                            Ok(v) => {
                                let n = v
                                    .pointer("/result/tools")
                                    .and_then(|t| t.as_array())
                                    .map(|a| a.len())
                                    .unwrap_or(0);
                                if code < 400 {
                                    ("ok".to_string(), n as i64, String::new())
                                } else {
                                    ("failed".to_string(), 0, format!("HTTP {code}"))
                                }
                            }
                            Err(e) => ("failed".to_string(), 0, format!("响应解析失败: {e}")),
                        }
                    }
                    Err(e) => ("failed".to_string(), 0, format!("请求失败: {e}")),
                }
            }
            Err(e) => ("failed".to_string(), 0, e.to_string()),
        }
    } else if transport == "stdio" {
        if command.trim().is_empty() {
            ("failed".to_string(), 0, "缺少 command".into())
        } else {
            let exists = if cfg!(windows) {
                std::process::Command::new("where")
                    .arg(&command)
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            } else {
                std::process::Command::new("sh")
                    .arg("-c")
                    .arg(format!("command -v {}", command.replace('\'', "")))
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            };
            if exists {
                ("ok".to_string(), 0, String::new())
            } else {
                (
                    "failed".to_string(),
                    0,
                    format!("stdio 命令不可用: {command}"),
                )
            }
        }
    } else {
        ("failed".to_string(), 0, "缺少 url/command".into())
    };
    let latency = started.elapsed().as_millis() as i64;
    let now_str = now_string();
    if status == "ok" {
        let _ = state.db.execute(
            "UPDATE biz_mcp_server SET status = 'ok', last_check = ?, last_ok = ?, last_error = '', last_latency_ms = ?, tool_count = ?, cooldown_until = 0, update_time = ? WHERE server_id = ?",
            &[json!(now_str), json!(now_str), json!(latency), json!(tools_count), json!(now_str), json!(server_id)],
        );
    } else {
        let _ = state.db.execute(
            "UPDATE biz_mcp_server SET status = 'failed', last_check = ?, last_error = ?, last_latency_ms = ?, tool_count = 0, cooldown_until = ?, update_time = ? WHERE server_id = ?",
            &[json!(now_str), json!(crate::context::truncate_bytes(&err, 300)), json!(latency), json!(now + 600), json!(now_str), json!(server_id)],
        );
    }
    json!({ "serverId": server_id, "name": name, "status": status, "toolCount": tools_count, "latencyMs": latency, "error": err })
}

/// 刷新单个 MCP 服务工具清单与健康状态（供 /business/mcp/{id}/refresh 复用）。
pub async fn mcp_check_one_public(state: &AppState, server_id: i64) -> Result<Value, ApiError> {
    let Some(row) = state
        .db
        .query_one("SELECT server_id AS serverId, name, transport, command, url, headers, cooldown_until AS cooldownUntil FROM biz_mcp_server WHERE server_id = ?", &[json!(server_id)])
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("MCP 服务不存在"));
    };
    Ok(check_one_mcp(state, &row).await)
}

/// 启动时对所有启用的 MCP 服务做一次健康检查（失败进入 10 分钟冷却）。
pub async fn mcp_health_check_all_inner(state: &AppState) -> Value {
    let rows = state
        .db
        .query_json("SELECT server_id AS serverId, name, transport, command, url, headers, cooldown_until AS cooldownUntil FROM biz_mcp_server WHERE enabled = 1 ORDER BY server_id", &[])
        .unwrap_or_default();
    let mut results = Vec::new();
    for row in &rows {
        results.push(check_one_mcp(state, row).await);
    }
    json!({ "checked": results.len(), "results": results })
}

/// POST /business/mcp/health/check — 手动触发全量健康检查
pub async fn mcp_health_check(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let v = mcp_health_check_all_inner(&state).await;
    json_ok(RuoYi::ok_data(v))
}

/// 后台启动 MCP 健康检查循环（首次延迟 200ms，之后每 10 分钟一次）。
pub fn spawn_mcp_health_loop(state: AppState) {
    if state
        .mcp_health_started
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        state
            .mcp_health_started
            .store(false, std::sync::atomic::Ordering::SeqCst);
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let _ = mcp_health_check_all_inner(&state).await;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
            let _ = mcp_health_check_all_inner(&state).await;
        }
    });
}

/// POST /business/conversation/{conversation_id}/pin — 会话置顶/取消置顶
pub async fn conversation_pin(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(conversation_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let pinned = body.get("pinned").and_then(|v| v.as_bool()).unwrap_or(true);
    state
        .db
        .execute(
            "UPDATE biz_conversation SET pinned = ?, update_time = ? WHERE conversation_id = ?",
            &[
                json!(if pinned { 1 } else { 0 }),
                json!(now_string()),
                json!(conversation_id),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        if pinned {
            "会话已置顶"
        } else {
            "已取消置顶"
        },
        json!({ "conversationId": conversation_id, "pinned": pinned }),
    ))
}

// ==================== WebShell 台账 ====================

/// GET /business/webshell/list
pub async fn webshell_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT webshell_id AS webshellId, task_id AS taskId, name, url, kind, note, status, create_by AS createBy, create_time AS createTime, update_time AS updateTime FROM biz_webshell ORDER BY webshell_id DESC LIMIT 200", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// POST /business/webshell
pub async fn webshell_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = body_str(&body, "name");
    let url = body_str(&body, "url");
    if name.is_empty() || url.is_empty() {
        return Err(ApiError::bad_request("name 与 url 不能为空"));
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() { "unknown".into() } else { k }
    };
    let id = state
        .db
        .insert(
            "biz_webshell",
            &[
                ("task_id", json!(body_i64(&body, "taskId"))),
                ("name", json!(name)),
                ("url", json!(url)),
                ("kind", json!(kind)),
                ("note", json!(body_str(&body, "note"))),
                ("status", json!("active")),
                ("create_by", json!(user.user_name)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "已登记到 WebShell 台账",
        json!({ "webshellId": id }),
    ))
}

/// PUT /business/webshell
pub async fn webshell_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let id = body_i64(&body, "webshellId");
    state
        .db
        .update(
            "biz_webshell",
            "webshell_id",
            id,
            &[
                ("name", json!(body_str(&body, "name"))),
                ("url", json!(body_str(&body, "url"))),
                ("kind", json!(body_str(&body, "kind"))),
                ("note", json!(body_str(&body, "note"))),
                (
                    "status",
                    json!(if body_str(&body, "status").is_empty() {
                        "active".into()
                    } else {
                        body_str(&body, "status")
                    }),
                ),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

/// DELETE /business/webshell/{ids}
pub async fn webshell_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids(
            "biz_webshell",
            "webshell_id",
            &ruoyi_store::db::parse_ids(&ids),
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// POST /business/webshell/{webshell_id}/audit — 记录台账审计（仅登记，不自动执行）
pub async fn webshell_audit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(webshell_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let note = body_str(&body, "note");
    let row = state
        .db
        .query_one("SELECT webshell_id AS id, task_id AS taskId, url, note FROM biz_webshell WHERE webshell_id = ?", &[json!(webshell_id)])
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("台账记录不存在"))?;
    let merged = format!(
        "{} | 审计（{}）：{}",
        row["note"].as_str().unwrap_or(""),
        user.user_name,
        note
    );
    state
        .db
        .update(
            "biz_webshell",
            "webshell_id",
            webshell_id,
            &[
                ("note", json!(crate::context::truncate_bytes(&merged, 1000))),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    let task_id = row["taskId"].as_i64().unwrap_or(0);
    let _ = state.db.insert(
        "biz_webshell_audit",
        &[
            ("webshell_id", json!(webshell_id)),
            ("action", json!("audit")),
            ("detail", json!(crate::context::truncate_bytes(&note, 1000))),
            ("actor", json!(user.user_name)),
            ("create_time", json!(now_string())),
        ],
    );
    if task_id > 0 {
        record_activity(
            &state,
            task_id,
            "webshell_audit",
            &user.user_name,
            &format!(
                "WebShell 台账审计：{}（{}）",
                row["url"].as_str().unwrap_or(""),
                crate::context::truncate_bytes(&note, 80)
            ),
            json!({ "webshellId": webshell_id }),
        );
    }
    json_ok(RuoYi::ok_msg("审计记录已追加"))
}

// ==================== 报告版本 / 一漏洞一 docx 批量导出 ====================

/// GET /business/report/{report_id}/versions
pub async fn report_versions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(report_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:report:list")?;
    let rows = state
        .db
        .query_json("SELECT version_id AS versionId, report_id AS reportId, task_id AS taskId, version, title, risk_level AS riskLevel, finding_count AS findingCount, create_by AS createBy, create_time AS createTime FROM biz_report_version WHERE report_id = ? ORDER BY version DESC", &[json!(report_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// GET /business/report/{report_id}/docx-zip — 一漏洞一 docx 批量导出 zip
pub async fn report_docx_zip(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(report_id): Path<i64>,
) -> Result<Response, ApiError> {
    require(&user, "business:report:export")?;
    let Some(r) = state.db.get_report(report_id).map_err(db_err)? else {
        return Err(ApiError::not_found("报告不存在"));
    };
    crate::audit::record(
        &state,
        &user.user_name,
        "report_docx_zip_export",
        &report_id.to_string(),
        json!({ "taskId": r.task_id, "title": r.title }),
    );
    let task = state
        .db
        .get_task(r.task_id)
        .map_err(db_err)?
        .unwrap_or_default();
    let findings = state.db.list_findings_by_task(r.task_id).map_err(db_err)?;
    let evidences = state
        .db
        .list_evidences(Some(r.task_id), None)
        .map_err(db_err)?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    files.push((
        format!("ruoyi-report-{report_id}.docx"),
        ruoyi_domain::markdown_to_docx(&r.title, &r.content),
    ));
    for f in &findings {
        let md = render_finding_detail_cn(f, &evidences);
        let name = format!(
            "findings/F{}-{}.docx",
            f.finding_id,
            safe_filename(&f.title)
        );
        files.push((
            name,
            ruoyi_domain::markdown_to_docx(&format!("{} — {}", task.task_name, f.title), &md),
        ));
    }
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let bytes = ruoyi_domain::build_stored_zip(&refs);
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/zip".to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"ruoyi-report-{report_id}-docx.zip\""),
            ),
        ],
        bytes,
    )
        .into_response())
}

fn safe_filename(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        .take(24)
        .collect();
    if cleaned.is_empty() {
        "finding".into()
    } else {
        cleaned
    }
}

/// GET /business/report/{report_id}/versions/diff?from=1&to=2（to=current 或省略表示当前报告）
pub async fn report_version_diff(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(report_id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:report:list")?;
    let from_v = q
        .get("from")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let to_raw = q.get("to").cloned().unwrap_or_else(|| "current".into());
    let fetch_version = |v: i64| -> Result<String, ApiError> {
        state
            .db
            .query_one(
                "SELECT content FROM biz_report_version WHERE report_id = ? AND version = ?",
                &[json!(report_id), json!(v)],
            )
            .map_err(db_err)?
            .and_then(|r| r["content"].as_str().map(|s| s.to_string()))
            .ok_or_else(|| ApiError::not_found(format!("版本 v{v} 不存在")))
    };
    let from_text = fetch_version(from_v)?;
    let (to_v, to_text) = if to_raw == "current" || to_raw.is_empty() {
        let cur = state
            .db
            .get_report(report_id)
            .map_err(db_err)?
            .ok_or_else(|| ApiError::not_found("报告不存在"))?;
        (0i64, cur.content)
    } else {
        let v = to_raw
            .parse::<i64>()
            .map_err(|_| ApiError::bad_request("to 必须为版本号或 current"))?;
        (v, fetch_version(v)?)
    };
    let a: Vec<&str> = from_text.lines().collect();
    let b: Vec<&str> = to_text.lines().collect();
    let (n, m) = (a.len(), b.len());
    // 行级 LCS diff（报告通常数百行，O(n*m) 足够）
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0usize, 0usize);
    let mut lines: Vec<Value> = Vec::new();
    let (mut added, mut removed, mut same) = (0i64, 0i64, 0i64);
    while i < n && j < m {
        if a[i] == b[j] {
            lines.push(json!({ "op": " ", "text": a[i] }));
            same += 1;
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            lines.push(json!({ "op": "-", "text": a[i] }));
            removed += 1;
            i += 1;
        } else {
            lines.push(json!({ "op": "+", "text": b[j] }));
            added += 1;
            j += 1;
        }
    }
    while i < n {
        lines.push(json!({ "op": "-", "text": a[i] }));
        removed += 1;
        i += 1;
    }
    while j < m {
        lines.push(json!({ "op": "+", "text": b[j] }));
        added += 1;
        j += 1;
    }
    json_ok(RuoYi::ok_data(json!({
        "reportId": report_id,
        "from": from_v,
        "to": if to_v == 0 { "current".to_string() } else { to_v.to_string() },
        "stats": { "added": added, "removed": removed, "unchanged": same },
        "lines": lines
    })))
}
