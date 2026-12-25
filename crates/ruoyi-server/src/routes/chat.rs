//! P0 WebUI 对话工作台与全局辅助接口：会话列表/置顶/归档/批量删除、消息详情、附件上传与读取、
//! @提及候选、流式对话（SSE delta，可停止）、全局搜索、侧边栏状态、活跃任务与统计。

use crate::auth::{CurrentUser, require};
use crate::engine::record_activity;
use crate::llm::has_real_llm;
use crate::routes::business::record_babel_message;
use crate::state::AppState;
use crate::util::{ApiResp, body_str, db_err, json_ok};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use bytes::Bytes;
use futures_util::stream;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_domain::ConversationMessage;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

// ==================== 会话列表 / 编辑 / 批量删除 ====================

pub async fn conversations_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = Vec::new();
    if let Some(tid) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND c.task_id = ?");
        params.push(json!(tid));
    }
    if let Some(a) = q.get("agent") {
        if !a.trim().is_empty() {
            where_sql.push_str(" AND c.agent_key = ?");
            params.push(json!(a.trim()));
        }
    }
    if let Some(p) = q.get("pinned") {
        if p == "1" || p.eq_ignore_ascii_case("true") {
            where_sql.push_str(" AND c.pinned <> 0");
        }
    }
    if let Some(k) = q.get("keyword") {
        if !k.trim().is_empty() {
            where_sql.push_str(" AND (c.title ILIKE ? OR EXISTS (SELECT 1 FROM biz_conversation_message m WHERE m.conversation_id = c.conversation_id AND m.content ILIKE ?))");
            params.push(json!(format!("%{}%", k.trim())));
            params.push(json!(format!("%{}%", k.trim())));
        }
    }
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 300);
    let sql = format!(
        "SELECT c.conversation_id AS conversationId, c.task_id AS taskId, t.task_name AS taskName, c.title, (c.pinned <> 0) AS pinned, c.agent_key AS agentKey, c.create_by AS createBy, c.create_time AS createTime, c.update_time AS updateTime, \
         (SELECT COUNT(*) FROM biz_conversation_message m WHERE m.conversation_id = c.conversation_id)::BIGINT AS messageCount, \
         (SELECT m.content FROM biz_conversation_message m WHERE m.conversation_id = c.conversation_id ORDER BY m.message_id DESC LIMIT 1) AS lastMessage, \
         (SELECT m.create_time FROM biz_conversation_message m WHERE m.conversation_id = c.conversation_id ORDER BY m.message_id DESC LIMIT 1) AS lastTime \
         FROM biz_conversation c LEFT JOIN biz_task t ON t.task_id = c.task_id WHERE {where_sql} ORDER BY c.pinned DESC, c.conversation_id DESC LIMIT ?"
    );
    params.push(json!(limit));
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn conversation_patch(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(conversation_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let Some(_c) = state.db.get_conversation(conversation_id).map_err(db_err)? else {
        return Err(ApiError::not_found("会话不存在"));
    };
    if let Some(title) = body.get("title").and_then(|v| v.as_str()) {
        state
            .db
            .update_conversation_title(conversation_id, title)
            .map_err(db_err)?;
    }
    if let Some(pinned) = body.get("pinned").and_then(|v| v.as_bool()) {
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
    }
    if let Some(agent) = body.get("agentKey").and_then(|v| v.as_str()) {
        state
            .db
            .execute("UPDATE biz_conversation SET agent_key = ?, update_time = ? WHERE conversation_id = ?", &[json!(agent), json!(now_string()), json!(conversation_id)])
            .map_err(db_err)?;
    }
    if let Some(archived) = body.get("archived").and_then(|v| v.as_bool()) {
        state
            .db
            .execute("UPDATE biz_conversation SET archived = ?, update_time = ? WHERE conversation_id = ?", &[json!(if archived { 1 } else { 0 }), json!(now_string()), json!(conversation_id)])
            .map_err(db_err)?;
    }
    json_ok(RuoYi::ok_msg("会话已更新"))
}

pub async fn conversations_batch_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let ids: Vec<i64> = body
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
        .unwrap_or_default();
    if ids.is_empty() {
        return Err(ApiError::bad_request("ids 不能为空"));
    }
    state.db.delete_conversations(&ids).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        &format!("已删除 {} 个会话", ids.len()),
        json!({ "deleted": ids.len() }),
    ))
}

pub async fn conversation_messages_detail(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(conversation_id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let Some(conv) = state.db.get_conversation(conversation_id).map_err(db_err)? else {
        return Err(ApiError::not_found("会话不存在"));
    };
    let after = q
        .get("after")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(200)
        .clamp(1, 500);
    let rows = state
        .db
        .query_json(
            "SELECT message_id AS messageId, conversation_id AS conversationId, sender, receiver, channel, tier, envelope, content, create_time AS createTime FROM biz_conversation_message WHERE conversation_id = ? AND message_id > ? ORDER BY message_id ASC LIMIT ?",
            &[json!(conversation_id), json!(after), json!(limit)],
        )
        .map_err(db_err)?;
    let task = conv
        .task_id
        .and_then(|tid| state.db.get_task(tid).ok().flatten());
    let pinned = state
        .db
        .query_one("SELECT (pinned <> 0) AS pinned, agent_key AS agentKey FROM biz_conversation WHERE conversation_id = ?", &[json!(conversation_id)])
        .ok()
        .flatten()
        .unwrap_or_else(|| json!({}));
    let mut conv_json = serde_json::to_value(&conv).unwrap_or(json!({}));
    if let Some(obj) = conv_json.as_object_mut() {
        obj.insert("pinned".into(), pinned["pinned"].clone());
        obj.insert("agentKey".into(), pinned["agentKey"].clone());
    }
    json_ok(RuoYi::ok_data(json!({
        "conversation": conv_json,
        "task": task.map(|t| json!({ "taskId": t.task_id, "taskName": t.task_name, "status": t.status, "mode": t.mode, "target": t.target, "goal": t.goal })),
        "messages": rows
    })))
}

// ==================== 对话附件上传 / 读取 ====================

pub async fn conversation_upload(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(conversation_id): Path<i64>,
    headers: HeaderMap,
    body: bytes::Bytes,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(conv) = state.db.get_conversation(conversation_id).map_err(db_err)? else {
        return Err(ApiError::not_found("会话不存在"));
    };
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parts = crate::routes::common::parse_multipart(&ct, &body)?;
    let part = parts
        .iter()
        .find(|p| p.filename.is_some())
        .ok_or_else(|| ApiError::bad_request("缺少文件字段 file"))?;
    let filename = part.filename.clone().unwrap_or_else(|| "upload.bin".into());
    if part.data.len() > 20 * 1024 * 1024 {
        return Err(ApiError::bad_request("附件超过 20MB 限制"));
    }
    let ext = std::path::Path::new(&filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            e.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(8)
                .collect::<String>()
        })
        .unwrap_or_default();
    let stored = if ext.is_empty() {
        uuid::Uuid::new_v4().simple().to_string()
    } else {
        format!("{}.{}", uuid::Uuid::new_v4().simple(), ext)
    };
    let dir = state.config.data_dir.join("chat-uploads");
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::error(format!("创建上传目录失败: {e}")))?;
    std::fs::write(dir.join(&stored), &part.data)
        .map_err(|e| ApiError::error(format!("写入附件失败: {e}")))?;
    let sha = sha256_hex(&part.data);
    let content_type = mime_guess::from_path(&filename)
        .first_or_octet_stream()
        .to_string();
    match crate::storage::put(&format!("chat-uploads/{stored}"), &part.data, &content_type).await {
        Ok(true) => state.logs.push(
            "info",
            "storage",
            &format!("聊天附件已上传对象存储：chat-uploads/{stored}"),
        ),
        Ok(false) => {}
        Err(e) => state.logs.push(
            "warn",
            "storage",
            &format!("聊天附件上传对象存储失败（保留本地副本）：{e}"),
        ),
    }
    let task_id = conv.task_id.unwrap_or(0);
    let _ = state.db.insert(
        "biz_artifact",
        &[
            ("task_id", json!(task_id)),
            ("finding_id", Value::Null),
            ("filename", json!(filename)),
            ("stored_path", json!(format!("chat-uploads/{stored}"))),
            ("content_type", json!(content_type)),
            ("size", json!(part.data.len() as i64)),
            ("sha256", json!(sha)),
            ("kind", json!("chat")),
            ("create_by", json!(user.user_name)),
            ("create_time", json!(now_string())),
        ],
    );
    let url = format!("/business/chat-uploads/{stored}");
    json_ok(RuoYi::ok_msg_data(
        "上传成功",
        json!({ "url": url, "name": filename, "size": part.data.len(), "contentType": content_type, "sha256": sha }),
    ))
}

pub async fn chat_upload_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require(&user, "business:task:query")?;
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(ApiError::bad_request("非法文件名"));
    }
    let mut data_opt: Option<Vec<u8>> = None;
    if crate::storage::from_env().is_some() {
        if let Ok(v) = crate::storage::get(&format!("chat-uploads/{name}")).await {
            data_opt = v;
        }
    }
    let data = match data_opt {
        Some(b) => b,
        None => {
            let path = state.config.data_dir.join("chat-uploads").join(&name);
            std::fs::read(&path).map_err(|_| ApiError::not_found("附件不存在"))?
        }
    };
    let ct = mime_guess::from_path(&name)
        .first_or_octet_stream()
        .to_string();
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, ct),
            (CONTENT_DISPOSITION, format!("inline; filename=\"{name}\"")),
        ],
        data,
    )
        .into_response())
}

// ==================== 对话提及候选 ====================

pub async fn chat_mentions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let agents = state.db.list_agents().map_err(db_err)?;
    let agent_list: Vec<Value> = agents
        .into_iter()
        .filter(|a| a.enabled)
        .map(|a| json!({ "key": a.agent_key, "name": a.agent_name, "role": a.role, "description": a.description }))
        .collect();
    let skills = state
        .db
        .query_json(
            "SELECT name, category, description FROM biz_skill WHERE enabled = 1 ORDER BY name",
            &[],
        )
        .unwrap_or_default();
    let skills: Vec<Value> = skills.into_iter().map(|s| json!({ "name": s["name"], "category": s["category"], "description": s["description"] })).collect();
    let tools: Vec<Value> = crate::agent_tools::domain_tool_specs()
        .iter()
        .map(|t| json!({ "name": t.pointer("/function/name").and_then(|v| v.as_str()).unwrap_or(""), "description": crate::context::truncate_bytes(t.pointer("/function/description").and_then(|v| v.as_str()).unwrap_or(""), 100) }))
        .collect();
    json_ok(RuoYi::ok_data(json!({
        "agents": agent_list,
        "skills": skills,
        "tools": tools,
        "special": [{ "key": "all", "name": "全员", "role": "broadcast" }]
    })))
}

// ==================== 流式对话（SSE）与停止 ====================

fn sse_event(event: &str, data: &Value) -> Bytes {
    Bytes::from(format!(
        "event: {event}\ndata: {}\n\n",
        crate::redact::sanitize_text(&data.to_string())
    ))
}

fn deterministic_reply(state: &AppState, task: &ruoyi_domain::Task, message: &str) -> String {
    let index = crate::context::build_index(state, task.task_id);
    let goals = state.db.list_goals(task.task_id).unwrap_or_default();
    let findings = state
        .db
        .list_findings_by_task(task.task_id)
        .unwrap_or_default();
    let assets = state
        .db
        .list_assets_by_task(task.task_id)
        .unwrap_or_default();
    let intents = state
        .db
        .list_intents(task.task_id, None)
        .unwrap_or_default();
    let done = intents.iter().filter(|i| i.state == "done").count();
    let met = goals.iter().filter(|g| g.goal_met).count();
    format!(
        "已收到指令「{}」。\n\n当前任务：{}（目标：{}）。\n资产 {} 个、确认漏洞 {} 个、意图 {}/{} 完成、验收目标 {}/{} 达成。\n\n{}\n\n该指令已作为纠偏提示注入引擎，下一轮规划将优先处理；如需立即推进可在任务工作台点击「启动引擎」或「原地重启」。",
        crate::context::truncate_bytes(message, 80),
        task.task_name,
        task.goal,
        assets.len(),
        findings.len(),
        done,
        intents.len(),
        met,
        goals.len(),
        index
    )
}

/// POST /business/task/{task_id}/chat/stream — SSE 流式对话（fetch 读取 text/event-stream）
pub async fn task_chat_stream(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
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
    // 复用或创建会话
    let conv_id = if let Some(cid) = body.get("conversationId").and_then(|v| v.as_i64()) {
        cid
    } else if let Some(row) = state
        .db
        .query_one("SELECT conversation_id AS id FROM biz_conversation WHERE task_id = ? ORDER BY pinned DESC, conversation_id DESC LIMIT 1", &[json!(task_id)])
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
                    ("agent_key", json!("mainagent")),
                    ("create_by", json!(user.user_name)),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?
    };
    // 用户消息（人类侧；优先 BabelTele 封缄）
    let user_msg_id = match state.bus.send_agent(&user.user_name, "mainagent", &message, Some(tier)) {
        Ok(rec) => {
            let id = state
                .db
                .create_conversation_message(&ConversationMessage {
                    conversation_id: conv_id,
                    sender: rec.from.clone(),
                    receiver: rec.to.clone(),
                    channel: rec.channel.clone(),
                    tier: rec.tier.clone(),
                    envelope: rec.envelope.to_value(),
                    content: rec.opened.as_ref().map(|o| o.text.clone()).unwrap_or_else(|| message.clone()),
                    create_time: rec.created_at.clone(),
                    ..Default::default()
                })
                .map_err(db_err)?;
            let _ = record_babel_message(&state, task_id, &rec);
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

    let cancel = Arc::new(AtomicBool::new(false));
    state.chat_jobs.lock().insert(task_id, cancel.clone());
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(128);
    let st = state.clone();
    let actor = user.user_name.clone();
    tokio::spawn(async move {
        let _ = tx.send(Ok(sse_event("meta", &json!({ "conversationId": conv_id, "userMessageId": user_msg_id, "hintId": hint_id, "mentions": mentions })))).await;
        // 生成回复（LLM 或确定性）
        let reply = if task.mode == "llm" && has_real_llm(&st) {
            let index = crate::context::build_index(&st, task_id);
            let mut vars = std::collections::HashMap::new();
            vars.insert("task_name".to_string(), task.task_name.clone());
            vars.insert("task_goal".to_string(), task.goal.clone());
            vars.insert("task_target".to_string(), task.target.clone());
            vars.insert("date".to_string(), ruoyi_core::time::today_string());
            crate::hostenv::warm_cache(&st).await;
            let sys_prompt = format!(
                "{}\n{}",
                crate::routes::p1::agent_prompt_for(&st, "mainagent", &vars),
                crate::routes::p1::agent_tool_note_for_mode(&st, "mainagent", false)
            );
            let allowed = crate::engine::mainagent_allowed_tools(&st, false);
            let tools = crate::agent_tools::specs_for_tool_names(&st, &allowed);
            let system = format!(
                "{sys_prompt}\n你是 ruoyi 主智能体（MainAgent）。可调用只读查询工具与任务编排工具（add_intent/steer_work/add_hint/add_task_hint/set_goals/send_agent_message）辅助回答与纠偏；不能发包、不能执行 bash、不能直接写回资产/事实/漏洞。用简洁中文回答运营者，结合任务图谱索引说明当前进展、未达成目标与下一步建议。"
            );
            let user_prompt = format!(
                "任务目标：{}\n{}\n运营者消息：{}\n请回复。",
                task.goal, index, message
            );
            let tag = format!(
                "mainagent-chat-{}-{}",
                conv_id,
                ruoyi_core::time::now_millis()
            );
            match crate::engine::run_agent_tool_loop(
                &st,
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
                Ok(_) => format!(
                    "（LLM 未返回内容，已降级为确定性摘要）\n\n{}",
                    deterministic_reply(&st, &task, &message)
                ),
                Err(e) => format!(
                    "（LLM 暂不可用，已降级为确定性摘要：{}）\n\n{}",
                    e,
                    deterministic_reply(&st, &task, &message)
                ),
            }
        } else {
            deterministic_reply(&st, &task, &message)
        };
        let mut full = String::new();
        let chars: Vec<char> = reply.chars().collect();
        let mut idx = 0usize;
        let mut stopped = false;
        while idx < chars.len() {
            if cancel.load(Ordering::SeqCst) {
                stopped = true;
                break;
            }
            let end = (idx + 6).min(chars.len());
            let piece: String = chars[idx..end].iter().collect();
            idx = end;
            full.push_str(&piece);
            if tx
                .send(Ok(sse_event("delta", &json!({ "content": piece }))))
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if stopped {
            full.push_str("\n（已停止生成）");
            let _ = tx
                .send(Ok(sse_event(
                    "delta",
                    &json!({ "content": "\n（已停止生成）" }),
                )))
                .await;
        }
        // 落库回复（人类侧自然语言）
        let reply_msg_id = st
            .db
            .create_conversation_message(&ConversationMessage {
                conversation_id: conv_id,
                sender: "mainagent".into(),
                receiver: actor.clone(),
                channel: "chat".into(),
                tier: tier.as_str().into(),
                envelope: json!({ "schema": "human-chat/1.0", "note": "主智能体面向人类运营者的回复（自然语言）", "stopped": stopped }),
                content: full.clone(),
                create_time: now_string(),
                ..Default::default()
            })
            .unwrap_or(0);
        let _ = st.db.execute(
            "UPDATE biz_conversation SET update_time = ? WHERE conversation_id = ?",
            &[json!(now_string()), json!(conv_id)],
        );
        record_activity(
            &st,
            task_id,
            "mainagent_reply",
            "mainagent",
            &format!(
                "主智能体回复（{} 字{}）",
                full.chars().count(),
                if stopped { "，已停止" } else { "" }
            ),
            json!({ "conversationId": conv_id, "messageId": reply_msg_id }),
        );
        let _ = tx.send(Ok(sse_event("done", &json!({ "conversationId": conv_id, "replyMessageId": reply_msg_id, "reply": full, "stopped": stopped, "hintId": hint_id })))).await;
        st.chat_jobs.lock().remove(&task_id);
    });
    let body_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(CACHE_CONTROL, "no-cache")
        .header("X-Accel-Buffering", "no")
        .body(Body::from_stream(body_stream))
        .map_err(|e| ApiError::error(e.to_string()))?)
}

/// POST /business/task/{task_id}/chat/stop — 停止流式生成
pub async fn task_chat_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let stopped = if let Some(flag) = state.chat_jobs.lock().get(&task_id).cloned() {
        flag.store(true, Ordering::SeqCst);
        true
    } else {
        false
    };
    record_activity(
        &state,
        task_id,
        "chat_stop",
        &user.user_name,
        if stopped {
            "运营者停止主智能体生成"
        } else {
            "当前无进行中的主智能体生成"
        },
        json!({ "stopped": stopped }),
    );
    json_ok(RuoYi::ok_msg_data(
        if stopped {
            "已发送停止信号"
        } else {
            "当前没有进行中的生成"
        },
        json!({ "stopped": stopped }),
    ))
}

// ==================== 全局搜索 / 侧边栏 / 活跃任务 / 统计 ====================

pub async fn global_search(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let kw = q.get("q").cloned().unwrap_or_default();
    let kw = kw.trim();
    if kw.is_empty() {
        return json_ok(RuoYi::ok_data(
            json!({ "q": "", "tasks": [], "findings": [], "assets": [], "conversations": [], "reports": [] }),
        ));
    }
    let like = format!("%{kw}%");
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(5)
        .clamp(1, 20);
    let tasks = state
        .db
        .query_json(
            "SELECT task_id AS id, task_name AS title, status AS subtitle, target AS extra FROM biz_task WHERE task_name ILIKE ? OR goal ILIKE ? OR target ILIKE ? ORDER BY task_id DESC LIMIT ?",
            &[json!(like), json!(like), json!(like), json!(limit)],
        )
        .unwrap_or_default();
    let findings = state
        .db
        .query_json(
            "SELECT finding_id AS id, title, severity AS subtitle, task_id AS extra FROM biz_finding WHERE title ILIKE ? OR summary ILIKE ? OR detail ILIKE ? ORDER BY finding_id DESC LIMIT ?",
            &[json!(like), json!(like), json!(like), json!(limit)],
        )
        .unwrap_or_default();
    let assets = state
        .db
        .query_json(
            "SELECT asset_id AS id, host AS title, protocol AS subtitle, task_id AS extra FROM biz_asset WHERE host ILIKE ? OR ip ILIKE ? OR service ILIKE ? OR fingerprint ILIKE ? ORDER BY asset_id DESC LIMIT ?",
            &[json!(like), json!(like), json!(like), json!(like), json!(limit)],
        )
        .unwrap_or_default();
    let conversations = state
        .db
        .query_json(
            "SELECT conversation_id AS id, title, task_id AS subtitle, update_time AS extra FROM biz_conversation WHERE title ILIKE ? ORDER BY conversation_id DESC LIMIT ?",
            &[json!(like), json!(limit)],
        )
        .unwrap_or_default();
    let reports = state
        .db
        .query_json(
            "SELECT report_id AS id, title, risk_level AS subtitle, task_id AS extra FROM biz_report WHERE title ILIKE ? OR content ILIKE ? ORDER BY report_id DESC LIMIT ?",
            &[json!(like), json!(like), json!(limit)],
        )
        .unwrap_or_default();
    json_ok(RuoYi::ok_data(json!({
        "q": kw,
        "tasks": tasks,
        "findings": findings,
        "assets": assets,
        "conversations": conversations,
        "reports": reports
    })))
}

pub async fn sidebar_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let tasks_total = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_task WHERE archived = 0", &[])
        .unwrap_or(0);
    let tasks_running = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_task WHERE status IN ('running','paused')",
            &[],
        )
        .unwrap_or(0);
    let findings_total = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_finding", &[])
        .unwrap_or(0);
    let findings_high = state.db.query_i64("SELECT COUNT(*) FROM biz_finding WHERE severity IN ('critical','high') AND status <> 'false_positive'", &[]).unwrap_or(0);
    let assets_total = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_asset", &[])
        .unwrap_or(0);
    let approvals_pending = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_intercept_pending WHERE state = 'pending'",
            &[],
        )
        .unwrap_or(0);
    let reports_total = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_report", &[])
        .unwrap_or(0);
    let conversations_total = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_conversation", &[])
        .unwrap_or(0);
    let engine_running = state.engine.running_count();
    json_ok(RuoYi::ok_data(json!({
        "tasksTotal": tasks_total,
        "tasksRunning": tasks_running,
        "engineRunning": engine_running,
        "findingsTotal": findings_total,
        "findingsHigh": findings_high,
        "assetsTotal": assets_total,
        "approvalsPending": approvals_pending,
        "reportsTotal": reports_total,
        "conversationsTotal": conversations_total
    })))
}

pub async fn tasks_active(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT task_id AS taskId, task_name AS taskName, target, goal, status, mode, progress, tokens_used AS tokensUsed, finding_count AS findingCount, engine_rounds AS engineRounds, stop_reason AS stopReason, started_at AS startedAt, update_time AS updateTime FROM biz_task WHERE status IN ('running','paused') ORDER BY task_id DESC LIMIT 100",
            &[],
        )
        .map_err(db_err)?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            let tid = r["taskId"].as_i64().unwrap_or(0);
            if let Some(obj) = r.as_object_mut() {
                let handle = state.engine.get(tid);
                obj.insert("engineRunning".into(), json!(handle.is_some()));
                obj.insert(
                    "paused".into(),
                    json!(
                        handle
                            .as_ref()
                            .map(|h| h.pause.load(Ordering::SeqCst))
                            .unwrap_or(false)
                    ),
                );
                obj.insert(
                    "phase".into(),
                    json!(
                        handle
                            .as_ref()
                            .map(|h| h.phase.lock().clone())
                            .unwrap_or_default()
                    ),
                );
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(out)))
}

pub async fn stats_overview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let q = |sql: &str| state.db.query_i64(sql, &[]).unwrap_or(0);
    let tasks = q("SELECT COUNT(*) FROM biz_task WHERE archived = 0");
    let running = q("SELECT COUNT(*) FROM biz_task WHERE status IN ('running','paused')");
    let completed = q("SELECT COUNT(*) FROM biz_task WHERE status = 'completed'");
    let findings = q("SELECT COUNT(*) FROM biz_finding");
    let assets = q("SELECT COUNT(*) FROM biz_asset");
    let traffic = q("SELECT COUNT(*) FROM biz_traffic");
    let conversations = q("SELECT COUNT(*) FROM biz_conversation");
    let messages = q("SELECT COUNT(*) FROM biz_conversation_message");
    let llm_calls = q("SELECT COUNT(*) FROM biz_llm_call");
    let tokens = q("SELECT COALESCE(SUM(tokens_used),0)::BIGINT FROM biz_task");
    let saved = q("SELECT COALESCE(SUM(saved_tokens),0)::BIGINT FROM biz_task");
    let reports = q("SELECT COUNT(*) FROM biz_report");
    let pending = q("SELECT COUNT(*) FROM biz_intercept_pending WHERE state = 'pending'");
    let by_sev = state.db.query_json("SELECT severity AS name, COUNT(*)::BIGINT AS count FROM biz_finding GROUP BY severity ORDER BY count DESC", &[]).unwrap_or_default();
    let recent_tasks = state
        .db
        .query_json("SELECT task_id AS taskId, task_name AS taskName, status, progress, finding_count AS findingCount, update_time AS updateTime FROM biz_task WHERE archived = 0 ORDER BY update_time DESC LIMIT 8", &[])
        .unwrap_or_default();
    let recent_findings = state
        .db
        .query_json("SELECT finding_id AS findingId, task_id AS taskId, title, severity, evidence_level AS evidenceLevel, create_time AS createTime FROM biz_finding ORDER BY finding_id DESC LIMIT 8", &[])
        .unwrap_or_default();
    let recent_activity = state
        .db
        .query_json("SELECT activity_id AS activityId, task_id AS taskId, seq, kind, actor, message, create_time AS createTime FROM biz_activity ORDER BY activity_id DESC LIMIT 12", &[])
        .unwrap_or_default();
    json_ok(RuoYi::ok_data(json!({
        "tasks": { "total": tasks, "running": running, "completed": completed },
        "findings": findings,
        "findingsBySeverity": by_sev,
        "assets": assets,
        "traffic": traffic,
        "conversations": conversations,
        "messages": messages,
        "llmCalls": llm_calls,
        "tokensUsed": tokens,
        "tokensSaved": saved,
        "reports": reports,
        "pendingApprovals": pending,
        "recentTasks": recent_tasks,
        "recentFindings": recent_findings,
        "recentActivity": recent_activity
    })))
}
