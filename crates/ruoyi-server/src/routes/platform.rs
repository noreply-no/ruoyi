//! 若依风格业务扩展接口（二）：智能体、LLM 通道、会话（BabelTele 消息）、报告、Harness、仪表盘与 Token。

use crate::auth::{CurrentUser, require};
use crate::routes::business::record_babel_message;
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok, mask_key};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_babeltele::compiler::Tier;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_domain::report::generate_report;
use ruoyi_domain::{AgentProfile, Conversation, ConversationMessage, LlmProfile, ReportRecord};
use ruoyi_harness::{
    RUNTIME_PROMPT, TOOL_NAMES, TokenLedger, bash_tool_spec, build_pentest_harness_graph,
    render_runtime_prompt,
};
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;

// ==================== 智能体 ====================
pub async fn agent_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let rows = state.db.list_agents().map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

pub async fn agent_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(agent_key): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:query")?;
    match state.db.get_agent(&agent_key).map_err(db_err)? {
        Some(a) => json_ok(RuoYi::ok_data(a)),
        None => Err(ApiError::not_found("智能体不存在")),
    }
}

pub async fn agent_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:add")?;
    let mut a: AgentProfile = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("智能体参数格式错误: {e}")))?;
    if a.agent_key.trim().is_empty() {
        return Err(ApiError::bad_request("agentKey 不能为空"));
    }
    if a.babel_tier.is_empty() {
        a.babel_tier = "BT-L2".into();
    }
    if a.model.is_empty() {
        a.model = "llm-pool".into();
    }
    let id = state.db.create_agent(&a).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "agentId": id })))
}

pub async fn agent_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let a: AgentProfile = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("智能体参数格式错误: {e}")))?;
    state.db.update_agent(&a).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn agent_prompt(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let key = body_str(&body, "agentKey");
    let prompt = body_str(&body, "prompt");
    if key.is_empty() || prompt.trim().is_empty() {
        return Err(ApiError::bad_request("agentKey 与 prompt 不能为空"));
    }
    state
        .db
        .update_agent_prompt(&key, &prompt)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("提示词已保存"))
}

pub async fn agent_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:remove")?;
    state.db.delete_agents(&parse_ids(&ids)).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== LLM 通道 ====================
pub async fn llm_list(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let rows = state.db.list_llm_profiles().map_err(db_err)?;
    let plain_mode = crate::routes::backup::plain_enabled(&state);
    let mut arr = serde_json::to_value(rows).unwrap_or(json!([]));
    if let Some(list) = arr.as_array_mut() {
        for p in list.iter_mut() {
            if let Some(obj) = p.as_object_mut() {
                if let Some(k) = obj.get("apiKey").and_then(|v| v.as_str()) {
                    let plain = crate::secret::decrypt(&state.config, k);
                    let shown = if plain_mode { plain } else { mask_key(&plain) };
                    obj.insert("apiKey".into(), json!(shown));
                }
            }
        }
    }
    json_ok(RuoYi::ok_data(arr))
}

pub async fn llm_get(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Path(profile_id): Path<i64>,
) -> ApiResp {
    match state.db.get_llm_profile(profile_id).map_err(db_err)? {
        Some(mut p) => {
            let plain = crate::secret::decrypt(&state.config, &p.api_key);
            p.api_key = if crate::routes::backup::plain_enabled(&state) {
                plain
            } else {
                mask_key(&plain)
            };
            json_ok(RuoYi::ok_data(p))
        }
        None => Err(ApiError::not_found("LLM 通道不存在")),
    }
}

pub async fn llm_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let mut p: LlmProfile = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("LLM 通道参数格式错误: {e}")))?;
    if p.profile_name.trim().is_empty() || p.model.trim().is_empty() {
        return Err(ApiError::bad_request("通道名称与模型不能为空"));
    }
    if p.base_url.trim().is_empty() && !state.config.allow_mock_execution {
        return Err(ApiError::bad_request(
            "Base URL 不能为空：平台已停用离线 Mock 通道，请填写真实 OpenAI 兼容接口地址",
        ));
    }
    // Key 末四位提示（不明文），供列表卡片展示
    p.api_key_hint = key_hint(&p.api_key);
    p.api_key = crate::secret::encrypt(&state.config, &p.api_key);
    let id = state.db.create_llm_profile(&p).map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "llm_profile_add",
        &id.to_string(),
        json!({ "profileName": p.profile_name, "model": p.model }),
    );
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "profileId": id })))
}

pub async fn llm_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let mut p: LlmProfile = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("LLM 通道参数格式错误: {e}")))?;
    if p.base_url.trim().is_empty() && !state.config.allow_mock_execution {
        return Err(ApiError::bad_request(
            "Base URL 不能为空：平台已停用离线 Mock 通道，请填写真实 OpenAI 兼容接口地址",
        ));
    }
    // 脱敏占位符回传：保留原 api_key；否则加密新值
    if mask_key_placeholder(&p.api_key) {
        if let Some(old) = state.db.get_llm_profile(p.profile_id).map_err(db_err)? {
            p.api_key = old.api_key;
            if p.api_key_hint.is_empty() {
                p.api_key_hint = old.api_key_hint;
            }
        } else {
            p.api_key = String::new();
        }
    } else {
        p.api_key_hint = key_hint(&p.api_key);
        p.api_key = crate::secret::encrypt(&state.config, &p.api_key);
    }
    state.db.update_llm_profile(&p).map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "llm_profile_edit",
        &p.profile_id.to_string(),
        json!({ "profileName": p.profile_name, "model": p.model }),
    );
    json_ok(RuoYi::ok_msg("修改成功"))
}

/// Key 提示：末四位，绝不返回明文
fn key_hint(key: &str) -> String {
    let k = key.trim();
    if k.len() >= 4 {
        format!("…{}", &k[k.len() - 4..])
    } else {
        String::new()
    }
}

fn mask_key_placeholder(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t.starts_with("******") || t.contains("***")
}

pub async fn llm_set_active(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Path(profile_id): Path<i64>,
) -> ApiResp {
    let Some(profile) = state.db.get_llm_profile(profile_id).map_err(db_err)? else {
        return Err(ApiError::not_found("LLM 通道不存在"));
    };
    if profile.base_url.trim().is_empty() && !state.config.allow_mock_execution {
        return Err(ApiError::bad_request(
            "该通道未配置 Base URL，无法激活：离线 Mock 通道已停用，请先编辑填写真实接口地址",
        ));
    }
    state
        .db
        .set_active_llm_profile(profile_id)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("激活成功"))
}

pub async fn llm_delete(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Path(profile_id): Path<i64>,
) -> ApiResp {
    state.db.delete_llm_profile(profile_id).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 会话（BabelTele 消息） ====================
pub async fn conversation_list(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let rows = state.db.list_conversations().map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

pub async fn conversation_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let c: Conversation = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("会话参数格式错误: {e}")))?;
    let mut c = c;
    if c.title.trim().is_empty() {
        c.title = "新会话".into();
    }
    if c.create_by.is_empty() {
        c.create_by = user.user_name.clone();
    }
    let id = state.db.create_conversation(&c).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "conversationId": id }),
    ))
}

pub async fn conversation_edit(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let id = body_i64(&body, "conversationId");
    let title = body_str(&body, "title");
    if id <= 0 || title.trim().is_empty() {
        return Err(ApiError::bad_request("conversationId 与 title 不能为空"));
    }
    state
        .db
        .update_conversation_title(id, &title)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn conversation_delete(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    state
        .db
        .delete_conversations(&parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn conversation_messages(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Path(conversation_id): Path<i64>,
) -> ApiResp {
    if state
        .db
        .get_conversation(conversation_id)
        .map_err(db_err)?
        .is_none()
    {
        return Err(ApiError::not_found("会话不存在"));
    }
    let rows = state
        .db
        .list_conversation_messages(conversation_id)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

/// 发送一条会话消息：按通道强制封缄（agent -> BabelTele 压缩；report/finding_detail -> 中文自然语言豁免）。
pub async fn conversation_send(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(conversation_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    let Some(conv) = state.db.get_conversation(conversation_id).map_err(db_err)? else {
        return Err(ApiError::not_found("会话不存在"));
    };
    let sender = {
        let s = body_str(&body, "sender");
        if s.is_empty() {
            user.user_name.clone()
        } else {
            s
        }
    };
    let receiver = {
        let r = body_str(&body, "receiver");
        if r.is_empty() { "planner".into() } else { r }
    };
    let channel = {
        let c = body_str(&body, "channel");
        if c.is_empty() { "agent".into() } else { c }
    };
    let content = body_str(&body, "content");
    if content.trim().is_empty() {
        return Err(ApiError::bad_request("消息内容不能为空"));
    }
    let tier = Tier::parse(&body_str(&body, "tier"));
    let tier = tier.or_else(|| Tier::parse(&state.config.babeltele_tier));
    let rec = match channel.as_str() {
        "agent" => state.bus.send_agent(&sender, &receiver, &content, tier),
        "report" => state.bus.send_report(&sender, &receiver, &content),
        "finding_detail" => state.bus.send_finding_detail(&sender, &receiver, &content),
        other => {
            return Err(ApiError::bad_request(format!(
                "不支持的通道: {other}（允许 agent/report/finding_detail）"
            )));
        }
    }
    .map_err(|e| ApiError::bad_request(format!("BabelTele 封缄失败：{e}")))?;

    let opened = rec.opened.clone();
    let decoded = opened.as_ref().map(|o| o.text.clone()).unwrap_or_default();
    let msg_id = state
        .db
        .create_conversation_message(&ConversationMessage {
            conversation_id,
            sender: rec.from.clone(),
            receiver: rec.to.clone(),
            channel: rec.channel.clone(),
            tier: rec.tier.clone(),
            envelope: rec.envelope.to_value(),
            content: decoded.clone(),
            create_time: rec.created_at.clone(),
            ..Default::default()
        })
        .map_err(db_err)?;
    let babel_id = record_babel_message(&state, conv.task_id.unwrap_or(0), &rec)?;
    json_ok(RuoYi::ok_msg_data(
        "发送成功",
        json!({
            "messageId": msg_id,
            "babelMessageId": babel_id,
            "channel": rec.channel,
            "tier": rec.tier,
            "contentEncoding": rec.envelope.metadata().content_encoding,
            "envelope": rec.envelope.to_value(),
            "decoded": decoded,
            "audit": opened.map(|o| o.audit)
        }),
    ))
}

// ==================== 报告 ====================
pub async fn report_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:report:list")?;
    let task_id = q.get("taskId").and_then(|v| v.parse::<i64>().ok());
    let rows = state.db.list_reports(task_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        serde_json::to_value(rows).unwrap_or(json!([])),
    ))
}

pub async fn report_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(report_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:report:query")?;
    match state.db.get_report(report_id).map_err(db_err)? {
        Some(r) => json_ok(RuoYi::ok_data(r)),
        None => Err(ApiError::not_found("报告不存在")),
    }
}

/// 生成中文报告：报告撰写走 BabelTele `report` 中文自然语言豁免通道。
pub async fn report_generate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:report:generate")?;
    let task_id = body_i64(&body, "taskId");
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    let goals = state.db.list_goals(task_id).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let evidences = state
        .db
        .list_evidences(Some(task_id), None)
        .map_err(db_err)?;
    let draft = generate_report(&task, &goals, &findings, &evidences);
    let report_id = state
        .db
        .create_report(&ReportRecord {
            task_id,
            title: draft.title.clone(),
            content: draft.content.clone(),
            status: "published".into(),
            finding_count: draft.finding_count as i64,
            risk_level: draft.risk_level.clone(),
            create_by: "reporter".into(),
            ..Default::default()
        })
        .map_err(db_err)?;
    // 记录报告版本
    let ver = state
        .db
        .query_i64(
            "SELECT COALESCE(MAX(version),0) FROM biz_report_version WHERE report_id = ?",
            &[json!(report_id)],
        )
        .unwrap_or(0)
        + 1;
    let _ = state.db.execute(
        "UPDATE biz_report SET version = ?, updated_time = ? WHERE report_id = ?",
        &[
            json!(ver),
            json!(ruoyi_core::time::now_string()),
            json!(report_id),
        ],
    );
    let _ = state.db.insert(
        "biz_report_version",
        &[
            ("report_id", json!(report_id)),
            ("task_id", json!(task_id)),
            ("version", json!(ver)),
            ("title", json!(draft.title)),
            ("content", json!(draft.content)),
            ("risk_level", json!(draft.risk_level)),
            ("finding_count", json!(draft.finding_count as i64)),
            ("create_by", json!(user.user_name)),
            ("create_time", json!(ruoyi_core::time::now_string())),
        ],
    );
    let rec = state
        .bus
        .send_report("reporter", "user", &draft.content)
        .map_err(|e| ApiError::error(format!("报告中文豁免通道校验失败：{e}")))?;
    let babel_id = record_babel_message(&state, task_id, &rec)?;
    json_ok(RuoYi::ok_msg_data(
        "报告生成成功",
        json!({
            "reportId": report_id,
            "title": draft.title,
            "riskLevel": draft.risk_level,
            "findingCount": draft.finding_count,
            "stats": draft.stats,
            "babelMessageId": babel_id,
            "channel": "report",
            "tier": rec.tier,
            "exempt": "report",
            "content": draft.content
        }),
    ))
}

pub async fn report_publish(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:report:edit")?;
    let report_id = body_i64(&body, "reportId");
    let status = body_str(&body, "status");
    let status = if status.is_empty() {
        "published".to_string()
    } else {
        status
    };
    if !matches!(status.as_str(), "draft" | "published") {
        return Err(ApiError::bad_request("status 仅支持 draft/published"));
    }
    state
        .db
        .update_report_status(report_id, &status)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("状态修改成功"))
}

pub async fn report_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(report_id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:report:export")?;
    let Some(r) = state.db.get_report(report_id).map_err(db_err)? else {
        return Err(ApiError::not_found("报告不存在"));
    };
    crate::audit::record(
        &state,
        &user.user_name,
        "report_export",
        &report_id.to_string(),
        json!({ "format": q.get("format").cloned().unwrap_or_default(), "title": r.title }),
    );
    let fmt = q.get("format").cloned().unwrap_or_default().to_lowercase();
    if fmt == "html" {
        let html = ruoyi_domain::markdown_to_html(&r.title, &r.content);
        return Ok((
            StatusCode::OK,
            [
                (CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                (
                    CONTENT_DISPOSITION,
                    format!("inline; filename=\"ruoyi-report-{report_id}.html\""),
                ),
            ],
            html.into_bytes(),
        )
            .into_response());
    }
    if fmt == "pdf" {
        let html = ruoyi_domain::markdown_to_html(&r.title, &r.content);
        let tmp_dir = state.config.data_dir.join("tmp-pdf");
        let _ = std::fs::create_dir_all(&tmp_dir);
        let stem = format!("report-{report_id}-{}", uuid::Uuid::new_v4().simple());
        let html_path = tmp_dir.join(format!("{stem}.html"));
        let pdf_path = tmp_dir.join(format!("{stem}.pdf"));
        let _ = std::fs::write(&html_path, html.as_bytes());
        let html_s = html_path.to_string_lossy().to_string();
        let pdf_s = pdf_path.to_string_lossy().to_string();
        let mut generated = false;
        for bin in [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
        ] {
            let out = std::process::Command::new(bin)
                .args([
                    "--headless",
                    "--disable-gpu",
                    "--no-sandbox",
                    &format!("--print-to-pdf={pdf_s}"),
                    &html_s,
                ])
                .output();
            if let Ok(o) = out {
                if o.status.success() && pdf_path.is_file() {
                    generated = true;
                    break;
                }
            }
        }
        if !generated {
            if let Ok(o) = std::process::Command::new("wkhtmltopdf")
                .args([&html_s, &pdf_s])
                .output()
            {
                if o.status.success() && pdf_path.is_file() {
                    generated = true;
                }
            }
        }
        if generated {
            let bytes = std::fs::read(&pdf_path).unwrap_or_default();
            let _ = std::fs::remove_file(&html_path);
            let _ = std::fs::remove_file(&pdf_path);
            return Ok((
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "application/pdf".to_string()),
                    (
                        CONTENT_DISPOSITION,
                        format!("attachment; filename=\"ruoyi-report-{report_id}.pdf\""),
                    ),
                ],
                bytes,
            )
                .into_response());
        }
        let _ = std::fs::remove_file(&html_path);
        return Ok(Json(json!({
            "code": 200,
            "msg": "操作成功",
            "data": {
                "configured": false,
                "supported": true,
                "error": "未检测到 Chromium/Chrome/wkhtmltopdf，无法服务端渲染 PDF",
                "hints": ["安装 chromium 或 wkhtmltopdf 后重试", "或使用 format=html 导出 HTML 后浏览器打印为 PDF"]
            }
        }))
        .into_response());
    }
    if fmt == "docx" {
        let shot_cap =
            crate::report_docx::resolve_shot_cap(&state, q.get("shots").map(|s| s.as_str()));
        let task = state
            .db
            .get_task(r.task_id)
            .map_err(db_err)?
            .unwrap_or_default();
        let findings = state.db.list_findings_by_task(r.task_id).map_err(db_err)?;
        let bytes =
            crate::report_docx::build_report_docx(&state, &task, &findings, &r.title, shot_cap);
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
                    format!("attachment; filename=\"ruoyi-report-{report_id}.docx\""),
                ),
            ],
            bytes,
        )
            .into_response());
    }
    Ok(crate::util::markdown_response(
        &format!("ruoyi-report-{report_id}.md"),
        &r.content,
    ))
}

pub async fn report_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:report:remove")?;
    state.db.delete_reports(&parse_ids(&ids)).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== Harness ====================
pub async fn harness_graph(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let graph = build_pentest_harness_graph();
    let summary = graph.summary_json();
    let default_tier = state.config.babeltele_tier.clone();
    json_ok(RuoYi::ok_data(json!({
        "graph": graph.to_json(),
        "summary": summary,
        "freehand": {
            "runtimePrompt": RUNTIME_PROMPT,
            "renderedPrompt": render_runtime_prompt("{transcript_path}", "{image_part}"),
            "toolNames": TOOL_NAMES,
            "toolSpec": bash_tool_spec("root"),
            "design": "约 200 词运行时说明 + 唯一 bash 工具 + 模型可编辑上下文文件；无 plan mode / todo / 子 Agent 工具 / 自动压缩"
        },
        "harnessmm": {
            "gdr": { "minChainDepth": 3, "maxBankBytes": 8192, "netSavingThreshold": 1024 },
            "ccs": { "certificateSchema": "certified-native-substitution/v1" }
        },
        "babeltele": {
            "contentEncoding": "babeltele/1.0",
            "defaultTier": default_tier,
            "agentChannelPolicy": "所有 Agent 间对话强制 BabelTele 压缩并过三层审计网关",
            "exemptChannels": ["report", "finding_detail"]
        }
    })))
}

pub async fn harness_runs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let task_id = q.get("taskId").and_then(|v| v.parse::<i64>().ok());
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(20)
        .clamp(1, 100);
    let rows = state.db.list_harness_runs(task_id, limit).map_err(db_err)?;
    let total = rows.len() as i64;
    json_ok(RuoYi::table(
        serde_json::to_value(rows).unwrap_or(json!([])),
        total,
    ))
}

pub async fn harness_run_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(run_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    match state.db.get_harness_run(run_id).map_err(db_err)? {
        Some(r) => json_ok(RuoYi::ok_data(r)),
        None => Err(ApiError::not_found("Harness 运行记录不存在")),
    }
}

pub async fn harness_stats(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let aggregate = state.db.harness_aggregate().map_err(db_err)?;
    let bus = state.bus.stats();
    json_ok(RuoYi::ok_data(json!({
        "harness": aggregate,
        "babelteleBus": bus,
        "babeltelePersisted": state.db.babel_aggregate().map_err(db_err)?,
        "tokens": state.db.token_summary().map_err(db_err)?,
        "edg": build_pentest_harness_graph().summary_json()
    })))
}

// ==================== 仪表盘与 Token ====================
pub async fn dashboard_overview(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let mut overview = state.db.dashboard_overview().map_err(db_err)?;
    if let Some(obj) = overview.as_object_mut() {
        obj.insert(
            "babelteleBus".into(),
            serde_json::to_value(state.bus.stats()).unwrap_or(Value::Null),
        );
        obj.insert("onlineUsers".into(), json!(state.tokens.list().len()));
    }
    json_ok(RuoYi::ok_data(overview))
}

/// GET /business/dashboard/summary?days=30 — 仪表盘聚合数据（总览 / Token 消耗 / 活动流 / 最近发现）。
/// 对齐 仪表盘：一次请求拿齐首屏数据，避免多接口瀑布；聚合在后端完成，前端只负责渲染。
pub async fn dashboard_summary(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let days = q
        .get("days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(30)
        .clamp(1, 365);
    let mut overview = state.db.dashboard_overview().map_err(db_err)?;
    if let Some(obj) = overview.as_object_mut() {
        obj.insert(
            "trafficCount".into(),
            json!(
                state
                    .db
                    .query_i64("SELECT COUNT(*) FROM biz_traffic", &[])
                    .unwrap_or(0)
            ),
        );
        obj.insert(
            "trafficSessions".into(),
            json!(
                state
                    .db
                    .query_i64("SELECT COUNT(DISTINCT session) FROM biz_traffic", &[])
                    .unwrap_or(0)
            ),
        );
        obj.insert("onlineUsers".into(), json!(state.tokens.list().len()));
        obj.insert(
            "babelteleBus".into(),
            serde_json::to_value(state.bus.stats()).unwrap_or(Value::Null),
        );
    }

    // Token 明细（按时间窗口过滤，后端聚合日 / 模型 / 总量）
    // days 已 clamp 到 1..365，直接内联避免驱动把 i64 绑定到 INT4 参数导致的类型错误
    let token_sql = format!(
        "SELECT task_id AS taskId, model, agent, prompt_tokens AS promptTokens, completion_tokens AS completionTokens, total_tokens AS totalTokens, saved_tokens AS savedTokens, create_time AS createTime FROM biz_token_usage WHERE create_time >= to_char(NOW() - make_interval(days => {days}::int), 'YYYY-MM-DD HH24:MI:SS') ORDER BY create_time ASC"
    );
    let rows = state.db.query_json(&token_sql, &[]).map_err(db_err)?;
    let mut by_day: HashMap<String, Value> = HashMap::new();
    let mut by_day_model: HashMap<String, Value> = HashMap::new();
    let mut by_model: HashMap<String, Value> = HashMap::new();
    let mut input = 0i64;
    let mut output = 0i64;
    let mut saved = 0i64;
    let mut tasks: std::collections::HashSet<i64> = std::collections::HashSet::new();
    for r in &rows {
        let p = r["promptTokens"].as_i64().unwrap_or(0);
        let c = r["completionTokens"].as_i64().unwrap_or(0);
        let sv = r["savedTokens"].as_i64().unwrap_or(0);
        input += p;
        output += c;
        saved += sv;
        if let Some(t) = r["taskId"].as_i64() {
            tasks.insert(t);
        }
        let day = r["createTime"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(10)
            .collect::<String>();
        let day_obj = by_day.entry(day.clone()).or_insert_with(
            || json!({ "day": day, "input": 0, "output": 0, "total": 0, "calls": 0 }),
        );
        day_obj["input"] = json!(day_obj["input"].as_i64().unwrap_or(0) + p);
        day_obj["output"] = json!(day_obj["output"].as_i64().unwrap_or(0) + c);
        day_obj["total"] = json!(day_obj["total"].as_i64().unwrap_or(0) + p + c);
        day_obj["calls"] = json!(day_obj["calls"].as_i64().unwrap_or(0) + 1);
        let model = r["model"].as_str().unwrap_or("").trim().to_string();
        let model = if model.is_empty() {
            "未指定模型".into()
        } else {
            model
        };
        let m_obj = by_model.entry(model.clone()).or_insert_with(
            || json!({ "model": model, "input": 0, "output": 0, "total": 0, "calls": 0 }),
        );
        m_obj["input"] = json!(m_obj["input"].as_i64().unwrap_or(0) + p);
        m_obj["output"] = json!(m_obj["output"].as_i64().unwrap_or(0) + c);
        m_obj["total"] = json!(m_obj["total"].as_i64().unwrap_or(0) + p + c);
        m_obj["calls"] = json!(m_obj["calls"].as_i64().unwrap_or(0) + 1);
        let dk = format!("{day}\u{0001}{model}");
        let dm = by_day_model.entry(dk).or_insert_with(
            || json!({ "day": day, "model": model, "input": 0, "output": 0, "total": 0 }),
        );
        dm["input"] = json!(dm["input"].as_i64().unwrap_or(0) + p);
        dm["output"] = json!(dm["output"].as_i64().unwrap_or(0) + c);
        dm["total"] = json!(dm["total"].as_i64().unwrap_or(0) + p + c);
    }
    let mut daily_models: Vec<Value> = by_day_model.into_values().collect();
    daily_models.sort_by(|a, b| {
        a["day"]
            .as_str()
            .unwrap_or("")
            .cmp(b["day"].as_str().unwrap_or(""))
    });
    // 定价表判定免费 / 收费（无定价按免费展示，与原版一致）
    let prices = state
        .db
        .query_json("SELECT model, input_per_m AS inputPerM, output_per_m AS outputPerM FROM biz_model_price", &[])
        .unwrap_or_default();
    let mut models: Vec<Value> = by_model.into_values().collect();
    for m in models.iter_mut() {
        let name = m["model"].as_str().unwrap_or("");
        let price = prices
            .iter()
            .find(|p| p["model"].as_str().unwrap_or("") == name);
        let paid = price
            .map(|p| {
                p["inputPerM"].as_f64().unwrap_or(0.0) > 0.0
                    || p["outputPerM"].as_f64().unwrap_or(0.0) > 0.0
            })
            .unwrap_or(false);
        m["paid"] = json!(paid);
    }
    models.sort_by(|a, b| {
        b["total"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["total"].as_i64().unwrap_or(0))
    });
    let mut daily: Vec<Value> = by_day.into_values().collect();
    daily.sort_by(|a, b| {
        a["day"]
            .as_str()
            .unwrap_or("")
            .cmp(b["day"].as_str().unwrap_or(""))
    });

    let activity = state
        .db
        .query_json(
            "SELECT activity_id AS activityId, task_id AS taskId, kind, actor, message, create_time AS createTime FROM biz_activity ORDER BY activity_id DESC LIMIT 30",
            &[],
        )
        .map_err(|e| { db_err(e) })?;
    let findings = state
        .db
        .query_json(
            "SELECT finding_id AS findingId, task_id AS taskId, title, severity, status, evidence_level AS evidenceLevel, create_time AS createTime FROM biz_finding ORDER BY finding_id DESC LIMIT 8",
            &[],
        )
        .map_err(|e| { db_err(e) })?;

    json_ok(RuoYi::ok_data(json!({
        "overview": overview,
        "token": {
            "days": days,
            "input": input,
            "output": output,
            "total": input + output,
            "saved": saved,
            "calls": rows.len(),
            "taskCount": tasks.len(),
            "cacheRead": 0,
            "cacheHitRate": 0,
            "daily": daily,
            "dailyModels": daily_models,
            "models": models
        },
        "activity": activity,
        "findings": findings
    })))
}

pub async fn token_usage(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let task_id = q.get("taskId").and_then(|v| v.parse::<i64>().ok());
    let rows = state.db.list_token_usage(task_id).map_err(db_err)?;
    let total = rows.len() as i64;
    json_ok(RuoYi::table(
        serde_json::to_value(rows).unwrap_or(json!([])),
        total,
    ))
}

pub async fn token_daily(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let rows = state.db.token_daily_stats().map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn token_summary(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let summary = state.db.token_summary().map_err(db_err)?;
    let ledger = TokenLedger::new();
    let cost = ledger.cost_estimate("deepseek-chat");
    json_ok(RuoYi::ok_data(json!({
        "summary": summary,
        "referencePricingModel": cost.model,
        "babelteleBus": state.bus.stats(),
        "harness": state.db.harness_aggregate().map_err(db_err)?
    })))
}
