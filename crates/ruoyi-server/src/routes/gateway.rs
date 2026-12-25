//! 模型网关 HTTP 接口：
//! - 管理面 `/business/gateway/*`：渠道配置 / 免费车道刷新 / 组合链 / 网关密钥 / 设置 / 看板统计 / 请求账本 / 接入配方
//! - 网关面 `/v1/*`（公网 + 网关密钥鉴权）：`/v1/models`、`/v1/chat/completions`、`/v1/messages`、
//!   `/v1/messages/count_tokens`、`/v1/responses`

use crate::auth::{CurrentUser, require};
use crate::gateway::{self, LedgerMeta, LocalAnswer, ProviderCfg};
use crate::state::AppState;
use crate::util::{ApiResp, db_err, json_ok};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::{Extension, Json};
use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use once_cell::sync::Lazy;
use regex::Regex;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_domain::LlmProfile;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::time::Instant;

// ==================== 管理面：渠道 ====================

pub async fn providers_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let cat = q.get("category").cloned().unwrap_or_default();
    let kw = q.get("q").cloned().unwrap_or_default().to_lowercase();
    let only_ready = q
        .get("ready")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);
    let mut list: Vec<Value> = Vec::new();
    let mut cat_counts: HashMap<String, i64> = HashMap::new();
    let mut ready_count = 0i64;
    let mut total_all = 0i64;
    for p in gateway::list_providers(&state) {
        total_all += 1;
        *cat_counts.entry(p.category.clone()).or_insert(0) += 1;
        if gateway::is_ready(&p) {
            ready_count += 1;
        }
        if !cat.is_empty() && cat != "all" && p.category != cat {
            continue;
        }
        if !kw.is_empty() {
            let hay = format!(
                "{} {} {} {}",
                p.key,
                p.name,
                p.notes,
                p.models
                    .iter()
                    .take(20)
                    .filter_map(|m| m["id"].as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .to_lowercase();
            if !hay.contains(&kw) {
                continue;
            }
        }
        if only_ready && !gateway::is_ready(&p) {
            continue;
        }
        list.push(gateway::provider_public_view(&p));
    }
    let mut categories: Vec<Value> = cat_counts
        .iter()
        .map(|(k, v)| json!({ "id": k, "count": v }))
        .collect();
    categories.sort_by(|a, b| b["count"].as_i64().cmp(&a["count"].as_i64()));
    json_ok(RuoYi::ok_data(json!({
        "providers": list,
        "total": total_all,
        "readyCount": ready_count,
        "categories": categories,
    })))
}

pub async fn provider_save(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let id = body["id"].as_str().unwrap_or("").trim().to_string();
    if id.is_empty() || id.len() > 64 {
        return Err(ApiError::bad_request("渠道 id 不能为空且不超过 64 字符"));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(ApiError::bad_request("渠道 id 仅支持字母、数字、_ - ."));
    }
    let format = body
        .get("format")
        .and_then(|v| v.as_str())
        .map(String::from);
    if let Some(f) = &format {
        if !matches!(
            f.as_str(),
            "openai-chat" | "anthropic-messages" | "openai-responses"
        ) {
            return Err(ApiError::bad_request(
                "format 仅支持 openai-chat / anthropic-messages / openai-responses",
            ));
        }
    }
    let api_key = body.get("apiKey").and_then(|v| v.as_str());
    let models: Option<Vec<Value>> = body.get("models").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|m| {
                if let Some(s) = m.as_str() {
                    Some(json!({ "id": s, "name": s }))
                } else if m.get("id").and_then(|x| x.as_str()).is_some() {
                    Some(m.clone())
                } else {
                    None
                }
            })
            .collect()
    });
    gateway::save_provider(
        &state,
        &id,
        body.get("name").and_then(|v| v.as_str()),
        body.get("category").and_then(|v| v.as_str()),
        body.get("baseUrl").and_then(|v| v.as_str()),
        format.as_deref(),
        api_key,
        body.get("enabled").and_then(|v| v.as_bool()),
        models,
        body.get("modelsUrl").and_then(|v| v.as_str()),
        body.get("remark").and_then(|v| v.as_str()),
    )
    .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "gateway_provider_save",
        &id,
        json!({ "enabled": body.get("enabled") }),
    );
    let view = gateway::load_provider(&state, &id)
        .map(|p| gateway::provider_public_view(&p))
        .unwrap_or(Value::Null);
    json_ok(RuoYi::ok_msg_data("渠道已保存", view))
}

async fn update_provider_status(state: &AppState, p: &ProviderCfg, ok: bool, err: &str) {
    let now = now_string();
    let status = if ok { "ok" } else { "error" };
    let _ = gateway::save_provider(
        state, &p.key, None, None, None, None, None, None, None, None, None,
    );
    let _ = state.db.execute(
        "UPDATE biz_gateway_provider SET status = ?, last_check = ?, last_error = ?, update_time = ? WHERE provider_key = ?",
        &[
            json!(status),
            json!(now),
            json!(err.chars().take(500).collect::<String>()),
            json!(now),
            json!(p.key),
        ],
    );
}

pub async fn provider_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let id = body["id"].as_str().unwrap_or("").trim();
    let p = gateway::load_provider(&state, id)
        .ok_or_else(|| ApiError::not_found(format!("未知渠道：{id}")))?;
    let started = Instant::now();
    let res = gateway::fetch_provider_models(&p).await;
    let latency = started.elapsed().as_millis() as i64;
    match res {
        Ok(list) => {
            update_provider_status(&state, &p, true, "").await;
            let sample: Vec<String> = list
                .iter()
                .take(8)
                .filter_map(|m| {
                    m.get("id")
                        .and_then(|v| v.as_str())
                        .or_else(|| m.get("name").and_then(|v| v.as_str()))
                        .map(String::from)
                })
                .collect();
            json_ok(RuoYi::ok_data(json!({
                "ok": true,
                "status": 200,
                "latencyMs": latency,
                "modelsCount": list.len(),
                "sample": sample,
                "message": format!("列表探测成功：{} 个模型（{}ms）", list.len(), latency),
            })))
        }
        Err(e) => {
            update_provider_status(&state, &p, false, &e).await;
            json_ok(RuoYi::ok_data(json!({
                "ok": false,
                "latencyMs": latency,
                "modelsCount": 0,
                "error": e,
                "message": format!("探测失败：{e}"),
            })))
        }
    }
}

pub async fn provider_discover(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let id = body["id"].as_str().unwrap_or("").trim();
    let p = gateway::load_provider(&state, id)
        .ok_or_else(|| ApiError::not_found(format!("未知渠道：{id}")))?;
    let list = gateway::fetch_provider_models(&p)
        .await
        .map_err(ApiError::bad_request)?;
    let models: Vec<Value> = list
        .iter()
        .filter_map(gateway::normalize_model_entry)
        .collect();
    gateway::save_provider(
        &state,
        &p.key,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(models.clone()),
        None,
        None,
    )
    .map_err(db_err)?;
    update_provider_status(&state, &p, true, "").await;
    json_ok(RuoYi::ok_msg_data(
        &format!("已发现 {} 个模型", models.len()),
        json!({ "count": models.len(), "models": models }),
    ))
}

pub async fn free_refresh(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let r = gateway::refresh_free_lanes(&state).await;
    json_ok(RuoYi::ok_data(r))
}

// ==================== 管理面：网关密钥 ====================

pub async fn keys_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT key_id AS keyId, name, key_hint AS keyHint, enabled, remark, last_used AS lastUsed, create_time AS createTime FROM biz_gateway_key ORDER BY key_id DESC",
            &[],
        )
        .unwrap_or_default();
    json_ok(RuoYi::ok_data(json!({ "rows": rows })))
}

pub async fn key_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let name = body["name"]
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "默认密钥".to_string());
    let token = format!(
        "rk-{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let hash = sha256_hex(token.as_bytes());
    let hint = format!("rk-…{}", &token[token.len() - 4..]);
    let now = now_string();
    let id = state
        .db
        .execute(
            "INSERT INTO biz_gateway_key (name, key_hash, key_hint, enabled, remark, last_used, create_time) VALUES (?, ?, ?, 1, ?, '', ?)",
            &[json!(name), json!(hash), json!(hint), json!(body["remark"].as_str().unwrap_or("")), json!(now)],
        )
        .map_err(db_err)?;
    let _ = id;
    let row = state
        .db
        .query_one(
            "SELECT key_id AS keyId FROM biz_gateway_key WHERE key_hash = ?",
            &[json!(sha256_hex(token.as_bytes()))],
        )
        .ok()
        .flatten();
    let key_id = row.and_then(|r| r["keyId"].as_i64()).unwrap_or(0);
    crate::audit::record(
        &state,
        &user.user_name,
        "gateway_key_create",
        &key_id.to_string(),
        json!({ "name": name }),
    );
    json_ok(RuoYi::ok_msg_data(
        "密钥已创建（明文仅本次显示，请立即保存）",
        json!({ "keyId": key_id, "name": name, "key": token, "keyHint": hint }),
    ))
}

/// POST /business/gateway/llm-profile — 为指定网关模型/组合一键生成任务可用的 LLM 配置：
/// 自动创建网关密钥（明文写入加密后的 LLM 配置，仅本次返回指纹）并建立 OpenAI 兼容 profile。
pub async fn gateway_llm_profile(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    if !gateway::gateway_enabled(&state) {
        return Err(ApiError::bad_request(
            "模型网关已停用，请先在「模型网关 → 设置与接入」开启",
        ));
    }
    let model = body["model"]
        .as_str()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if model.is_empty() {
        return Err(ApiError::bad_request("model 不能为空"));
    }
    let (targets, _combo) =
        gateway::resolve_targets(&state, &model).map_err(ApiError::bad_request)?;
    if targets.is_empty() {
        return Err(ApiError::bad_request("该模型没有可用的上游目标"));
    }
    let base_url = body["baseUrl"]
        .as_str()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let host = headers
                .get("x-forwarded-host")
                .or_else(|| headers.get("host"))
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let proto = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("http");
            if host.is_empty() {
                format!("http://{}/api/v1", state.config.addr)
            } else {
                format!("{proto}://{host}/api/v1")
            }
        });
    // 1) 创建网关密钥
    let token = format!(
        "rk-{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let hash = sha256_hex(token.as_bytes());
    let hint = format!("rk-…{}", &token[token.len() - 4..]);
    let now = now_string();
    let short_model: String = model.chars().take(48).collect();
    let key_name = body["keyName"]
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("LLM 配置 · {short_model}"));
    let key_id = state
        .db
        .insert(
            "biz_gateway_key",
            &[
                ("name", json!(key_name)),
                ("key_hash", json!(hash)),
                ("key_hint", json!(hint)),
                ("enabled", json!(1)),
                ("remark", json!("由模型网关一键生成 LLM 配置时自动创建")),
                ("last_used", json!("")),
                ("create_time", json!(now)),
            ],
        )
        .map_err(db_err)?;
    // 2) 创建 LLM 配置（api_key 加密保存）
    let count = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_llm_profile", &[])
        .unwrap_or(0);
    let activate = body["activate"].as_bool().unwrap_or(count == 0);
    let profile_name = body["name"]
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("模型网关 · {short_model}"));
    let p = LlmProfile {
        profile_id: 0,
        profile_name: profile_name.clone(),
        base_url: base_url.clone(),
        api_key: crate::secret::encrypt(&state.config, &token),
        model: model.clone(),
        is_default: activate,
        status: "0".into(),
        remark: "由模型网关自动创建；网关密钥可在「模型网关 → 设置与接入」管理".into(),
        create_time: String::new(),
        format: "openai".into(),
        preset_id: "ruoyi-gateway".into(),
        proxy: String::new(),
        max_tokens: 0,
        max_tokens_field: String::new(),
        thinking_type: String::new(),
        reasoning_effort: String::new(),
        session_header_key: String::new(),
        user_agent: String::new(),
        strip_history_thinking: false,
        api_key_hint: hint.clone(),
        vision_mode: String::new(),
        vision: false,
        vision_source: String::new(),
    };
    let profile_id = state.db.create_llm_profile(&p).map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "gateway_llm_profile_create",
        &profile_id.to_string(),
        json!({ "model": model, "keyId": key_id, "baseUrl": base_url }),
    );
    json_ok(RuoYi::ok_msg_data(
        "已创建 LLM 配置，新建任务时可在 LLM 配置链中选择",
        json!({
            "profileId": profile_id,
            "profileName": profile_name,
            "model": model,
            "baseUrl": base_url,
            "format": "openai",
            "isDefault": activate,
            "keyId": key_id,
            "keyHint": hint,
        }),
    ))
}

pub async fn key_update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(key_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    if let Some(en) = body.get("enabled").and_then(|v| v.as_bool()) {
        state
            .db
            .execute(
                "UPDATE biz_gateway_key SET enabled = ? WHERE key_id = ?",
                &[json!(en as i64), json!(key_id)],
            )
            .map_err(db_err)?;
    }
    if let Some(name) = body.get("name").and_then(|v| v.as_str()) {
        state
            .db
            .execute(
                "UPDATE biz_gateway_key SET name = ? WHERE key_id = ?",
                &[json!(name.trim()), json!(key_id)],
            )
            .map_err(db_err)?;
    }
    json_ok(RuoYi::ok_msg("已更新"))
}

pub async fn key_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(key_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    state
        .db
        .execute(
            "DELETE FROM biz_gateway_key WHERE key_id = ?",
            &[json!(key_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("已删除"))
}

// ==================== 管理面：组合降级链 ====================

pub async fn combos_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT combo_id AS comboId, name, members, strategy, sticky_rounds AS stickyRounds, enabled, remark, create_time AS createTime, update_time AS updateTime FROM biz_gateway_combo ORDER BY combo_id DESC",
            &[],
        )
        .unwrap_or_default();
    let mut out = Vec::new();
    for mut r in rows {
        if let Some(t) = r["members"].as_str() {
            r["members"] = serde_json::from_str::<Value>(t).unwrap_or_else(|_| json!([]));
        }
        r["model"] = json!(format!("combo:{}", r["name"].as_str().unwrap_or("")));
        out.push(r);
    }
    json_ok(RuoYi::ok_data(json!({ "rows": out })))
}

pub async fn combo_save(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let name = body["name"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiError::bad_request("组合名称不能为空且不超过 64 字符"));
    }
    if name.contains(':') || name.contains('/') {
        return Err(ApiError::bad_request("组合名称不能包含 : 或 /"));
    }
    let members: Vec<String> = body["members"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if members.is_empty() {
        return Err(ApiError::bad_request(
            "组合至少需要一个成员模型（provider/model）",
        ));
    }
    if members.len() > 16 {
        return Err(ApiError::bad_request("组合最多 16 个成员"));
    }
    let strategy = body["strategy"].as_str().unwrap_or("fallback");
    if !matches!(
        strategy,
        "fallback" | "round-robin" | "smart" | "usage" | "pace"
    ) {
        return Err(ApiError::bad_request(
            "strategy 仅支持 fallback / round-robin / smart / usage / pace",
        ));
    }
    let sticky = body["stickyRounds"].as_i64().unwrap_or(3).clamp(1, 20);
    let enabled = body["enabled"].as_bool().unwrap_or(true) as i64;
    let remark = body["remark"].as_str().unwrap_or("");
    let now = now_string();
    let combo_id = body["comboId"].as_i64().unwrap_or(0);
    let dup = state
        .db
        .query_one(
            "SELECT combo_id AS id FROM biz_gateway_combo WHERE name = ?",
            &[json!(name)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["id"].as_i64())
        .unwrap_or(0);
    if dup > 0 && dup != combo_id {
        return Err(ApiError::bad_request(format!("组合名称已存在：{name}")));
    }
    let members_json = Value::Array(members.iter().map(|m| json!(m)).collect()).to_string();
    if combo_id > 0 {
        state
            .db
            .execute(
                "UPDATE biz_gateway_combo SET name = ?, members = ?, strategy = ?, sticky_rounds = ?, enabled = ?, remark = ?, update_time = ? WHERE combo_id = ?",
                &[
                    json!(name),
                    json!(members_json),
                    json!(strategy),
                    json!(sticky),
                    json!(enabled),
                    json!(remark),
                    json!(now),
                    json!(combo_id),
                ],
            )
            .map_err(db_err)?;
    } else if dup > 0 {
        state
            .db
            .execute(
                "UPDATE biz_gateway_combo SET members = ?, strategy = ?, sticky_rounds = ?, enabled = ?, remark = ?, update_time = ? WHERE combo_id = ?",
                &[
                    json!(members_json),
                    json!(strategy),
                    json!(sticky),
                    json!(enabled),
                    json!(remark),
                    json!(now),
                    json!(dup),
                ],
            )
            .map_err(db_err)?;
    } else {
        state
            .db
            .execute(
                "INSERT INTO biz_gateway_combo (name, members, strategy, sticky_rounds, enabled, remark, create_time, update_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                &[
                    json!(name),
                    json!(members_json),
                    json!(strategy),
                    json!(sticky),
                    json!(enabled),
                    json!(remark),
                    json!(now),
                    json!(now),
                ],
            )
            .map_err(db_err)?;
    }
    crate::audit::record(
        &state,
        &user.user_name,
        "gateway_combo_save",
        &name,
        json!({ "members": members, "strategy": strategy }),
    );
    json_ok(RuoYi::ok_msg_data(
        "组合已保存",
        json!({ "name": name, "model": format!("combo:{name}") }),
    ))
}

pub async fn combo_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(combo_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    state
        .db
        .execute(
            "DELETE FROM biz_gateway_combo WHERE combo_id = ?",
            &[json!(combo_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("已删除"))
}

// ==================== 管理面：设置 / 统计 / 账本 / 接入配方 ====================

const PROMPT_STYLES: [&str; 7] = [
    "off",
    "caveman-lite",
    "caveman-full",
    "caveman-ultra",
    "ponytail-lite",
    "ponytail-full",
    "ponytail-ultra",
];

pub async fn settings_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let providers = gateway::list_providers(&state);
    let ready = providers.iter().filter(|p| gateway::is_ready(p)).count();
    let key_count = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_gateway_key", &[])
        .unwrap_or(0);
    let combo_count = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_gateway_combo", &[])
        .unwrap_or(0);
    json_ok(RuoYi::ok_data(json!({
        "enabled": gateway::gateway_enabled(&state),
        "tokenSaver": gateway::token_saver_enabled(&state),
        "promptStyle": gateway::prompt_style(&state),
        "promptStyles": PROMPT_STYLES,
        "localAnswers": gateway::local_answers_enabled(&state),
        "keyCount": key_count,
        "comboCount": combo_count,
        "providerReady": ready,
        "providerTotal": providers.len(),
    })))
}

pub async fn settings_save(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    if let Some(v) = body.get("enabled").and_then(|v| v.as_bool()) {
        gateway::gw_set(&state, gateway::SET_ENABLED, if v { "1" } else { "0" }).map_err(db_err)?;
    }
    if let Some(v) = body.get("tokenSaver").and_then(|v| v.as_bool()) {
        gateway::gw_set(&state, gateway::SET_TOKEN_SAVER, if v { "1" } else { "0" })
            .map_err(db_err)?;
    }
    if let Some(v) = body.get("promptStyle").and_then(|v| v.as_str()) {
        if !PROMPT_STYLES.contains(&v) {
            return Err(ApiError::bad_request("不支持的提示词瘦身档位"));
        }
        gateway::gw_set(&state, gateway::SET_PROMPT_STYLE, v).map_err(db_err)?;
    }
    if let Some(obj) = body.get("localAnswers").and_then(|v| v.as_object()) {
        let mut cur = gateway::local_answers_enabled(&state);
        for (k, v) in obj {
            if matches!(
                k.as_str(),
                "quota" | "prefix" | "title" | "suggestion" | "filepath"
            ) {
                if let Some(b) = v.as_bool() {
                    cur.insert(k.clone(), b);
                }
            }
        }
        let mut m = serde_json::Map::new();
        for (k, v) in cur {
            m.insert(k, json!(v));
        }
        gateway::gw_set(&state, gateway::SET_LOCAL, &Value::Object(m).to_string())
            .map_err(db_err)?;
    }
    crate::audit::record(
        &state,
        &user.user_name,
        "gateway_settings_save",
        "gateway",
        json!({ "keys": body.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()) }),
    );
    json_ok(RuoYi::ok_msg("网关设置已保存"))
}

pub async fn stats_overview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let days = q
        .get("days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(7);
    json_ok(RuoYi::ok_data(gateway::stats_overview(&state, days)))
}

pub async fn stats_heatmap(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let weeks = q
        .get("weeks")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(17);
    json_ok(RuoYi::ok_data(gateway::stats_heatmap(&state, weeks)))
}

pub async fn stats_series(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let days = q
        .get("days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(7);
    let metric = q.get("metric").map(String::as_str).unwrap_or("tokens");
    let model = q.get("model").map(String::as_str).unwrap_or("");
    json_ok(RuoYi::ok_data(gateway::stats_series(
        &state, days, metric, model,
    )))
}

pub async fn stats_models(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let days = q
        .get("days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(7);
    json_ok(RuoYi::ok_data(gateway::stats_models(&state, days)))
}

pub async fn requests_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(100);
    let status = q.get("status").map(String::as_str).unwrap_or("");
    let model = q.get("model").map(String::as_str).unwrap_or("");
    let kw = q.get("q").map(String::as_str).unwrap_or("");
    json_ok(RuoYi::ok_data(gateway::list_requests(
        &state, limit, status, model, kw,
    )))
}

pub async fn recipes(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    headers: HeaderMap,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("https");
    let origin = if !state.config.public_base_url.trim().is_empty() {
        state
            .config
            .public_base_url
            .trim()
            .trim_end_matches('/')
            .to_string()
    } else if !host.is_empty() {
        format!("{proto}://{host}")
    } else {
        format!("http://{}", state.config.addr)
    };
    let root_api = format!("{origin}/api");
    let base_v1 = format!("{root_api}/v1");
    let mut models: Vec<String> = Vec::new();
    for p in gateway::list_providers(&state) {
        if gateway::is_ready(&p) {
            for m in p.models.iter().take(3) {
                if let Some(id) = m["id"].as_str() {
                    models.push(format!("{}/{id}", p.key));
                }
            }
        }
        if models.len() >= 8 {
            break;
        }
    }
    for c in gateway::list_combos(&state) {
        if c.enabled {
            models.push(format!("combo:{}", c.name));
        }
    }
    let first = models
        .first()
        .cloned()
        .unwrap_or_else(|| "kilo_free/kilo-auto/free".into());
    let key_ph = "<YOUR_GATEWAY_KEY>";
    let snippets = json!({
        "claudeCode": format!("export ANTHROPIC_BASE_URL={root_api}\nexport ANTHROPIC_AUTH_TOKEN={key_ph}\nexport ANTHROPIC_MODEL={first}\nclaude"),
        "codex": format!("[model_providers.ruoyi]\nname = \"ruoyi gateway\"\nbase_url = \"{base_v1}\"\nwire_api = \"responses\"\nenv_key = \"RUOYI_GATEWAY_KEY\"\n\nmodel = \"{first}\"\nmodel_provider = \"ruoyi\""),
        "openaiSdk": format!("from openai import OpenAI\nclient = OpenAI(base_url=\"{base_v1}\", api_key=\"{key_ph}\")\nresp = client.chat.completions.create(model=\"{first}\", messages=[{{\"role\": \"user\", \"content\": \"hi\"}}])\nprint(resp.choices[0].message.content)"),
        "anthropicSdk": format!("import anthropic\nclient = anthropic.Anthropic(base_url=\"{root_api}\", api_key=\"{key_ph}\")\nmsg = client.messages.create(model=\"{first}\", max_tokens=256, messages=[{{\"role\": \"user\", \"content\": \"hi\"}}])\nprint(msg.content[0].text)"),
        "curl": format!("curl -s {base_v1}/chat/completions \\\n  -H \"Authorization: Bearer {key_ph}\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"model\":\"{first}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}]}}'"),
        "curlMessages": format!("curl -s {base_v1}/messages \\\n  -H \"x-api-key: {key_ph}\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"model\":\"{first}\",\"max_tokens\":256,\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}]}}'"),
    });
    json_ok(RuoYi::ok_data(json!({
        "origin": origin,
        "rootApi": root_api,
        "baseUrl": base_v1,
        "modelsUrl": format!("{base_v1}/models"),
        "messagesUrl": format!("{base_v1}/messages"),
        "models": models,
        "snippets": snippets,
    })))
}

// ==================== 网关面公共辅助 ====================

fn gateway_token(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let t = v.trim();
        if let Some(rest) = t
            .strip_prefix("Bearer ")
            .or_else(|| t.strip_prefix("bearer "))
        {
            return Some(rest.trim().to_string());
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

fn gateway_error(status: StatusCode, kind: &str, msg: &str) -> Response {
    let body = json!({ "error": { "message": msg, "type": kind, "code": kind } });
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn anthropic_error(status: StatusCode, kind: &str, msg: &str) -> Response {
    let body = json!({ "type": "error", "error": { "type": kind, "message": msg } });
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn authorize(state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    if !gateway::gateway_enabled(state) {
        return Err(gateway_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway_disabled",
            "模型网关已停用（请在系统配置中开启）",
        ));
    }
    let token = gateway_token(headers).unwrap_or_default();
    match gateway::verify_gateway_key(state, &token) {
        Some(name) => Ok(name),
        None => Err(gateway_error(
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "缺少或无效的网关密钥（Authorization: Bearer <key> 或 x-api-key）",
        )),
    }
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(v.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn sse_response(body: Body) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(CACHE_CONTROL, "no-cache")
        .header("X-Accel-Buffering", "no")
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}{}", uuid::Uuid::new_v4().simple())
}

fn extract_usage(v: &Value) -> (i64, i64, i64) {
    let u = &v["usage"];
    let prompt = u["prompt_tokens"]
        .as_i64()
        .or_else(|| u["input_tokens"].as_i64())
        .unwrap_or(0);
    let completion = u["completion_tokens"]
        .as_i64()
        .or_else(|| u["output_tokens"].as_i64())
        .unwrap_or(0);
    let total = u["total_tokens"].as_i64().unwrap_or(prompt + completion);
    (prompt, completion, total)
}

/// 上游错误消息（用于账本与回传）。
fn upstream_error_message(status: u16, body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(m) = v["error"]["message"]
            .as_str()
            .or_else(|| v["error"].as_str())
            .or_else(|| v["message"].as_str())
        {
            return format!("HTTP {status}: {}", m.chars().take(300).collect::<String>());
        }
    }
    format!(
        "HTTP {status}: {}",
        body.chars().take(300).collect::<String>()
    )
}

// ==================== /v1/models ====================

pub async fn v1_models(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authorize(&state, &headers) {
        return r;
    }
    let mut data: Vec<Value> = Vec::new();
    for p in gateway::list_providers(&state) {
        if !gateway::is_ready(&p) {
            continue;
        }
        for m in &p.models {
            if let Some(id) = m["id"].as_str() {
                data.push(json!({
                    "id": format!("{}/{id}", p.key),
                    "object": "model",
                    "created": 0,
                    "owned_by": p.key,
                    "name": m["name"].as_str().unwrap_or(id),
                    "contextWindow": m.get("contextWindow").cloned().unwrap_or(Value::Null),
                    "vision": m.get("vision").cloned().unwrap_or(json!(false)),
                    "reasoning": m.get("reasoning").cloned().unwrap_or(json!(false)),
                    "free": p.is_free_lane || m.get("free").and_then(|v| v.as_bool()).unwrap_or(false),
                }));
            }
        }
    }
    for c in gateway::list_combos(&state) {
        if c.enabled && !c.members.is_empty() {
            data.push(json!({
                "id": format!("combo:{}", c.name),
                "object": "model",
                "created": 0,
                "owned_by": "combo",
                "name": format!("combo:{}", c.name),
                "combo": { "members": c.members, "strategy": c.strategy, "stickyRounds": c.sticky_rounds },
            }));
        }
    }
    json_response(StatusCode::OK, &json!({ "object": "list", "data": data }))
}

// ==================== /v1/messages/count_tokens ====================

pub async fn v1_count_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(r) = authorize(&state, &headers) {
        return r;
    }
    let mut chars = 0usize;
    if let Some(sys) = body.get("system") {
        chars += anthropic_text(Some(sys)).chars().count();
    }
    if let Some(msgs) = body.get("messages").and_then(|m| m.as_array()) {
        for m in msgs {
            chars += anthropic_text(m.get("content")).chars().count();
        }
    }
    if let Some(tools) = body.get("tools") {
        chars += tools.to_string().chars().count();
    }
    let tokens = chars.div_ceil(4).max(1) as i64 + 8;
    json_response(StatusCode::OK, &json!({ "input_tokens": tokens }))
}

// ==================== 本地应答响应包装 ====================

fn local_chat_response(model: &str, a: &LocalAnswer, stream: bool) -> Response {
    let id = new_id("chatcmpl-local-");
    let created = gateway::now_ts();
    if stream {
        let chunks = vec![
            json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": null}]}),
            json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": {"content": a.text}, "finish_reason": null}]}),
            json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": a.input, "completion_tokens": a.output, "total_tokens": a.input + a.output}}),
        ];
        let mut body = String::new();
        for c in chunks {
            body.push_str(&format!(
                "data: {}\n\n",
                crate::redact::sanitize_text(&c.to_string())
            ));
        }
        body.push_str("data: [DONE]\n\n");
        return sse_response(Body::from(body));
    }
    json_response(
        StatusCode::OK,
        &json!({
            "id": id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": a.text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": a.input, "completion_tokens": a.output, "total_tokens": a.input + a.output},
            "localAnswer": a.kind,
        }),
    )
}

fn local_anthropic_response(model: &str, a: &LocalAnswer, stream: bool) -> Response {
    let id = new_id("msg_local_");
    if stream {
        let mut body = String::new();
        let ev = |name: &str, data: Value| {
            format!(
                "event: {name}\ndata: {}\n\n",
                crate::redact::sanitize_text(&data.to_string())
            )
        };
        body.push_str(&ev(
            "message_start",
            json!({"type": "message_start", "message": {"id": id, "type": "message", "role": "assistant", "model": model, "content": [], "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": a.input, "output_tokens": 0}}}),
        ));
        body.push_str(&ev(
            "content_block_start",
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ));
        body.push_str(&ev(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": a.text}}),
        ));
        body.push_str(&ev(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ));
        body.push_str(&ev(
            "message_delta",
            json!({"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": null}, "usage": {"output_tokens": a.output}}),
        ));
        body.push_str(&ev("message_stop", json!({"type": "message_stop"})));
        return sse_response(Body::from(body));
    }
    json_response(
        StatusCode::OK,
        &json!({
            "id": id,
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": a.text}],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": {"input_tokens": a.input, "output_tokens": a.output},
            "localAnswer": a.kind,
        }),
    )
}

// ==================== /v1/chat/completions ====================

pub async fn v1_chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    if let Err(r) = authorize(&state, &headers) {
        return r;
    }
    let model = body["model"].as_str().unwrap_or("").trim().to_string();
    if model.is_empty() {
        return gateway_error(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "缺少 model 字段",
        );
    }
    let stream = body["stream"].as_bool().unwrap_or(false);
    let mut meta = LedgerMeta::new(&model, "chat/completions", stream);
    let mut last_err = String::new();
    let mut last_status = 502u16;

    // 1) 本地应答（不消耗上游请求）
    if let Some(a) = gateway::try_local_answer(&body, &gateway::local_answers_enabled(&state)) {
        meta.local_answer = true;
        meta.prompt_tokens = a.input;
        meta.completion_tokens = a.output;
        meta.total_tokens = a.input + a.output;
        meta.provider = "local".into();
        meta.finalize();
        gateway::record_ledger(&state, &meta);
        return local_chat_response(&model, &a, stream);
    }

    // 2) 省 Token：工具输出压缩 + 提示词瘦身
    if gateway::token_saver_enabled(&state) {
        let st = gateway::compress_request_body(&mut body, "chat");
        meta.compressed_blocks = st.blocks as i64;
        meta.bytes_before = st.bytes_before as i64;
        meta.bytes_after = st.bytes_after as i64;
    }
    gateway::apply_prompt_style(&mut body, "chat", &gateway::prompt_style(&state));

    // 3) 解析目标（单模型 / combo）
    let (targets, combo) = match gateway::resolve_targets(&state, &model) {
        Ok(v) => v,
        Err(e) => {
            meta.status = "error".into();
            meta.error = e.clone();
            meta.error_category = "not_found".into();
            meta.finalize();
            gateway::record_ledger(&state, &meta);
            return gateway_error(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
        }
    };
    meta.combo = combo;
    let mut attempts = 0i64;
    for t in targets {
        attempts += 1;
        meta.attempts = attempts;
        meta.provider = t.provider_key.clone();
        if t.format != "openai-chat" {
            last_err = format!(
                "渠道 {} 使用 {} 协议，不支持 /v1/chat/completions（请改用 /v1/messages 或 /v1/responses）",
                t.provider_key, t.format
            );
            last_status = 400;
            continue;
        }
        let mut payload = body.clone();
        payload["model"] = json!(t.model_id);
        payload["stream"] = json!(stream);
        if !payload
            .get("messages")
            .map(|m| m.is_array())
            .unwrap_or(false)
        {
            last_err = "messages 必须为数组".into();
            last_status = 400;
            break;
        }
        let url = gateway::upstream_url(&t, "chat");
        let req = gateway::http_client()
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .json(&payload);
        let req = gateway::apply_upstream_headers(req, &t, "chat");
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("上游请求失败: {e}");
                last_status = 502;
                continue;
            }
        };
        let status = resp.status();
        if !status.is_success() {
            let code = status.as_u16();
            let text = resp.text().await.unwrap_or_default();
            last_err = upstream_error_message(code, &text);
            last_status = code;
            continue;
        }
        if !stream {
            let text = match resp.text().await {
                Ok(t) => t,
                Err(e) => {
                    last_err = format!("读取上游响应失败: {e}");
                    last_status = 502;
                    continue;
                }
            };
            let v: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => {
                    last_err = format!(
                        "上游返回非 JSON: {}",
                        text.chars().take(200).collect::<String>()
                    );
                    last_status = 502;
                    continue;
                }
            };
            if let Some(err) = v.get("error") {
                last_err = format!("上游错误: {err}");
                last_status = 502;
                continue;
            }
            let (pt, ct, tt) = extract_usage(&v);
            meta.prompt_tokens = pt;
            meta.completion_tokens = ct;
            meta.total_tokens = tt;
            meta.finalize();
            gateway::record_ledger(&state, &meta);
            return json_response(StatusCode::OK, &v);
        }
        // 流式：读到首个正文增量（或终止事件）前允许静默换下一环
        let upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>> =
            Box::pin(resp.bytes_stream());
        match prime_chat_stream(upstream).await {
            Ok((upstream, pending, acc, first_at)) => {
                if let Some(at) = first_at {
                    meta.ttft_ms = at;
                }
                let out = passthrough_stream(state.clone(), upstream, pending, acc, meta.clone());
                return sse_response(Body::from_stream(out));
            }
            Err(e) => {
                last_err = e;
                last_status = 502;
                continue;
            }
        }
    }
    meta.status = "error".into();
    meta.error = last_err.clone();
    meta.error_category = gateway::classify_error(last_status, &last_err).into();
    meta.finalize();
    gateway::record_ledger(&state, &meta);
    gateway_error(
        StatusCode::from_u16(last_status).unwrap_or(StatusCode::BAD_GATEWAY),
        "upstream_error",
        &last_err,
    )
}

// ==================== SSE 检查 / 记账 ====================

static USAGE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#""usage"\s*:\s*\{[^{}]*\}"#).unwrap());

/// 检查一段 SSE 文本：是否已出现正文/终止事件，或上游错误事件。
fn sse_inspect(chunk: &str) -> (bool, Option<String>) {
    let mut content = false;
    for line in chunk.lines() {
        let l = line.trim();
        let Some(data) = l.strip_prefix("data:") else {
            continue;
        };
        let d = data.trim();
        if d.is_empty() {
            continue;
        }
        if d == "[DONE]" {
            return (true, None);
        }
        let Ok(v) = serde_json::from_str::<Value>(d) else {
            continue;
        };
        let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if ty == "error" || v.get("error").is_some() {
            let msg = v["error"]["message"]
                .as_str()
                .or_else(|| v["error"].as_str())
                .or_else(|| v["message"].as_str())
                .unwrap_or("上游错误事件")
                .to_string();
            return (false, Some(msg));
        }
        if ty.starts_with("content_block_delta") {
            content = true;
        }
        if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
            for c in choices {
                if let Some(delta) = c.get("delta") {
                    let has = delta
                        .get("content")
                        .and_then(|x| x.as_str())
                        .map(|s| !s.is_empty())
                        .unwrap_or(false)
                        || delta
                            .get("reasoning_content")
                            .and_then(|x| x.as_str())
                            .map(|s| !s.is_empty())
                            .unwrap_or(false)
                        || delta
                            .get("reasoning")
                            .and_then(|x| x.as_str())
                            .map(|s| !s.is_empty())
                            .unwrap_or(false)
                        || delta
                            .get("tool_calls")
                            .and_then(|x| x.as_array())
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);
                    if has {
                        content = true;
                    }
                }
            }
        }
    }
    (content, None)
}

fn parse_usage_sse(acc: &str) -> (i64, i64, i64) {
    // 流式响应里 usage 可能分多次出现（如 Anthropic message_start 给 input、message_delta 给 output），
    // 因此逐条取最大值合并，而不是只看最后一条。
    let mut prompt = 0i64;
    let mut completion = 0i64;
    let mut total = 0i64;
    for m in USAGE_RE.find_iter(acc) {
        let wrapped = format!("{{{}}}", m.as_str());
        if let Ok(v) = serde_json::from_str::<Value>(&wrapped) {
            let p = v["prompt_tokens"]
                .as_i64()
                .or_else(|| v["input_tokens"].as_i64())
                .unwrap_or(0);
            let c = v["completion_tokens"]
                .as_i64()
                .or_else(|| v["output_tokens"].as_i64())
                .unwrap_or(0);
            let t = v["total_tokens"].as_i64().unwrap_or(p + c);
            prompt = prompt.max(p);
            completion = completion.max(c);
            total = total.max(t);
        }
    }
    if total == 0 {
        total = prompt + completion;
    }
    (prompt, completion, total)
}

/// 从流式响应中预读直到出现正文增量/终止事件/错误；错误在正文前返回 Err 以触发降级。
async fn prime_chat_stream(
    mut s: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
) -> Result<
    (
        Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
        VecDeque<Bytes>,
        String,
        Option<i64>,
    ),
    String,
> {
    let started = Instant::now();
    let mut pending: VecDeque<Bytes> = VecDeque::new();
    let mut acc = String::new();
    let mut first_at: Option<i64> = None;
    let mut reads = 0usize;
    loop {
        match s.next().await {
            Some(Ok(chunk)) => {
                let txt = String::from_utf8_lossy(&chunk).to_string();
                let (has_content, err) = sse_inspect(&txt);
                if let Some(e) = err {
                    return Err(format!("上游流内错误: {e}"));
                }
                if has_content && first_at.is_none() {
                    first_at = Some(started.elapsed().as_millis() as i64);
                }
                acc.push_str(&txt);
                pending.push_back(chunk);
                reads += 1;
                if has_content || reads > 256 {
                    break;
                }
            }
            Some(Err(e)) => return Err(format!("上游流读取失败: {e}")),
            None => break,
        }
    }
    Ok((s, pending, acc, first_at))
}

fn passthrough_stream(
    state: AppState,
    upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    pending: VecDeque<Bytes>,
    acc: String,
    meta: LedgerMeta,
) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    struct St {
        upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
        pending: VecDeque<Bytes>,
        acc: String,
        meta: LedgerMeta,
        state: AppState,
        first_seen: bool,
        done: bool,
    }
    let st = St {
        upstream,
        pending,
        acc,
        meta,
        state,
        first_seen: false,
        done: false,
    };
    stream::unfold(st, |mut c| async move {
        if let Some(b) = c.pending.pop_front() {
            return Some((Ok::<Bytes, std::io::Error>(b), c));
        }
        if c.done {
            return None;
        }
        match c.upstream.next().await {
            Some(Ok(b)) => {
                let txt = String::from_utf8_lossy(&b).to_string();
                let (has_content, _err) = sse_inspect(&txt);
                if has_content && !c.first_seen {
                    c.first_seen = true;
                    if c.meta.ttft_ms == 0 {
                        c.meta.ttft_ms = c.meta.started.elapsed().as_millis() as i64;
                    }
                }
                c.acc.push_str(&txt);
                let cleaned = crate::redact::sanitize_text(&txt);
                let out = if cleaned != txt {
                    Bytes::from(cleaned)
                } else {
                    b
                };
                Some((Ok(out), c))
            }
            Some(Err(e)) => {
                c.meta.status = "error".into();
                c.meta.error = format!("上游流中断: {e}");
                c.meta.error_category = "network".into();
                let (pt, ct, tt) = parse_usage_sse(&c.acc);
                c.meta.prompt_tokens = pt;
                c.meta.completion_tokens = ct;
                c.meta.total_tokens = tt;
                c.meta.finalize();
                gateway::record_ledger(&c.state, &c.meta);
                None
            }
            None => {
                let (pt, ct, tt) = parse_usage_sse(&c.acc);
                c.meta.prompt_tokens = pt;
                c.meta.completion_tokens = ct;
                c.meta.total_tokens = tt;
                c.meta.finalize();
                gateway::record_ledger(&c.state, &c.meta);
                None
            }
        }
    })
}

// ==================== /v1/messages（Anthropic 协议） ====================

fn anthropic_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => {
            let mut out = String::new();
            for it in items {
                if let Some(t) = it.get("text").and_then(|x| x.as_str()) {
                    out.push_str(t);
                }
            }
            out
        }
        _ => String::new(),
    }
}

fn anthropic_to_chat(body: &Value, model_id: &str, stream: bool) -> Value {
    let mut msgs: Vec<Value> = Vec::new();
    let sys = anthropic_text(body.get("system"));
    if !sys.is_empty() {
        msgs.push(json!({"role": "system", "content": sys}));
    }
    if let Some(items) = body.get("messages").and_then(|m| m.as_array()) {
        for m in items {
            let role = m["role"].as_str().unwrap_or("user");
            match m.get("content") {
                Some(Value::String(s)) => msgs.push(json!({"role": role, "content": s})),
                Some(Value::Array(blocks)) => {
                    if role == "assistant" {
                        let mut text = String::new();
                        let mut tool_calls = Vec::new();
                        for b in blocks {
                            match b["type"].as_str().unwrap_or("") {
                                "text" => text.push_str(b["text"].as_str().unwrap_or("")),
                                "tool_use" => tool_calls.push(json!({
                                    "id": b["id"],
                                    "type": "function",
                                    "function": {
                                        "name": b["name"],
                                        "arguments": b.get("input").map(|i| i.to_string()).unwrap_or_else(|| "{}".into())
                                    }
                                })),
                                _ => {}
                            }
                        }
                        let mut msg = json!({
                            "role": "assistant",
                            "content": if text.is_empty() { Value::Null } else { json!(text) }
                        });
                        if !tool_calls.is_empty() {
                            msg["tool_calls"] = json!(tool_calls);
                        }
                        msgs.push(msg);
                    } else {
                        let mut texts: Vec<String> = Vec::new();
                        for b in blocks {
                            match b["type"].as_str().unwrap_or("") {
                                "text" => texts.push(b["text"].as_str().unwrap_or("").to_string()),
                                "tool_result" => {
                                    msgs.push(json!({
                                        "role": "tool",
                                        "tool_call_id": b["tool_use_id"],
                                        "content": anthropic_text(b.get("content"))
                                    }));
                                }
                                _ => {}
                            }
                        }
                        if !texts.is_empty() {
                            msgs.push(json!({"role": "user", "content": texts.join("\n")}));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = json!({"model": model_id, "messages": msgs, "stream": stream});
    for k in ["max_tokens", "temperature", "top_p"] {
        if let Some(v) = body.get(k) {
            out[k] = v.clone();
        }
    }
    if let Some(v) = body.get("stop_sequences") {
        out["stop"] = v.clone();
    }
    if let Some(tools) = body.get("tools").and_then(|t| t.as_array()) {
        let arr: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description").cloned().unwrap_or(json!("")),
                        "parameters": t.get("input_schema").cloned().unwrap_or(json!({"type": "object", "properties": {}}))
                    }
                })
            })
            .collect();
        if !arr.is_empty() {
            out["tools"] = json!(arr);
        }
    }
    out
}

fn map_stop_reason(fr: &str) -> &'static str {
    match fr {
        "length" => "max_tokens",
        "tool_calls" => "tool_use",
        "content_filter" => "end_turn",
        _ => "end_turn",
    }
}

fn chat_to_anthropic(resp: &Value, model: &str) -> Value {
    let choice = &resp["choices"][0];
    let msg = &choice["message"];
    let mut content: Vec<Value> = Vec::new();
    if let Some(rc) = msg["reasoning_content"]
        .as_str()
        .or_else(|| msg["reasoning"].as_str())
    {
        if !rc.is_empty() {
            content.push(json!({"type": "thinking", "thinking": rc}));
        }
    }
    if let Some(txt) = msg["content"].as_str() {
        if !txt.is_empty() {
            content.push(json!({"type": "text", "text": txt}));
        }
    }
    if let Some(tcs) = msg["tool_calls"].as_array() {
        for tc in tcs {
            let args = tc["function"]["arguments"].as_str().unwrap_or("{}");
            let input: Value = serde_json::from_str(args).unwrap_or_else(|_| json!({}));
            content.push(json!({
                "type": "tool_use",
                "id": tc["id"].as_str().map(String::from).unwrap_or_else(|| new_id("toolu_")),
                "name": tc["function"]["name"],
                "input": input
            }));
        }
    }
    if content.is_empty() {
        content.push(json!({"type": "text", "text": ""}));
    }
    let (pt, ct, _) = extract_usage(resp);
    let stop = map_stop_reason(choice["finish_reason"].as_str().unwrap_or("stop"));
    json!({
        "id": resp["id"].as_str().map(String::from).unwrap_or_else(|| new_id("msg_")),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop,
        "stop_sequence": null,
        "usage": {"input_tokens": pt, "output_tokens": ct}
    })
}

pub async fn v1_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    if let Err(r) = authorize(&state, &headers) {
        return r;
    }
    let model = body["model"].as_str().unwrap_or("").trim().to_string();
    if model.is_empty() {
        return anthropic_error(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "缺少 model 字段",
        );
    }
    let stream = body["stream"].as_bool().unwrap_or(false);
    let mut meta = LedgerMeta::new(&model, "messages", stream);
    let mut last_err = String::new();
    let mut last_status = 502u16;

    // 1) 本地应答
    if let Some(a) = gateway::try_local_answer(&body, &gateway::local_answers_enabled(&state)) {
        meta.local_answer = true;
        meta.prompt_tokens = a.input;
        meta.completion_tokens = a.output;
        meta.total_tokens = a.input + a.output;
        meta.provider = "local".into();
        meta.finalize();
        gateway::record_ledger(&state, &meta);
        return local_anthropic_response(&model, &a, stream);
    }
    // 2) 省 Token
    if gateway::token_saver_enabled(&state) {
        let st = gateway::compress_request_body(&mut body, "messages");
        meta.compressed_blocks = st.blocks as i64;
        meta.bytes_before = st.bytes_before as i64;
        meta.bytes_after = st.bytes_after as i64;
    }
    gateway::apply_prompt_style(&mut body, "messages", &gateway::prompt_style(&state));

    let (targets, combo) = match gateway::resolve_targets(&state, &model) {
        Ok(v) => v,
        Err(e) => {
            meta.status = "error".into();
            meta.error = e.clone();
            meta.error_category = "not_found".into();
            meta.finalize();
            gateway::record_ledger(&state, &meta);
            return anthropic_error(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
        }
    };
    meta.combo = combo;
    let mut attempts = 0i64;
    for t in targets {
        attempts += 1;
        meta.attempts = attempts;
        meta.provider = t.provider_key.clone();
        if t.format == "anthropic-messages" {
            let mut payload = body.clone();
            payload["model"] = json!(t.model_id);
            payload["stream"] = json!(stream);
            let url = gateway::upstream_url(&t, "messages");
            let req = gateway::http_client()
                .post(&url)
                .header(CONTENT_TYPE, "application/json")
                .json(&payload);
            let req = gateway::apply_upstream_headers(req, &t, "messages");
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("上游请求失败: {e}");
                    last_status = 502;
                    continue;
                }
            };
            let status = resp.status();
            if !status.is_success() {
                let code = status.as_u16();
                let text = resp.text().await.unwrap_or_default();
                last_err = upstream_error_message(code, &text);
                last_status = code;
                continue;
            }
            if !stream {
                let text = resp.text().await.unwrap_or_default();
                let v: Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(_) => {
                        last_err = "上游返回非 JSON".into();
                        last_status = 502;
                        continue;
                    }
                };
                if v.get("type").and_then(|t| t.as_str()) == Some("error") {
                    last_err = format!("上游错误: {v}");
                    last_status = 502;
                    continue;
                }
                let (pt, ct, tt) = extract_usage(&v);
                meta.prompt_tokens = pt;
                meta.completion_tokens = ct;
                meta.total_tokens = tt;
                meta.finalize();
                gateway::record_ledger(&state, &meta);
                return json_response(StatusCode::OK, &v);
            }
            let upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>> =
                Box::pin(resp.bytes_stream());
            match prime_chat_stream(upstream).await {
                Ok((upstream, pending, acc, first_at)) => {
                    if let Some(at) = first_at {
                        meta.ttft_ms = at;
                    }
                    let out =
                        passthrough_stream(state.clone(), upstream, pending, acc, meta.clone());
                    return sse_response(Body::from_stream(out));
                }
                Err(e) => {
                    last_err = e;
                    last_status = 502;
                    continue;
                }
            }
        }
        if t.format == "openai-chat" {
            let payload = anthropic_to_chat(&body, &t.model_id, stream);
            let url = gateway::upstream_url(&t, "chat");
            let req = gateway::http_client()
                .post(&url)
                .header(CONTENT_TYPE, "application/json")
                .json(&payload);
            let req = gateway::apply_upstream_headers(req, &t, "chat");
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("上游请求失败: {e}");
                    last_status = 502;
                    continue;
                }
            };
            let status = resp.status();
            if !status.is_success() {
                let code = status.as_u16();
                let text = resp.text().await.unwrap_or_default();
                last_err = upstream_error_message(code, &text);
                last_status = code;
                continue;
            }
            if !stream {
                let text = resp.text().await.unwrap_or_default();
                let v: Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(_) => {
                        last_err = "上游返回非 JSON".into();
                        last_status = 502;
                        continue;
                    }
                };
                if v.get("error").is_some() {
                    last_err = format!("上游错误: {}", v["error"]);
                    last_status = 502;
                    continue;
                }
                let (pt, ct, tt) = extract_usage(&v);
                meta.prompt_tokens = pt;
                meta.completion_tokens = ct;
                meta.total_tokens = tt;
                meta.finalize();
                gateway::record_ledger(&state, &meta);
                return json_response(StatusCode::OK, &chat_to_anthropic(&v, &model));
            }
            let upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>> =
                Box::pin(resp.bytes_stream());
            let out =
                anthropic_stream_from_openai(state.clone(), upstream, model.clone(), meta.clone());
            return sse_response(Body::from_stream(out));
        }
        last_err = format!(
            "渠道 {} 的协议 {} 不支持 /v1/messages",
            t.provider_key, t.format
        );
        last_status = 400;
    }
    meta.status = "error".into();
    meta.error = last_err.clone();
    meta.error_category = gateway::classify_error(last_status, &last_err).into();
    meta.finalize();
    gateway::record_ledger(&state, &meta);
    anthropic_error(
        StatusCode::from_u16(last_status).unwrap_or(StatusCode::BAD_GATEWAY),
        "api_error",
        &last_err,
    )
}

fn anth_event(name: &str, data: Value) -> Bytes {
    Bytes::from(format!(
        "event: {name}\ndata: {}\n\n",
        crate::redact::sanitize_text(&data.to_string())
    ))
}

/// 把 OpenAI Chat 流式 SSE 增量翻译为 Anthropic Messages SSE 事件流。
fn anthropic_stream_from_openai(
    state: AppState,
    upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    model: String,
    meta: LedgerMeta,
) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static {
    let st = AnthSt {
        upstream,
        buf: String::new(),
        out: VecDeque::new(),
        started: false,
        finished: false,
        next_index: 0,
        open_text: None,
        open_thinking: None,
        tool_blocks: HashMap::new(),
        stop_reason: "end_turn".into(),
        model,
        acc: String::new(),
        meta,
        state,
        first_seen: false,
    };
    stream::unfold(st, |mut c| async move {
        loop {
            if let Some(b) = c.out.pop_front() {
                return Some((Ok::<Bytes, std::io::Error>(b), c));
            }
            if c.finished {
                return None;
            }
            if !c.started {
                c.started = true;
                let id = new_id("msg_");
                let model = c.model.clone();
                c.out.push_back(anth_event(
                    "message_start",
                    json!({"type": "message_start", "message": {"id": id, "type": "message", "role": "assistant", "model": model, "content": [], "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 0, "output_tokens": 0}}}),
                ));
                continue;
            }
            match c.upstream.next().await {
                Some(Ok(chunk)) => {
                    let txt = String::from_utf8_lossy(&chunk).to_string();
                    c.acc.push_str(&txt);
                    c.buf.push_str(&txt);
                    while let Some(pos) = c.buf.find('\n') {
                        let line = c.buf[..pos].trim_end_matches('\r').to_string();
                        c.buf.drain(..pos + 1);
                        process_openai_sse_line(&mut c, &line);
                        if c.finished {
                            break;
                        }
                    }
                    continue;
                }
                Some(Err(e)) => {
                    c.out.push_back(anth_event(
                        "error",
                        json!({"type": "error", "error": {"type": "api_error", "message": format!("上游流中断: {e}")}}),
                    ));
                    c.meta.status = "error".into();
                    c.meta.error = format!("上游流中断: {e}");
                    c.meta.error_category = "network".into();
                    anth_finish(&mut c);
                    continue;
                }
                None => {
                    if !c.buf.is_empty() {
                        let line = std::mem::take(&mut c.buf);
                        process_openai_sse_line(&mut c, line.trim_end_matches('\r'));
                    }
                    anth_finish(&mut c);
                    continue;
                }
            }
        }
    })
}

struct AnthSt {
    upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    buf: String,
    out: VecDeque<Bytes>,
    started: bool,
    finished: bool,
    next_index: usize,
    open_text: Option<usize>,
    open_thinking: Option<usize>,
    tool_blocks: HashMap<usize, usize>,
    stop_reason: String,
    model: String,
    acc: String,
    meta: LedgerMeta,
    state: AppState,
    first_seen: bool,
}

fn anth_mark_content(c: &mut AnthSt) {
    if !c.first_seen {
        c.first_seen = true;
        if c.meta.ttft_ms == 0 {
            c.meta.ttft_ms = c.meta.started.elapsed().as_millis() as i64;
        }
    }
}

fn anth_close_blocks(c: &mut AnthSt) {
    if let Some(i) = c.open_text.take() {
        c.out.push_back(anth_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": i}),
        ));
    }
    if let Some(i) = c.open_thinking.take() {
        c.out.push_back(anth_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": i}),
        ));
    }
    let keys: Vec<usize> = c.tool_blocks.keys().cloned().collect();
    for k in keys {
        if let Some(i) = c.tool_blocks.remove(&k) {
            c.out.push_back(anth_event(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": i}),
            ));
        }
    }
}

fn anth_ensure_thinking(c: &mut AnthSt, text: &str) {
    anth_mark_content(c);
    if c.open_thinking.is_none() {
        let idx = c.next_index;
        c.next_index += 1;
        c.open_thinking = Some(idx);
        c.out.push_back(anth_event(
            "content_block_start",
            json!({"type": "content_block_start", "index": idx, "content_block": {"type": "thinking", "thinking": ""}}),
        ));
    }
    let idx = c.open_thinking.unwrap_or(0);
    c.out.push_back(anth_event(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": idx, "delta": {"type": "thinking_delta", "thinking": text}}),
    ));
}

fn anth_ensure_text(c: &mut AnthSt, text: &str) {
    anth_mark_content(c);
    if let Some(i) = c.open_thinking.take() {
        c.out.push_back(anth_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": i}),
        ));
    }
    if c.open_text.is_none() {
        let idx = c.next_index;
        c.next_index += 1;
        c.open_text = Some(idx);
        c.out.push_back(anth_event(
            "content_block_start",
            json!({"type": "content_block_start", "index": idx, "content_block": {"type": "text", "text": ""}}),
        ));
    }
    let idx = c.open_text.unwrap_or(0);
    c.out.push_back(anth_event(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": idx, "delta": {"type": "text_delta", "text": text}}),
    ));
}

fn anth_tool_delta(c: &mut AnthSt, tc: &Value) {
    anth_mark_content(c);
    let key = tc.get("index").and_then(|x| x.as_i64()).unwrap_or(0) as usize;
    let block_idx = if let Some(i) = c.tool_blocks.get(&key) {
        *i
    } else {
        if let Some(i) = c.open_thinking.take() {
            c.out.push_back(anth_event(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": i}),
            ));
        }
        if let Some(i) = c.open_text.take() {
            c.out.push_back(anth_event(
                "content_block_stop",
                json!({"type": "content_block_stop", "index": i}),
            ));
        }
        let idx = c.next_index;
        c.next_index += 1;
        c.tool_blocks.insert(key, idx);
        let id = tc["id"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| new_id("toolu_"));
        let name = tc["function"]["name"].as_str().unwrap_or("");
        c.out.push_back(anth_event(
            "content_block_start",
            json!({"type": "content_block_start", "index": idx, "content_block": {"type": "tool_use", "id": id, "name": name, "input": {}}}),
        ));
        idx
    };
    if let Some(args) = tc["function"]["arguments"].as_str() {
        if !args.is_empty() {
            c.out.push_back(anth_event(
                "content_block_delta",
                json!({"type": "content_block_delta", "index": block_idx, "delta": {"type": "input_json_delta", "partial_json": args}}),
            ));
        }
    }
}

fn anth_finish(c: &mut AnthSt) {
    if c.finished {
        return;
    }
    anth_close_blocks(c);
    let stop = c.stop_reason.clone();
    let (pt, ct, tt) = parse_usage_sse(&c.acc);
    c.out.push_back(anth_event(
        "message_delta",
        json!({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": null}, "usage": {"output_tokens": ct}}),
    ));
    c.out
        .push_back(anth_event("message_stop", json!({"type": "message_stop"})));
    c.finished = true;
    if pt > 0 || ct > 0 {
        c.meta.prompt_tokens = pt;
        c.meta.completion_tokens = ct;
        c.meta.total_tokens = tt;
    }
    c.meta.finalize();
    gateway::record_ledger(&c.state, &c.meta);
}

fn process_openai_sse_line(c: &mut AnthSt, line: &str) {
    let l = line.trim();
    let Some(data) = l.strip_prefix("data:") else {
        return;
    };
    let d = data.trim();
    if d.is_empty() {
        return;
    }
    if d == "[DONE]" {
        anth_finish(c);
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(d) else {
        return;
    };
    if let Some(choices) = v.get("choices").and_then(|x| x.as_array()) {
        for ch in choices {
            if let Some(delta) = ch.get("delta") {
                if let Some(rc) = delta
                    .get("reasoning_content")
                    .and_then(|x| x.as_str())
                    .or_else(|| delta.get("reasoning").and_then(|x| x.as_str()))
                {
                    if !rc.is_empty() {
                        anth_ensure_thinking(c, rc);
                    }
                }
                if let Some(txt) = delta.get("content").and_then(|x| x.as_str()) {
                    if !txt.is_empty() {
                        anth_ensure_text(c, txt);
                    }
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(|x| x.as_array()) {
                    for tc in tcs {
                        anth_tool_delta(c, tc);
                    }
                }
            }
            if let Some(fr) = ch.get("finish_reason").and_then(|x| x.as_str()) {
                c.stop_reason = map_stop_reason(fr).to_string();
            }
        }
    }
}

// ==================== /v1/responses（仅 openai-responses 渠道直通） ====================

pub async fn v1_responses(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    if let Err(r) = authorize(&state, &headers) {
        return r;
    }
    let model = body["model"].as_str().unwrap_or("").trim().to_string();
    if model.is_empty() {
        return gateway_error(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "缺少 model 字段",
        );
    }
    let stream = body["stream"].as_bool().unwrap_or(false);
    let mut meta = LedgerMeta::new(&model, "responses", stream);
    if gateway::token_saver_enabled(&state) {
        let st = gateway::compress_request_body(&mut body, "responses");
        meta.compressed_blocks = st.blocks as i64;
        meta.bytes_before = st.bytes_before as i64;
        meta.bytes_after = st.bytes_after as i64;
    }
    gateway::apply_prompt_style(&mut body, "responses", &gateway::prompt_style(&state));
    let (targets, combo) = match gateway::resolve_targets(&state, &model) {
        Ok(v) => v,
        Err(e) => {
            meta.status = "error".into();
            meta.error = e.clone();
            meta.error_category = "not_found".into();
            meta.finalize();
            gateway::record_ledger(&state, &meta);
            return gateway_error(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
        }
    };
    meta.combo = combo;
    let mut last_err = String::new();
    let mut last_status = 502u16;
    let mut attempts = 0i64;
    for t in targets {
        attempts += 1;
        meta.attempts = attempts;
        meta.provider = t.provider_key.clone();
        if t.format != "openai-responses" {
            last_err = format!(
                "渠道 {} 使用 {} 协议，/v1/responses 仅直通 openai-responses 渠道（请改用 /v1/chat/completions 或 /v1/messages）",
                t.provider_key, t.format
            );
            last_status = 400;
            continue;
        }
        let mut payload = body.clone();
        payload["model"] = json!(t.model_id);
        payload["stream"] = json!(stream);
        let url = gateway::upstream_url(&t, "responses");
        let req = gateway::http_client()
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .json(&payload);
        let req = gateway::apply_upstream_headers(req, &t, "responses");
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("上游请求失败: {e}");
                last_status = 502;
                continue;
            }
        };
        let status = resp.status();
        if !status.is_success() {
            let code = status.as_u16();
            let text = resp.text().await.unwrap_or_default();
            last_err = upstream_error_message(code, &text);
            last_status = code;
            continue;
        }
        if !stream {
            let text = resp.text().await.unwrap_or_default();
            let v: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => {
                    last_err = "上游返回非 JSON".into();
                    last_status = 502;
                    continue;
                }
            };
            let (pt, ct, tt) = extract_usage(&v);
            meta.prompt_tokens = pt;
            meta.completion_tokens = ct;
            meta.total_tokens = tt;
            meta.finalize();
            gateway::record_ledger(&state, &meta);
            return json_response(StatusCode::OK, &v);
        }
        let upstream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>> =
            Box::pin(resp.bytes_stream());
        match prime_chat_stream(upstream).await {
            Ok((upstream, pending, acc, first_at)) => {
                if let Some(at) = first_at {
                    meta.ttft_ms = at;
                }
                let out = passthrough_stream(state.clone(), upstream, pending, acc, meta.clone());
                return sse_response(Body::from_stream(out));
            }
            Err(e) => {
                last_err = e;
                last_status = 502;
                continue;
            }
        }
    }
    meta.status = "error".into();
    meta.error = last_err.clone();
    meta.error_category = gateway::classify_error(last_status, &last_err).into();
    meta.finalize();
    gateway::record_ledger(&state, &meta);
    gateway_error(
        StatusCode::from_u16(last_status).unwrap_or(StatusCode::BAD_GATEWAY),
        "upstream_error",
        &last_err,
    )
}
