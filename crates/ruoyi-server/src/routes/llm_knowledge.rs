//! LLM 厂商知识层 HTTP 接口（对齐 `/api/llm/{presets,model-meta,url-hint,models,check,probe}`）。
//! 全部挂载在 /business/llm/* 下，沿用管理面鉴权。

use axum::Json;
use axum::extract::{Extension, Query, State};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use ruoyi_core::response::RuoYi;

use crate::auth::CurrentUser;
use crate::llm_knowledge as k;
use crate::state::AppState;
use crate::util::{ApiResp, body_str, json_ok};

/// GET /business/llm/presets — 32 个厂商预设
pub async fn llm_presets(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let _ = state;
    json_ok(RuoYi::ok_data(json!({ "presets": k::presets() })))
}

/// GET /business/llm/model-meta?model=xxx&format=openai
pub async fn llm_model_meta(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let _ = state;
    let model = q.get("model").cloned().unwrap_or_default();
    let format = q.get("format").cloned().unwrap_or_else(|| "openai".into());
    json_ok(RuoYi::ok_data(k::model_meta(&model, &format)))
}

/// POST /business/llm/url-hint — 纯本地归一与协议建议
pub async fn llm_url_hint(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let _ = state;
    let format = first_str(&body, &["format", "provider"]);
    let base = first_str(&body, &["baseUrl", "base_url"]).replace("\\/", "/");
    let model = body_str(&body, "model");
    json_ok(RuoYi::ok_data(k::url_hint(&format, &base, &model)))
}

fn first_str(body: &Value, keys: &[&str]) -> String {
    for key in keys {
        let v = body_str(body, key);
        if !v.is_empty() {
            return v;
        }
    }
    String::new()
}

#[derive(Default)]
struct FetchReq {
    format: String,
    base_url: String,
    api_key: String,
    proxy: String,
    user_agent: String,
    preset_id: String,
    session_header_key: String,
    strip_history_thinking: bool,
}

/// 解析请求体（兼容 camelCase / snake_case），并用 profileId 兜底 Key/UA/代理等
/// （对齐 decodeModelsReq：表单输入优先，其次取已存配置）。
fn parse_fetch_req(state: &AppState, body: &Value) -> FetchReq {
    let mut r = FetchReq {
        format: first_str(body, &["format", "provider"]),
        base_url: first_str(body, &["baseUrl", "base_url"]),
        api_key: first_str(body, &["apiKey", "api_key"]),
        proxy: first_str(body, &["proxy"]),
        user_agent: first_str(body, &["userAgent", "user_agent"]),
        preset_id: first_str(body, &["presetId", "preset_id"]),
        session_header_key: first_str(body, &["sessionHeaderKey", "session_header_key"]),
        strip_history_thinking: body
            .get("stripHistoryThinking")
            .or_else(|| body.get("strip_history_thinking"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };
    let pid = body
        .get("profileId")
        .or_else(|| body.get("profile_id"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if pid > 0 {
        if let Ok(Some(p)) = state.db.get_llm_profile(pid) {
            if r.api_key.is_empty() {
                r.api_key = crate::secret::decrypt(&state.config, &p.api_key);
            }
            if r.user_agent.is_empty() {
                r.user_agent = p.user_agent;
            }
            if r.proxy.is_empty() {
                r.proxy = p.proxy;
            }
            if r.base_url.is_empty() {
                r.base_url = p.base_url;
            }
            if r.format.is_empty() {
                r.format = p.format;
            }
            if r.session_header_key.is_empty() {
                r.session_header_key = p.session_header_key;
            }
            if p.strip_history_thinking {
                r.strip_history_thinking = true;
            }
        }
    }
    if r.format.trim().is_empty() {
        r.format = "openai".into();
    }
    r
}

fn build_client(proxy: &str, timeout_secs: u64) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(timeout_secs));
    let p = proxy.trim();
    if !p.is_empty() {
        let proxy = reqwest::Proxy::all(p).map_err(|e| format!("非法代理地址 {p}: {e}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("构建 HTTP 客户端失败: {e}"))
}

/// POST /business/llm/models — 在线拉取模型列表，失败回退厂商预置（对齐 pgListModels / fetchProviderModels）。
pub async fn llm_models(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let req = parse_fetch_req(&state, &body);
    let fallback = k::preset_models(&req.preset_id);
    let key = req.api_key.trim();
    if key.is_empty() {
        if !fallback.is_empty() {
            return json_ok(RuoYi::ok_data(json!({
                "ok": true,
                "models": fallback,
                "source": "preset",
                "note": "未提供 API Key，已显示厂商预置模型"
            })));
        }
        return json_ok(RuoYi::ok_data(
            json!({ "ok": false, "models": [], "error": "未提供 API Key" }),
        ));
    }
    let res = k::fetch_models(&req.format, &req.base_url, key, &req.proxy, &req.user_agent).await;
    if !res.models.is_empty() {
        return json_ok(RuoYi::ok_data(json!({
            "ok": true,
            "models": res.models,
            "source": "fetched"
        })));
    }
    let err = k::sanitize_error(&res.error, key);
    let err = if err.is_empty() {
        "未获取到模型列表".to_string()
    } else {
        err
    };
    if !fallback.is_empty() {
        return json_ok(RuoYi::ok_data(json!({
            "ok": true,
            "models": fallback,
            "source": "preset",
            "note": format!("在线拉取失败（{err}），已显示预置模型")
        })));
    }
    json_ok(RuoYi::ok_data(
        json!({ "ok": false, "models": [], "error": err }),
    ))
}

/// POST /business/llm/check — 连通分诊（拉模型列表 + 错误分类讲人话，对齐 llmCheck）。
pub async fn llm_check(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let req = parse_fetch_req(&state, &body);
    let key = req.api_key.trim();
    if key.is_empty() {
        return json_ok(RuoYi::ok_data(json!({
            "ok": false,
            "status_class": "missing_key",
            "error_human": "还没有填写 API Key：在第 2 步粘贴厂商给你的 Key 后重试。"
        })));
    }
    let started = Instant::now();
    let res = k::fetch_models(&req.format, &req.base_url, key, &req.proxy, &req.user_agent).await;
    let latency = started.elapsed().as_millis() as i64;
    if !res.models.is_empty() {
        return json_ok(RuoYi::ok_data(json!({
            "ok": true,
            "status_class": "ok",
            "models": res.models,
            "latency_ms": latency
        })));
    }
    let err = k::sanitize_error(&res.error, key);
    let code = if res.status_code > 0 {
        Some(res.status_code)
    } else {
        None
    };
    let (class, human) = k::humanize_check_error(code, &err);
    let mut out = json!({
        "ok": false,
        "status_class": class,
        "error_human": human,
        "latency_ms": latency
    });
    if !err.is_empty() && err != "all candidates returned empty lists" {
        out["error"] = json!(err);
    }
    json_ok(RuoYi::ok_data(out))
}

/// 真实发起一次最小 chat 请求（探测专用，对齐 llmProbeChat）。
async fn probe_chat(
    format: &str,
    base: &str,
    api_key: &str,
    model: &str,
    proxy: &str,
    user_agent: &str,
    session_header_key: &str,
) -> (bool, String) {
    let client = match build_client(proxy, 12) {
        Ok(c) => c,
        Err(e) => return (false, e),
    };
    let fmt = k::normalize_format(format);
    let b = base.trim().trim_end_matches('/');
    let (url, body) = if fmt == "anthropic" {
        (
            format!("{b}/v1/messages"),
            json!({
                "model": model,
                "max_tokens": 8,
                "messages": [{"role": "user", "content": "ping"}]
            }),
        )
    } else {
        (
            format!("{b}/chat/completions"),
            json!({
                "model": model,
                "max_tokens": 8,
                "stream": false,
                "messages": [{"role": "user", "content": "ping"}]
            }),
        )
    };
    let mut req = client.post(&url).json(&body);
    if fmt == "anthropic" {
        req = req
            .header("x-api-key", api_key)
            .header("anthropic-version", "2023-06-01");
    } else {
        req = req.header("Authorization", format!("Bearer {api_key}"));
    }
    if !user_agent.trim().is_empty() {
        req = req.header("User-Agent", user_agent.trim());
    }
    if !session_header_key.trim().is_empty() {
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(session_header_key.trim().as_bytes()),
            reqwest::header::HeaderValue::from_str(&uuid::Uuid::new_v4().to_string()),
        ) {
            req = req.header(name, val);
        }
    }
    match req.send().await {
        Ok(resp) => {
            let ok_status = resp.status().is_success();
            let code = resp.status().as_u16() as i64;
            let text = resp.text().await.unwrap_or_default();
            if ok_status {
                (true, String::new())
            } else {
                let snippet: String = text.chars().take(200).collect();
                (
                    false,
                    k::sanitize_error(&format!("HTTP {code}: {snippet}"), api_key),
                )
            }
        }
        Err(e) => (false, k::sanitize_error(&e.to_string(), api_key)),
    }
}

/// POST /business/llm/probe — 自动探测可用组合（当前协议 + 备选协议 + 归一地址 + chat 实测）
/// 纯只读，不发写库；最多 4 组模型探测 + 2 组 chat 实测，返回最佳组合供前端一键修正。
pub async fn llm_probe(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let req = parse_fetch_req(&state, &body);
    let key = req.api_key.trim().to_string();
    let model = body_str(&body, "model");
    let primary = match req.format.trim().to_lowercase().as_str() {
        "openai" | "openai-responses" => req.format.trim().to_lowercase(),
        _ => "anthropic".to_string(),
    };
    let base = k::default_base_url(&primary, &req.base_url);
    let norm = k::normalize_base_url(&primary, &base);
    let normalized = norm
        .get("normalized")
        .and_then(|v| v.as_str())
        .unwrap_or(&base)
        .trim_end_matches('/')
        .to_string();

    let mut combos: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |provider: &str, b: &str| {
        let b = b.trim().trim_end_matches('/').to_string();
        let k = format!("{provider}|{b}");
        if !b.is_empty() && seen.insert(k) && combos.len() < 4 {
            combos.push((provider.to_string(), b));
        }
    };
    for b in k::base_candidates(&primary, &base).into_iter().take(2) {
        add(&primary, &b);
    }
    let (suggested, _) = k::protocol_hint(&primary, &base, &model);
    if !suggested.is_empty() && suggested != primary {
        if let Some(b) = k::base_candidates(&suggested, &base).into_iter().next() {
            add(&suggested, &b);
        }
    }

    let mut attempts: Vec<Value> = Vec::new();
    let mut models_ok: Vec<(String, String)> = Vec::new();
    for (provider, b) in &combos {
        let res = k::fetch_models_at(provider, b, &key, &req.proxy, &req.user_agent).await;
        let ok = !res.models.is_empty();
        if ok {
            models_ok.push((provider.clone(), b.clone()));
        }
        let mut attempt = json!({
            "provider": provider,
            "base_url": b,
            "stage": "models",
            "ok": ok,
            "reachable": res.reachable,
            "models_count": res.models.len()
        });
        if !ok {
            let err = k::sanitize_error(&res.error, &key);
            let code = if res.status_code > 0 {
                Some(res.status_code)
            } else {
                None
            };
            let (class, human) = k::humanize_check_error(code, &err);
            attempt["error_class"] = json!(class);
            attempt["error"] = json!(if human.is_empty() { err } else { human });
            if res.status_code > 0 {
                attempt["status_code"] = json!(res.status_code);
            }
        }
        attempts.push(attempt);
    }

    // 有些网关不开放 /models，但 chat 可用：模型列表可达的组合优先，其次按顺序实测 chat
    let mut test_order: Vec<(String, String)> = models_ok.clone();
    for c in &combos {
        if !test_order.contains(c) {
            test_order.push(c.clone());
        }
    }
    let mut best: Option<Value> = None;
    if !model.trim().is_empty() && !key.is_empty() {
        for (provider, b) in test_order.iter().take(2) {
            let started = Instant::now();
            let (ok, err) = probe_chat(
                provider,
                b,
                &key,
                model.trim(),
                &req.proxy,
                &req.user_agent,
                &req.session_header_key,
            )
            .await;
            let mut attempt = json!({
                "provider": provider,
                "base_url": b,
                "stage": "chat",
                "ok": ok
            });
            if !ok {
                attempt["error_class"] = json!("chat_failed");
                attempt["error"] = json!(err);
            } else {
                best = Some(json!({
                    "provider": provider,
                    "base_url": b,
                    "latency_ms": started.elapsed().as_millis() as i64,
                    "reply": ""
                }));
            }
            attempts.push(attempt);
            if ok {
                break;
            }
        }
    }
    if model.trim().is_empty() {
        if let Some((provider, b)) = models_ok.first() {
            best = Some(json!({
                "provider": provider,
                "base_url": b,
                "latency_ms": 0,
                "reply": ""
            }));
        }
    }
    let ok = best.is_some();
    let best_val = best.unwrap_or_else(|| {
        json!({
            "provider": primary,
            "base_url": normalized,
            "latency_ms": 0,
            "reply": ""
        })
    });
    let suggestion = if ok {
        let bp = best_val["provider"].as_str().unwrap_or("");
        let bb = best_val["base_url"].as_str().unwrap_or("");
        if bp != primary || bb != normalized {
            Some(json!({
                "provider": bp,
                "base_url": bb,
                "reason": "探测到可用组合"
            }))
        } else {
            None
        }
    } else {
        None
    };
    json_ok(RuoYi::ok_data(json!({
        "ok": ok,
        "normalized": normalized,
        "best": best_val,
        "attempts": attempts,
        "suggestion": suggestion,
        "model": model,
    })))
}
