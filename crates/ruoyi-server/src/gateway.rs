//! 模型网关核心（OFM `dsh-our-free-model` 能力移植，MIT）：
//! - 聚合渠道注册表（122 家提供商，`assets/ofm/registry.json`）+ 免费车道（Kilo / OpenCode）
//! - 组合降级链（`combo:<name>`：fallback / round-robin / smart / usage / pace）
//! - 省 Token：工具输出压缩（RTK 风格过滤器）、提示词瘦身、五个本地应答
//! - 请求账本（延迟 / 首字 / 速度 / token / 压缩统计）与用量聚合
//!
//! 本模块只放纯逻辑与数据访问；HTTP 处理器在 `routes::gateway`。

use crate::state::AppState;
use once_cell::sync::Lazy;
use regex::Regex;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use ruoyi_store::db::StoreError;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const REGISTRY_JSON: &str = include_str!("../assets/ofm/registry.json");

/// OFM 聚合渠道注册表（122 家，含分类 / 认证 / 线协议 / 模型清单）。
pub fn registry() -> &'static Vec<Value> {
    static R: Lazy<Vec<Value>> =
        Lazy::new(|| serde_json::from_str(REGISTRY_JSON).unwrap_or_default());
    &R
}

/// 两条公开免密免费车道（不属于聚合注册表，单独定义）。
pub fn free_lane_defs() -> Vec<Value> {
    vec![
        json!({
            "id": "kilo_free",
            "name": "Kilo 免费池",
            "category": "free",
            "baseUrl": "https://api.kilo.ai/api/gateway",
            "format": "openai-chat",
            "modelsUrl": "https://api.kilo.ai/api/gateway/models",
            "local": false,
            "auth": { "kind": "none" },
            "notes": "Kilo AI 公共免费网关，无需账号或 Key；上游声明 prompt 可能被记录用于改进服务，请勿发送敏感内容",
            "website": "https://kilo.ai/",
            "models": [{ "id": "kilo-auto/free" }]
        }),
        json!({
            "id": "opencode_free",
            "name": "OpenCode 免费车道",
            "category": "free",
            "baseUrl": "https://opencode.ai/inference/v1",
            "format": "openai-chat",
            "modelsUrl": "https://opencode.ai/inference/v1/models",
            "local": false,
            "auth": { "kind": "none" },
            "notes": "OpenCode 免密网关，无需账号或 Key；上游按出口 IP 计免费配额，超限返回 429",
            "website": "https://opencode.ai/",
            "models": []
        }),
    ]
}

/// 全量渠道定义：注册表 + 免费车道。
pub fn provider_defs() -> Vec<Value> {
    let mut out = registry().clone();
    out.extend(free_lane_defs());
    out
}

pub fn provider_def(key: &str) -> Option<Value> {
    provider_defs()
        .into_iter()
        .find(|p| p["id"].as_str() == Some(key))
}

// ==================== 网关设置 ====================

pub const SET_ENABLED: &str = "gateway.enabled";
pub const SET_TOKEN_SAVER: &str = "gateway.tokenSaver";
pub const SET_PROMPT_STYLE: &str = "gateway.promptStyle";
pub const SET_LOCAL: &str = "gateway.local";

pub fn gw_get(state: &AppState, key: &str, default: &str) -> String {
    state
        .db
        .query_one(
            "SELECT setting_value AS v FROM biz_gateway_setting WHERE setting_key = ?",
            &[json!(key)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["v"].as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| default.to_string())
}

pub fn gw_set(state: &AppState, key: &str, value: &str) -> Result<(), StoreError> {
    state.db.execute(
        "INSERT INTO biz_gateway_setting (setting_key, setting_value) VALUES (?, ?) ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value",
        &[json!(key), json!(value)],
    )?;
    Ok(())
}

pub fn gateway_enabled(state: &AppState) -> bool {
    gw_get(state, SET_ENABLED, "1") != "0"
}

pub fn token_saver_enabled(state: &AppState) -> bool {
    gw_get(state, SET_TOKEN_SAVER, "1") != "0"
}

pub fn prompt_style(state: &AppState) -> String {
    gw_get(state, SET_PROMPT_STYLE, "off")
}

/// 五个本地应答开关（id → 是否启用）。
pub fn local_answers_enabled(state: &AppState) -> HashMap<String, bool> {
    let raw = gw_get(state, SET_LOCAL, "");
    let parsed: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    let mut map = HashMap::new();
    for id in ["quota", "prefix", "title", "suggestion", "filepath"] {
        map.insert(
            id.to_string(),
            parsed.get(id).and_then(|v| v.as_bool()).unwrap_or(true),
        );
    }
    map
}

// ==================== 渠道配置 ====================

#[derive(Clone, Debug)]
pub struct ProviderCfg {
    pub key: String,
    pub name: String,
    pub category: String,
    pub format: String,
    pub base_url: String,
    pub default_base_url: String,
    pub api_key: String,
    pub api_key_hint: String,
    pub enabled: bool,
    pub models: Vec<Value>,
    pub models_override: bool,
    pub models_url: String,
    pub headers: Value,
    pub remark: String,
    pub notes: String,
    pub website: String,
    pub auth_kind: String,
    pub local: bool,
    pub status: String,
    pub last_check: String,
    pub last_error: String,
    pub db_exists: bool,
    pub is_free_lane: bool,
}

pub fn key_hint(key: &str) -> String {
    let k = key.trim();
    if k.len() >= 4 {
        format!("…{}", &k[k.len() - 4..])
    } else {
        String::new()
    }
}

pub fn load_provider(state: &AppState, key: &str) -> Option<ProviderCfg> {
    let def = provider_def(key);
    let row = state
        .db
        .query_one(
            "SELECT provider_id AS id, provider_key AS k, name, category, base_url AS baseUrl, format, api_key AS apiKey, api_key_hint AS apiKeyHint, enabled, models, models_url AS modelsUrl, headers, remark, status, last_check AS lastCheck, last_error AS lastError FROM biz_gateway_provider WHERE provider_key = ?",
            &[json!(key)],
        )
        .ok()
        .flatten();
    if def.is_none() && row.is_none() {
        return None;
    }
    let is_free = key == "kilo_free" || key == "opencode_free";
    let s = |r: &Value, k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let default_base = def
        .as_ref()
        .and_then(|d| d["baseUrl"].as_str())
        .unwrap_or("")
        .to_string();
    let base_url = row
        .as_ref()
        .map(|r| s(r, "baseUrl"))
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default_base.clone());
    let default_format = def
        .as_ref()
        .and_then(|d| d["format"].as_str())
        .unwrap_or("openai-chat")
        .to_string();
    let format = row
        .as_ref()
        .map(|r| s(r, "format"))
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(default_format);
    let row_models: Vec<Value> = row
        .as_ref()
        .and_then(|r| r["models"].as_str())
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let def_models: Vec<Value> = def
        .as_ref()
        .and_then(|d| d["models"].as_array().cloned())
        .unwrap_or_default();
    let models_override = !row_models.is_empty();
    let models = if models_override {
        row_models
    } else {
        def_models
    };
    let stored_key = row.as_ref().map(|r| s(r, "apiKey")).unwrap_or_default();
    let mut api_key = crate::secret::decrypt(&state.config, &stored_key);
    if api_key.is_empty() && key == "opencode_free" {
        api_key = "public".to_string();
    }
    let hint = row
        .as_ref()
        .map(|r| s(r, "apiKeyHint"))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| key_hint(&api_key));
    let enabled = match &row {
        Some(r) => r["enabled"].as_i64().unwrap_or(0) != 0,
        None => is_free,
    };
    let mut headers = def
        .as_ref()
        .and_then(|d| d["headers"].as_object().cloned())
        .unwrap_or_default();
    if let Some(h) = row
        .as_ref()
        .and_then(|r| r["headers"].as_str())
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .and_then(|v| v.as_object().cloned())
    {
        for (k, v) in h {
            headers.insert(k, v);
        }
    }
    let auth_kind = def
        .as_ref()
        .and_then(|d| d["auth"]["kind"].as_str())
        .unwrap_or("apiKey")
        .to_string();
    let models_url = row
        .as_ref()
        .map(|r| s(r, "modelsUrl"))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            def.as_ref()
                .and_then(|d| d["modelsUrl"].as_str())
                .unwrap_or("")
                .to_string()
        });
    Some(ProviderCfg {
        key: key.to_string(),
        name: row
            .as_ref()
            .map(|r| s(r, "name"))
            .filter(|v| !v.is_empty())
            .or_else(|| {
                def.as_ref()
                    .and_then(|d| d["name"].as_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| key.to_string()),
        category: row
            .as_ref()
            .map(|r| s(r, "category"))
            .filter(|v| !v.is_empty())
            .or_else(|| {
                def.as_ref()
                    .and_then(|d| d["category"].as_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| "apikey".to_string()),
        format,
        base_url,
        default_base_url: default_base,
        api_key,
        api_key_hint: hint,
        enabled,
        models,
        models_override,
        models_url,
        headers: Value::Object(headers),
        remark: row.as_ref().map(|r| s(r, "remark")).unwrap_or_default(),
        notes: def
            .as_ref()
            .and_then(|d| d["notes"].as_str())
            .unwrap_or("")
            .to_string(),
        website: def
            .as_ref()
            .and_then(|d| d["website"].as_str())
            .unwrap_or("")
            .to_string(),
        auth_kind,
        local: def
            .as_ref()
            .and_then(|d| d["local"].as_bool())
            .unwrap_or(false),
        status: row
            .as_ref()
            .map(|r| s(r, "status"))
            .unwrap_or_else(|| "unchecked".into()),
        last_check: row.as_ref().map(|r| s(r, "lastCheck")).unwrap_or_default(),
        last_error: row.as_ref().map(|r| s(r, "lastError")).unwrap_or_default(),
        db_exists: row.is_some(),
        is_free_lane: is_free,
    })
}

pub fn is_ready(p: &ProviderCfg) -> bool {
    p.enabled
        && !p.base_url.trim().is_empty()
        && p.auth_kind != "oauth"
        && (!p.api_key.is_empty() || p.auth_kind == "none" || p.local)
        && matches!(
            p.format.as_str(),
            "openai-chat" | "anthropic-messages" | "openai-responses"
        )
}

pub fn list_providers(state: &AppState) -> Vec<ProviderCfg> {
    let mut keys: Vec<String> = provider_defs()
        .iter()
        .filter_map(|d| d["id"].as_str().map(String::from))
        .collect();
    if let Ok(rows) = state.db.query_json(
        "SELECT provider_key AS k FROM biz_gateway_provider ORDER BY provider_id",
        &[],
    ) {
        for r in rows {
            if let Some(k) = r["k"].as_str() {
                if !keys.iter().any(|x| x == k) {
                    keys.push(k.to_string());
                }
            }
        }
    }
    keys.iter()
        .filter_map(|k| load_provider(state, k))
        .collect()
}

pub fn provider_public_view(p: &ProviderCfg) -> Value {
    json!({
        "id": p.key,
        "name": p.name,
        "category": p.category,
        "format": p.format,
        "baseUrl": p.base_url,
        "defaultBaseUrl": p.default_base_url,
        "hasKey": !p.api_key.is_empty(),
        "apiKeyHint": p.api_key_hint,
        "enabled": p.enabled,
        "models": p.models,
        "modelsCount": p.models.len(),
        "modelsUrl": p.models_url,
        "modelsOverride": p.models_override,
        "headers": p.headers,
        "remark": p.remark,
        "notes": p.notes,
        "website": p.website,
        "authKind": p.auth_kind,
        "local": p.local,
        "drivable": p.auth_kind != "oauth",
        "status": p.status,
        "lastCheck": p.last_check,
        "lastError": p.last_error,
        "isFreeLane": p.is_free_lane,
        "ready": is_ready(p),
        "saved": p.db_exists,
    })
}

/// 保存/更新渠道配置。`api_key` 语义：`None` 保留、`Some("")` 清除、`Some("******…")` 保留、其余写入。
pub fn save_provider(
    state: &AppState,
    key: &str,
    name: Option<&str>,
    category: Option<&str>,
    base_url: Option<&str>,
    format: Option<&str>,
    api_key: Option<&str>,
    enabled: Option<bool>,
    models: Option<Vec<Value>>,
    models_url: Option<&str>,
    remark: Option<&str>,
) -> Result<(), StoreError> {
    let cur = load_provider(state, key);
    let def = provider_def(key);
    let existing = state
        .db
        .query_one(
            "SELECT provider_id AS id, api_key AS apiKey, api_key_hint AS apiKeyHint FROM biz_gateway_provider WHERE provider_key = ?",
            &[json!(key)],
        )
        .ok()
        .flatten();
    let old_stored = existing
        .as_ref()
        .and_then(|r| r["apiKey"].as_str())
        .unwrap_or("")
        .to_string();
    let old_hint = existing
        .as_ref()
        .and_then(|r| r["apiKeyHint"].as_str())
        .unwrap_or("")
        .to_string();
    let (stored_key, hint) = match api_key {
        None => (old_stored, old_hint),
        Some(k) => {
            let t = k.trim();
            if t.is_empty() {
                (String::new(), String::new())
            } else if t.starts_with("******") || t.contains("***") {
                (old_stored, old_hint)
            } else {
                (crate::secret::encrypt(&state.config, t), key_hint(t))
            }
        }
    };
    let cur_models = cur
        .as_ref()
        .filter(|c| c.models_override)
        .map(|c| Value::Array(c.models.clone()))
        .unwrap_or_else(|| json!([]));
    let models_json = match models {
        Some(m) => Value::Array(m).to_string(),
        None => cur_models.to_string(),
    };
    let default_base = def
        .as_ref()
        .and_then(|d| d["baseUrl"].as_str())
        .unwrap_or("");
    let base_url_val = base_url.unwrap_or_else(|| {
        cur.as_ref()
            .map(|c| c.base_url.as_str())
            .unwrap_or(default_base)
    });
    let name_val = name
        .filter(|v| !v.trim().is_empty())
        .map(String::from)
        .or_else(|| cur.as_ref().map(|c| c.name.clone()))
        .or_else(|| {
            def.as_ref()
                .and_then(|d| d["name"].as_str())
                .map(String::from)
        })
        .unwrap_or_else(|| key.to_string());
    let cat_val = category
        .filter(|v| !v.trim().is_empty())
        .map(String::from)
        .or_else(|| cur.as_ref().map(|c| c.category.clone()))
        .or_else(|| {
            def.as_ref()
                .and_then(|d| d["category"].as_str())
                .map(String::from)
        })
        .unwrap_or_else(|| "custom".into());
    let fmt_val = format
        .filter(|v| !v.trim().is_empty())
        .map(String::from)
        .or_else(|| cur.as_ref().map(|c| c.format.clone()))
        .unwrap_or_else(|| "openai-chat".into());
    let models_url_val = models_url
        .map(String::from)
        .or_else(|| cur.as_ref().map(|c| c.models_url.clone()))
        .unwrap_or_default();
    let remark_val = remark
        .map(String::from)
        .or_else(|| cur.as_ref().map(|c| c.remark.clone()))
        .unwrap_or_default();
    let enabled_val = match enabled {
        Some(b) => b,
        None => cur.as_ref().map(|c| c.enabled).unwrap_or(false),
    };
    let headers_json = cur
        .as_ref()
        .map(|c| c.headers.to_string())
        .unwrap_or_else(|| "{}".into());
    let now = now_string();
    if existing.is_some() {
        state.db.execute(
            "UPDATE biz_gateway_provider SET name = ?, category = ?, base_url = ?, format = ?, api_key = ?, api_key_hint = ?, enabled = ?, models = ?, models_url = ?, remark = ?, headers = ?, update_time = ? WHERE provider_key = ?",
            &[
                json!(name_val),
                json!(cat_val),
                json!(base_url_val),
                json!(fmt_val),
                json!(stored_key),
                json!(hint),
                json!(enabled_val as i64),
                json!(models_json),
                json!(models_url_val),
                json!(remark_val),
                json!(headers_json),
                json!(now),
                json!(key),
            ],
        )?;
    } else {
        state.db.execute(
            "INSERT INTO biz_gateway_provider (provider_key, name, category, base_url, format, api_key, api_key_hint, enabled, models, models_url, headers, remark, status, last_check, last_error, create_time, update_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unchecked', '', '', ?, ?)",
            &[
                json!(key),
                json!(name_val),
                json!(cat_val),
                json!(base_url_val),
                json!(fmt_val),
                json!(stored_key),
                json!(hint),
                json!(enabled_val as i64),
                json!(models_json),
                json!(models_url_val),
                json!(headers_json),
                json!(remark_val),
                json!(now),
                json!(now),
            ],
        )?;
    }
    Ok(())
}

// ==================== 网关密钥 ====================

/// 校验外部调用方携带的网关密钥（`Authorization: Bearer …` 或 `x-api-key`），返回密钥名称。
pub fn verify_gateway_key(state: &AppState, token: &str) -> Option<String> {
    let t = token.trim();
    if t.is_empty() {
        return None;
    }
    let h = sha256_hex(t.as_bytes());
    let row = state
        .db
        .query_one(
            "SELECT key_id AS id, name FROM biz_gateway_key WHERE key_hash = ? AND enabled = 1",
            &[json!(h)],
        )
        .ok()
        .flatten()?;
    let id = row["id"].as_i64().unwrap_or(0);
    if id > 0 {
        let _ = state.db.execute(
            "UPDATE biz_gateway_key SET last_used = ? WHERE key_id = ?",
            &[json!(now_string()), json!(id)],
        );
    }
    Some(
        row["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("gateway-key")
            .to_string(),
    )
}

// ==================== 组合降级链 ====================

#[derive(Clone, Debug)]
pub struct ComboCfg {
    pub name: String,
    pub members: Vec<String>,
    pub strategy: String,
    pub sticky_rounds: i64,
    pub enabled: bool,
    pub remark: String,
}

pub fn parse_combo_row(r: &Value) -> ComboCfg {
    let members: Vec<String> = r["members"]
        .as_str()
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .or_else(|| r["members"].as_array().cloned().map(Value::Array))
        .and_then(|v| {
            v.as_array().map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
        })
        .unwrap_or_default();
    ComboCfg {
        name: r["name"].as_str().unwrap_or("").to_string(),
        members,
        strategy: r["strategy"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("fallback")
            .to_string(),
        sticky_rounds: r["stickyRounds"].as_i64().unwrap_or(3).clamp(1, 100),
        enabled: r["enabled"].as_i64().unwrap_or(1) != 0,
        remark: r["remark"].as_str().unwrap_or("").to_string(),
    }
}

pub fn list_combos(state: &AppState) -> Vec<ComboCfg> {
    state
        .db
        .query_json(
            "SELECT combo_id AS comboId, name, members, strategy, sticky_rounds AS stickyRounds, enabled, remark, create_time AS createTime, update_time AS updateTime FROM biz_gateway_combo ORDER BY combo_id DESC",
            &[],
        )
        .unwrap_or_default()
        .iter()
        .map(parse_combo_row)
        .collect()
}

pub fn get_combo(state: &AppState, name: &str) -> Option<ComboCfg> {
    state
        .db
        .query_one(
            "SELECT combo_id AS comboId, name, members, strategy, sticky_rounds AS stickyRounds, enabled, remark FROM biz_gateway_combo WHERE name = ?",
            &[json!(name)],
        )
        .ok()
        .flatten()
        .map(|r| parse_combo_row(&r))
}

static RR_COUNTER: Lazy<Mutex<HashMap<String, u64>>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn bump_counter(key: &str) -> u64 {
    let mut m = RR_COUNTER.lock().unwrap_or_else(|e| e.into_inner());
    let e = m.entry(key.to_string()).or_insert(0);
    let v = *e;
    *e += 1;
    v
}

/// 按策略决定组合成员的尝试顺序。
pub fn ordered_members(state: &AppState, combo: &ComboCfg) -> Vec<String> {
    let members = combo.members.clone();
    if members.len() <= 1 {
        return members;
    }
    let n = members.len();
    match combo.strategy.as_str() {
        "fallback" => members,
        "round-robin" => {
            let c = bump_counter(&combo.name);
            let sticky = combo.sticky_rounds.max(1) as u64;
            let start = ((c / sticky) as usize) % n;
            let mut out = members;
            out.rotate_left(start);
            out
        }
        "smart" | "usage" | "pace" => {
            // 健康/用量排序：最近 24h 失败率低、请求少的成员排前；再按粘性轮次轮换起点
            let since = now_ts() - 86400;
            let mut scored: Vec<(usize, f64, i64)> = members
                .iter()
                .enumerate()
                .map(|(i, m)| {
                    let row = state
                        .db
                        .query_one(
                            "SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN status <> 'success' THEN 1 ELSE 0 END),0)::BIGINT AS failed FROM biz_gateway_request WHERE model = ? AND create_ts >= ?",
                            &[json!(m), json!(since)],
                        )
                        .ok()
                        .flatten()
                        .unwrap_or(Value::Null);
                    let total = row["total"].as_i64().unwrap_or(0);
                    let failed = row["failed"].as_i64().unwrap_or(0);
                    let rate = if total > 0 {
                        failed as f64 / total as f64
                    } else {
                        0.0
                    };
                    let penalty = if rate > 0.2 { 1.0 } else { 0.0 };
                    (i, penalty + rate, total)
                })
                .collect();
            scored.sort_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(a.2.cmp(&b.2))
                    .then(a.0.cmp(&b.0))
            });
            let mut ranked: Vec<String> = scored
                .into_iter()
                .map(|(i, _, _)| members[i].clone())
                .collect();
            if combo.strategy == "smart" || combo.strategy == "pace" {
                let c = bump_counter(&combo.name);
                let sticky = combo.sticky_rounds.max(1) as u64;
                let start = ((c / sticky) as usize) % n;
                ranked.rotate_left(start);
            }
            ranked
        }
        _ => members,
    }
}

// ==================== 目标解析 ====================

#[derive(Clone, Debug)]
pub struct Target {
    pub provider_key: String,
    pub provider_name: String,
    pub base_url: String,
    pub format: String,
    pub api_key: String,
    pub model_id: String,
    pub headers: Value,
    pub auth_kind: String,
    pub is_free_lane: bool,
}

pub fn parse_single_target(state: &AppState, model: &str) -> Result<Target, String> {
    let (pkey, mid) = model
        .split_once('/')
        .ok_or_else(|| format!("模型 id 需为 provider/model 形式：{model}"))?;
    if pkey.is_empty() || mid.is_empty() {
        return Err(format!("模型 id 不合法：{model}"));
    }
    let p = load_provider(state, pkey).ok_or_else(|| format!("未知渠道：{pkey}"))?;
    if !p.enabled {
        return Err(format!("渠道 {} 未启用", p.name));
    }
    if p.auth_kind == "oauth" {
        return Err(format!("渠道 {} 使用 OAuth 认证，网关无法直接驱动", p.name));
    }
    if p.base_url.trim().is_empty() {
        return Err(format!("渠道 {} 未配置 Base URL", p.name));
    }
    if p.api_key.is_empty() && p.auth_kind != "none" && !p.local {
        return Err(format!("渠道 {} 未配置 API Key", p.name));
    }
    Ok(Target {
        provider_key: p.key.clone(),
        provider_name: p.name.clone(),
        base_url: p.base_url.clone(),
        format: p.format.clone(),
        api_key: p.api_key.clone(),
        model_id: mid.to_string(),
        headers: p.headers.clone(),
        auth_kind: p.auth_kind.clone(),
        is_free_lane: p.is_free_lane,
    })
}

/// 解析请求模型 → (候选目标列表, 组合名)。`combo:<name>` 展开为按策略排序的成员。
pub fn resolve_targets(state: &AppState, model: &str) -> Result<(Vec<Target>, String), String> {
    if let Some(name) = model.strip_prefix("combo:") {
        let combo = get_combo(state, name).ok_or_else(|| format!("未知组合：{name}"))?;
        if !combo.enabled {
            return Err(format!("组合 {name} 已停用"));
        }
        if combo.members.is_empty() {
            return Err(format!("组合 {name} 没有成员"));
        }
        let ordered = ordered_members(state, &combo);
        let mut targets = Vec::new();
        let mut errs = Vec::new();
        for m in &ordered {
            match parse_single_target(state, m) {
                Ok(t) => targets.push(t),
                Err(e) => errs.push(format!("{m}: {e}")),
            }
        }
        if targets.is_empty() {
            return Err(format!("组合 {name} 的成员均不可用（{}）", errs.join("; ")));
        }
        return Ok((targets, name.to_string()));
    }
    Ok((vec![parse_single_target(state, model)?], String::new()))
}

// ==================== 上游请求辅助 ====================

pub fn http_client() -> &'static reqwest::Client {
    static C: Lazy<reqwest::Client> = Lazy::new(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .connect_timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    });
    &C
}

pub fn upstream_url(t: &Target, kind: &str) -> String {
    let base = t.base_url.trim_end_matches('/');
    match kind {
        "messages" => {
            if base.ends_with("/messages") {
                base.to_string()
            } else {
                format!("{base}/messages")
            }
        }
        "responses" => {
            if base.ends_with("/responses") {
                base.to_string()
            } else {
                format!("{base}/responses")
            }
        }
        _ => {
            if base.ends_with("/chat/completions") {
                base.to_string()
            } else {
                format!("{base}/chat/completions")
            }
        }
    }
}

pub fn apply_upstream_headers(
    mut req: reqwest::RequestBuilder,
    t: &Target,
    kind: &str,
) -> reqwest::RequestBuilder {
    let mut has_auth = false;
    if let Some(obj) = t.headers.as_object() {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                req = req.header(k.as_str(), s);
                if k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("x-api-key") {
                    has_auth = true;
                }
            }
        }
    }
    if !t.api_key.is_empty() && !has_auth {
        if kind == "messages" || t.format == "anthropic-messages" {
            req = req
                .header("x-api-key", &t.api_key)
                .header("anthropic-version", "2023-06-01");
        } else {
            req = req.header("authorization", format!("Bearer {}", t.api_key));
        }
    }
    if t.provider_key == "opencode_free" {
        req = req
            .header("user-agent", "opencode/2.2.3")
            .header("x-opencode-client", "opencode");
    }
    req
}

/// 渠道模型列表 / 探测：GET modelsUrl 或 `{base}/models`。
pub async fn fetch_provider_models(p: &ProviderCfg) -> Result<Vec<Value>, String> {
    let url = if !p.models_url.trim().is_empty() {
        p.models_url.clone()
    } else {
        format!("{}/models", p.base_url.trim_end_matches('/'))
    };
    let t = Target {
        provider_key: p.key.clone(),
        provider_name: p.name.clone(),
        base_url: p.base_url.clone(),
        format: p.format.clone(),
        api_key: p.api_key.clone(),
        model_id: String::new(),
        headers: p.headers.clone(),
        auth_kind: p.auth_kind.clone(),
        is_free_lane: p.is_free_lane,
    };
    let req = apply_upstream_headers(http_client().get(&url), &t, "models");
    let resp = req
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| format!("请求失败: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!(
            "HTTP {}: {}",
            status.as_u16(),
            text.chars().take(300).collect::<String>()
        ));
    }
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("响应不是 JSON: {e}"))?;
    let arr = v
        .get("data")
        .and_then(|d| d.as_array())
        .or_else(|| v.get("models").and_then(|d| d.as_array()))
        .or_else(|| v.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(arr)
}

/// 把上游 `/models` 条目归一化为 `{id,name,contextWindow,vision,reasoning}`。
pub fn normalize_model_entry(m: &Value) -> Option<Value> {
    let id = m
        .get("id")
        .and_then(|v| v.as_str())
        .or_else(|| m.get("name").and_then(|v| v.as_str()))?;
    if id.is_empty() {
        return None;
    }
    let name = m
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(id);
    let ctx = m
        .get("contextWindow")
        .or_else(|| m.get("context_length"))
        .or_else(|| m.get("context_window"))
        .or_else(|| m.get("top_provider").and_then(|t| t.get("context_length")))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let vision = m
        .get("vision")
        .and_then(|v| v.as_bool())
        .or_else(|| {
            m.get("architecture")
                .and_then(|a| a.get("input_modalities"))
                .and_then(|x| x.as_array())
                .map(|arr| arr.iter().any(|s| s.as_str() == Some("image")))
        })
        .or_else(|| {
            m.get("modalities")
                .and_then(|a| a.get("input"))
                .and_then(|x| x.as_array())
                .map(|arr| arr.iter().any(|s| s.as_str() == Some("image")))
        })
        .unwrap_or(false);
    let reasoning = m
        .get("reasoning")
        .and_then(|v| v.as_bool())
        .or_else(|| {
            m.get("supported_parameters")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().any(|s| s.as_str() == Some("reasoning")))
        })
        .unwrap_or(false);
    let mut out = json!({
        "id": id,
        "name": name,
        "contextWindow": if ctx > 0 { json!(ctx) } else { Value::Null },
        "vision": vision,
        "reasoning": reasoning,
    });
    if let Some(b) = m.get("isFree").and_then(|v| v.as_bool()) {
        out["free"] = json!(b);
    }
    if let Some(b) = m.get("mayTrainOnYourPrompts").and_then(|v| v.as_bool()) {
        out["mayTrainOnYourPrompts"] = json!(b);
    }
    Some(out)
}

fn model_is_free(m: &Value) -> bool {
    if m.get("isFree").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    if let Some(id) = m.get("id").and_then(|v| v.as_str()) {
        if id.to_lowercase().contains("free") {
            return true;
        }
    }
    // OpenCode: cost.text.input.price == 0 或 pricing.prompt == "0"
    if let Some(price) = m
        .get("cost")
        .and_then(|c| c.get("text"))
        .and_then(|t| t.get("input"))
        .and_then(|i| i.get("price"))
        .and_then(|p| p.as_f64())
    {
        return price <= 0.0;
    }
    if let Some(price) = m
        .get("pricing")
        .and_then(|p| p.get("prompt"))
        .and_then(|p| p.as_str())
    {
        if let Ok(v) = price.parse::<f64>() {
            return v <= 0.0;
        }
    }
    false
}

/// 刷新免费车道的上游模型清单（Kilo 免费池 / OpenCode 免密网关），落库并启用。
pub async fn refresh_free_lanes(state: &AppState) -> Value {
    let mut results = Vec::new();
    for key in ["kilo_free", "opencode_free"] {
        let Some(p) = load_provider(state, key) else {
            continue;
        };
        match fetch_provider_models(&p).await {
            Ok(list) => {
                let mut models: Vec<Value> = list
                    .iter()
                    .filter(|m| model_is_free(m))
                    .filter_map(normalize_model_entry)
                    .collect();
                models.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
                models.dedup_by(|a, b| a["id"] == b["id"]);
                if models.is_empty() {
                    // 上游没有返回免费模型时保留已有清单
                    models = p.models.clone();
                }
                let now = now_string();
                let exists = state
                    .db
                    .query_i64(
                        "SELECT COUNT(*) FROM biz_gateway_provider WHERE provider_key = ?",
                        &[json!(key)],
                    )
                    .unwrap_or(0)
                    > 0;
                if exists {
                    let _ = state.db.execute(
                        "UPDATE biz_gateway_provider SET models = ?, enabled = 1, status = 'ok', last_check = ?, last_error = '', update_time = ? WHERE provider_key = ?",
                        &[json!(Value::Array(models.clone()).to_string()), json!(now), json!(now), json!(key)],
                    );
                } else {
                    let _ = save_provider(
                        state,
                        key,
                        Some(&p.name),
                        Some("free"),
                        Some(&p.base_url),
                        Some("openai-chat"),
                        None,
                        Some(true),
                        Some(models.clone()),
                        Some(&p.models_url),
                        Some(&p.remark),
                    );
                    let _ = state.db.execute(
                        "UPDATE biz_gateway_provider SET status = 'ok', last_check = ?, last_error = '' WHERE provider_key = ?",
                        &[json!(now), json!(key)],
                    );
                }
                results.push(json!({ "id": key, "ok": true, "count": models.len() }));
            }
            Err(e) => {
                let now = now_string();
                let exists = state
                    .db
                    .query_i64(
                        "SELECT COUNT(*) FROM biz_gateway_provider WHERE provider_key = ?",
                        &[json!(key)],
                    )
                    .unwrap_or(0)
                    > 0;
                if exists {
                    let _ = state.db.execute(
                        "UPDATE biz_gateway_provider SET status = 'error', last_check = ?, last_error = ?, update_time = ? WHERE provider_key = ?",
                        &[json!(now), json!(e), json!(now), json!(key)],
                    );
                } else {
                    let _ = save_provider(
                        state,
                        key,
                        Some(&p.name),
                        Some("free"),
                        Some(&p.base_url),
                        Some("openai-chat"),
                        None,
                        Some(true),
                        Some(p.models.clone()),
                        Some(&p.models_url),
                        Some(&p.remark),
                    );
                    let _ = state.db.execute(
                        "UPDATE biz_gateway_provider SET status = 'error', last_check = ?, last_error = ? WHERE provider_key = ?",
                        &[json!(now), json!(e), json!(key)],
                    );
                }
                results
                    .push(json!({ "id": key, "ok": false, "error": e, "count": p.models.len() }));
            }
        }
    }
    json!({ "results": results, "checkedAt": now_string() })
}

// ==================== 省 Token：工具输出压缩（RTK 风格） ====================

#[derive(Clone, Debug, Default)]
pub struct SaveStats {
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub blocks: usize,
    pub hits: Vec<(String, usize)>,
}

pub fn compress_request_body(body: &mut Value, wire: &str) -> SaveStats {
    let mut st = SaveStats::default();
    match wire {
        "chat" => {
            if let Some(items) = body.get_mut("messages").and_then(|v| v.as_array_mut()) {
                for item in items {
                    if item.get("role").and_then(|r| r.as_str()) == Some("tool") {
                        compact_field(item, "content", Some("text"), &mut st);
                    }
                }
            }
        }
        "messages" => {
            if let Some(items) = body.get_mut("messages").and_then(|v| v.as_array_mut()) {
                for item in items {
                    if let Some(blocks) = item.get_mut("content").and_then(|v| v.as_array_mut()) {
                        for b in blocks {
                            if b.get("type").and_then(|t| t.as_str()) == Some("tool_result")
                                && b.get("is_error").and_then(|e| e.as_bool()) != Some(true)
                            {
                                compact_field(b, "content", Some("text"), &mut st);
                            }
                        }
                    }
                }
            }
        }
        "responses" => {
            if let Some(items) = body.get_mut("input").and_then(|v| v.as_array_mut()) {
                for item in items {
                    if item.get("type").and_then(|t| t.as_str()) == Some("function_call_output") {
                        compact_field(item, "output", Some("input_text"), &mut st);
                    }
                }
            }
        }
        _ => {}
    }
    st
}

fn compact_field(owner: &mut Value, key: &str, part_type: Option<&str>, st: &mut SaveStats) {
    let Some(field) = owner.get_mut(key) else {
        return;
    };
    if let Some(s) = field.as_str() {
        let orig_len = s.len();
        let replaced = compress_tool_text(s);
        st.bytes_before += orig_len;
        match replaced {
            Some((new_s, _name)) => {
                st.bytes_after += new_s.len();
                st.blocks += 1;
                *field = Value::String(new_s);
            }
            None => st.bytes_after += orig_len,
        }
        return;
    }
    if let Some(parts) = field.as_array_mut() {
        for part in parts {
            let type_ok = match part_type {
                Some(t) => part.get("type").and_then(|v| v.as_str()) == Some(t),
                None => true,
            };
            if !type_ok {
                continue;
            }
            if let Some(s) = part.get("text").and_then(|v| v.as_str()).map(String::from) {
                let orig_len = s.len();
                st.bytes_before += orig_len;
                match compress_tool_text(&s) {
                    Some((new_s, _)) => {
                        st.bytes_after += new_s.len();
                        st.blocks += 1;
                        part["text"] = Value::String(new_s);
                    }
                    None => st.bytes_after += orig_len,
                }
            }
        }
    }
}

/// 压缩单段工具输出；不识别 / 出错 / 无收益时返回 `None`（原样放行，幂等）。
pub fn compress_tool_text(text: &str) -> Option<(String, &'static str)> {
    let bytes = text.len();
    if bytes < 800 || bytes > 4_000_000 {
        return None;
    }
    if text.contains("ruoyi token-saver") || text.contains("truncated by OFM") {
        return None;
    }
    let lower = text.to_lowercase();
    if lower.contains("traceback (most recent call last)") || lower.contains("panicked at") {
        return None;
    }
    let (name, out): (&'static str, String) = if text.starts_with("diff --git ") {
        ("git-diff", compress_git_diff(text))
    } else if looks_like_git_status(text) {
        ("git-status", compress_git_status(text))
    } else if looks_like_git_log(text) {
        ("git-log", compress_git_log(text))
    } else if looks_like_tree(text) {
        ("tree", compress_tree(text))
    } else if looks_like_numbered(text) {
        ("numbered", compress_numbered(text))
    } else if looks_like_search(text) {
        ("grep", compress_search(text))
    } else if looks_like_build(text) {
        ("build", compress_build(text))
    } else if lower.contains("\nerror") || lower.contains("error:") || lower.contains("exception") {
        return None;
    } else {
        ("smart-truncate", dedup_and_truncate(text))
    };
    if out.is_empty() || out.len() >= bytes {
        return None;
    }
    Some((out, name))
}

fn compress_git_diff(input: &str) -> String {
    const MAX_LINES: usize = 500;
    const HUNK_MAX: usize = 40;
    const TRUNCATION_NOTE: &str = "[diff truncated by ruoyi token-saver; disable tool-output compression and request the diff again]";
    let rows: Vec<&str> = input.lines().collect();
    let mut output: Vec<String> = Vec::new();
    let mut file = String::new();
    let mut added = 0i64;
    let mut removed = 0i64;
    let mut shown = 0usize;
    let mut omitted = 0usize;
    let mut in_hunk = false;
    let mut truncated = false;
    let mut offset = 0usize;
    loop {
        if offset >= rows.len() {
            break;
        }
        let row = rows[offset];
        if row.starts_with("diff --git") || row.starts_with("@@") {
            if omitted > 0 {
                output.push(format!("  ... ({omitted} lines truncated)"));
                truncated = true;
                omitted = 0;
            }
            shown = 0;
            in_hunk = row.starts_with("@@");
            if in_hunk {
                output.push(format!("  {row}"));
            } else {
                if !file.is_empty() && (added > 0 || removed > 0) {
                    output.push(format!("  +{added} -{removed}"));
                }
                file = match row.find(" b/") {
                    Some(pos) => row[pos + 3..].to_string(),
                    None => "unknown".to_string(),
                };
                output.push(format!("\n{file}"));
                added = 0;
                removed = 0;
            }
        } else if in_hunk {
            let is_addition = row.starts_with('+') && !row.starts_with("+++");
            let is_deletion = row.starts_with('-') && !row.starts_with("---");
            if is_addition {
                added += 1;
            }
            if is_deletion {
                removed += 1;
            }
            if is_addition || is_deletion {
                if shown < HUNK_MAX {
                    output.push(format!("  {row}"));
                    shown += 1;
                } else {
                    omitted += 1;
                }
            } else if shown > 0 && shown < HUNK_MAX && !row.starts_with('\\') {
                output.push(format!("  {row}"));
                shown += 1;
            }
        }
        if output.len() >= MAX_LINES {
            output.push("\n... (more changes truncated)".to_string());
            truncated = true;
            break;
        }
        offset += 1;
    }
    if omitted > 0 {
        output.push(format!("  ... ({omitted} lines truncated)"));
        truncated = true;
    }
    if !file.is_empty() && (added > 0 || removed > 0) {
        output.push(format!("  +{added} -{removed}"));
    }
    if truncated {
        output.push(TRUNCATION_NOTE.to_string());
    }
    output.join("\n")
}

fn looks_like_git_status(text: &str) -> bool {
    text.starts_with("On branch ")
        || text.starts_with("HEAD detached")
        || text.contains("Changes to be committed:")
        || text.contains("Changes not staged for commit:")
        || text.contains("Untracked files:")
        || text.starts_with("nothing to commit")
}

fn compress_git_status(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    if lines.len() <= 80 {
        return input.to_string();
    }
    let mut out: Vec<String> = Vec::new();
    let mut section_count = 0usize;
    let mut section = String::new();
    for line in lines {
        let trimmed = line.trim();
        let is_header = trimmed.starts_with("Changes to be committed:")
            || trimmed.starts_with("Changes not staged for commit:")
            || trimmed.starts_with("Untracked files:")
            || trimmed.starts_with("Ignored files:");
        if is_header {
            if !section.is_empty() && section_count > 40 {
                out.push(format!("  ... ({} more entries)", section_count - 40));
            }
            section = trimmed.to_string();
            section_count = 0;
            out.push(line.to_string());
            continue;
        }
        section_count += 1;
        if section_count <= 40 {
            out.push(line.to_string());
        }
    }
    if section_count > 40 {
        out.push(format!("  ... ({} more entries)", section_count - 40));
    }
    let _ = section;
    out.join("\n")
}

fn looks_like_git_log(text: &str) -> bool {
    text.starts_with("commit ") && text.contains("\nAuthor:") && text.contains("\nDate:")
}

fn compress_git_log(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    if lines.len() <= 60 {
        return input.to_string();
    }
    let mut out: Vec<String> = Vec::new();
    let mut in_commit = false;
    let mut msg_lines = 0usize;
    let mut commits = 0usize;
    for line in lines {
        if line.starts_with("commit ") {
            commits += 1;
            if commits > 25 {
                break;
            }
            in_commit = true;
            msg_lines = 0;
            out.push(line.to_string());
        } else if in_commit {
            if line.starts_with("Author:")
                || line.starts_with("Date:")
                || line.starts_with("Merge:")
            {
                out.push(line.to_string());
            } else if line.trim().is_empty() {
                if msg_lines > 0 {
                    msg_lines = 0;
                }
            } else if msg_lines < 3 {
                msg_lines += 1;
                out.push(line.to_string());
            }
        }
    }
    if commits > 25 {
        out.push(format!("... ({} more commits)", commits - 25));
    }
    out.join("\n")
}

fn looks_like_tree(text: &str) -> bool {
    text.lines()
        .filter(|l| l.contains("├──") || l.contains("└──"))
        .count()
        >= 5
}

fn compress_tree(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    if lines.len() <= 150 {
        return input.to_string();
    }
    let mut out: Vec<&str> = lines.iter().take(120).copied().collect();
    out.push("... (tree truncated by ruoyi token-saver)");
    let tail = &lines[lines.len() - 20..];
    out.extend(tail.iter().copied());
    out.join("\n")
}

static NUMBERED_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\s*\d+\s*(→|\||\t|:)\s?").unwrap());
static SEARCH_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[^\s:]+[-:]\d+[-:]").unwrap());

fn looks_like_numbered(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() < 100 {
        return false;
    }
    let hits = lines.iter().filter(|l| NUMBERED_RE.is_match(l)).count();
    hits * 10 >= lines.len() * 6
}

fn compress_numbered(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    if lines.len() <= 180 {
        return input.to_string();
    }
    let mut out: Vec<String> = lines.iter().take(100).map(|s| s.to_string()).collect();
    out.push(format!(
        "... ({} lines omitted by ruoyi token-saver)",
        lines.len() - 150
    ));
    out.extend(lines[lines.len() - 50..].iter().map(|s| s.to_string()));
    out.join("\n")
}

fn looks_like_search(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() < 60 {
        return false;
    }
    let hits = lines.iter().filter(|l| SEARCH_RE.is_match(l)).count();
    hits * 10 >= lines.len() * 5
}

fn compress_search(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    if lines.len() <= 100 {
        return input.to_string();
    }
    let mut out: Vec<&str> = lines.iter().take(100).copied().collect();
    out.push("... (matches truncated by ruoyi token-saver)");
    let tail = &lines[lines.len() - 20..];
    out.extend(tail.iter().copied());
    out.join("\n")
}

fn looks_like_build(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() < 40 {
        return false;
    }
    let hits = lines
        .iter()
        .filter(|l| {
            l.contains("Compiling ")
                || l.contains("Downloaded ")
                || l.contains("Downloading ")
                || l.contains("Installing ")
                || l.contains("Building ")
                || l.contains("warning:")
                || l.starts_with("npm warn")
        })
        .count();
    hits * 10 >= lines.len() * 4
}

fn compress_build(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut kept = 0usize;
    for l in &lines {
        let t = l.trim();
        if t.contains("error")
            || t.contains("Error")
            || t.contains("warning:")
            || t.contains("FAILED")
        {
            if kept < 120 {
                out.push((*l).to_string());
                kept += 1;
            }
        }
    }
    let omitted = lines.len().saturating_sub(out.len());
    if out.is_empty() {
        out.push(lines[0].to_string());
        out.push(format!(
            "... ({omitted} lines omitted by ruoyi token-saver)"
        ));
        out.push(lines[lines.len() - 1].to_string());
    } else if omitted > 0 {
        out.push(format!(
            "... ({omitted} lines omitted by ruoyi token-saver)"
        ));
    }
    out.join("\n")
}

fn dedup_and_truncate(input: &str) -> String {
    let lines: Vec<&str> = input.lines().collect();
    // 1) 连续重复行折叠
    let mut deduped: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let mut j = i + 1;
        while j < lines.len() && lines[j] == lines[i] {
            j += 1;
        }
        let count = j - i;
        if count >= 3 && !lines[i].trim().is_empty() {
            deduped.push(format!("{}  (x{count})", lines[i]));
        } else {
            for l in &lines[i..j] {
                deduped.push((*l).to_string());
            }
        }
        i = j;
    }
    let mut text = deduped.join("\n");
    // 2) 仍然过大 → 保留头尾
    let line_count = text.lines().count();
    if text.len() > 4000 && line_count > 120 {
        let dl: Vec<&str> = text.lines().collect();
        let mut out: Vec<String> = dl.iter().take(100).map(|s| s.to_string()).collect();
        out.push(format!(
            "... ({} lines omitted by ruoyi token-saver)",
            line_count - 150
        ));
        out.extend(dl[line_count - 50..].iter().map(|s| s.to_string()));
        text = out.join("\n");
    }
    text
}

// ==================== 省 Token：提示词瘦身 ====================

pub fn prompt_style_text(style: &str) -> Option<&'static str> {
    match style {
        "caveman-lite" => Some(
            "Reply in tight telegraphic style. Keep every technical fact; drop filler words, articles and pleasantries.",
        ),
        "caveman-full" => Some(
            "Reply like smart caveman: terse fragments, all technical substance stays, only fluff dies. No narration of tool calls.",
        ),
        "caveman-ultra" => Some(
            "Ultra-terse fragments only. Maximum compression; all technical facts preserved. No filler whatsoever.",
        ),
        "ponytail-lite" => Some(
            "Prefer the smallest change that works. Avoid unnecessary abstractions or extra files.",
        ),
        "ponytail-full" => Some(
            "Minimal implementation (YAGNI): smallest diff that solves the task, no speculative config, abstractions or defensive code.",
        ),
        "ponytail-ultra" => Some(
            "Extreme YAGNI: absolute minimum code, no helper layers, no speculative features, no boilerplate.",
        ),
        _ => None,
    }
}

/// 幂等注入提示词瘦身（chat / messages / responses 三线）。
pub fn apply_prompt_style(body: &mut Value, wire: &str, style: &str) {
    let Some(inj) = prompt_style_text(style) else {
        return;
    };
    let full = format!("[RUOYI_STYLE:{style}] {inj}");
    let marker = "[RUOYI_STYLE:";
    match wire {
        "messages" => {
            if let Some(s) = body.get("system") {
                if let Some(text) = s.as_str() {
                    if !text.contains(marker) {
                        body["system"] = json!(format!("{text}\n\n{full}"));
                    }
                    return;
                }
            }
            let arr = body
                .as_object_mut()
                .map(|o| o.entry("system").or_insert_with(|| json!([])))
                .and_then(|v| v.as_array_mut());
            if let Some(arr) = arr {
                let exists = arr.iter().any(|b| {
                    b.get("text")
                        .and_then(|t| t.as_str())
                        .unwrap_or("")
                        .contains(marker)
                });
                if !exists {
                    arr.push(json!({ "type": "text", "text": full }));
                }
            }
        }
        "responses" => {
            let cur = body
                .get("instructions")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !cur.contains(marker) {
                body["instructions"] = json!(format!("{cur}\n\n{full}").trim().to_string());
            }
        }
        _ => {
            let Some(msgs) = body.get_mut("messages").and_then(|m| m.as_array_mut()) else {
                return;
            };
            if let Some(sys) = msgs
                .iter_mut()
                .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("system"))
            {
                match sys.get_mut("content") {
                    Some(Value::String(s)) => {
                        if !s.contains(marker) {
                            s.push_str("\n\n");
                            s.push_str(&full);
                        }
                    }
                    Some(Value::Array(parts)) => {
                        let exists = parts.iter().any(|b| {
                            b.get("text")
                                .and_then(|t| t.as_str())
                                .unwrap_or("")
                                .contains(marker)
                        });
                        if !exists {
                            parts.push(json!({ "type": "text", "text": full }));
                        }
                    }
                    _ => {
                        sys["content"] = json!(full);
                    }
                }
            } else {
                msgs.insert(0, json!({ "role": "system", "content": full }));
            }
        }
    }
}

// ==================== 省 Token：五个本地应答（移植 local-optimize.js） ====================

#[derive(Clone, Debug)]
pub struct LocalAnswer {
    pub kind: &'static str,
    pub text: String,
    pub input: i64,
    pub output: i64,
}

fn text_of(v: Option<&Value>) -> String {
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

struct Facts {
    only_turn: Option<String>,
    system: String,
    has_tools: bool,
    suggestion_marked: bool,
    max_tokens_one: bool,
}

fn read_facts(body: &Value) -> Facts {
    let messages = body
        .get("messages")
        .and_then(|m| m.as_array())
        .cloned()
        .unwrap_or_default();
    let mut system_texts: Vec<String> = Vec::new();
    let top = text_of(body.get("system"));
    if !top.is_empty() {
        system_texts.push(top);
    }
    let mut conversational = 0usize;
    let mut single: Option<String> = None;
    let mut suggestion_marked = false;
    for m in &messages {
        let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("");
        if role == "system" {
            let c = text_of(m.get("content"));
            if !c.is_empty() {
                system_texts.push(c);
            }
            continue;
        }
        conversational += 1;
        if role != "user" {
            continue;
        }
        let c = text_of(m.get("content"));
        suggestion_marked = c.contains("[SUGGESTION MODE:");
        single = Some(c);
    }
    let only_turn = if conversational == 1 { single } else { None };
    let has_tools = match body.get("tools") {
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Null) | None => false,
        Some(_) => true,
    };
    let max_tokens_one = match body.get("max_tokens") {
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        Some(Value::String(s)) => s == "1",
        _ => false,
    };
    Facts {
        only_turn,
        system: system_texts.join("\n").to_lowercase(),
        has_tools,
        suggestion_marked,
        max_tokens_one,
    }
}

fn asks_for_title(system: &str) -> bool {
    if !system.contains("title") {
        return false;
    }
    if system.contains("sentence-case title") {
        return true;
    }
    system.contains("return json")
        && system.contains("field")
        && (system.contains("coding session") || system.contains("this session"))
}

fn asks_for_filepaths(turn: &str, system: &str) -> bool {
    if turn.to_lowercase().contains("filepaths") {
        return true;
    }
    system.contains("extract any file paths") || system.contains("file paths that this command")
}

fn split_command_words(value: &str) -> Option<Vec<String>> {
    if !value.contains('\\') && !value.contains('\'') && !value.contains('"') {
        return Some(
            value
                .split(|c: char| {
                    c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\x0c' || c == '\x0b'
                })
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
        );
    }
    let chars: Vec<char> = value.chars().collect();
    let mut words: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut quote: char = '\0';
    let mut started = false;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();
        if quote != '\0' && ch == quote {
            quote = '\0';
            i += 1;
            continue;
        }
        if quote == '\0' && ch.is_whitespace() {
            if started {
                words.push(std::mem::take(&mut token));
            }
            started = false;
            i += 1;
            continue;
        }
        started = true;
        if quote == '\0' && (ch == '\'' || ch == '"') {
            quote = ch;
            i += 1;
            continue;
        }
        let escapes = if quote == '"' {
            matches!(next, Some('"') | Some('\\') | Some('$') | Some('`'))
        } else {
            quote == '\0' && matches!(next, Some(c) if c.is_whitespace() || c == '\'' || c == '"')
        };
        if ch == '\\' && escapes {
            if let Some(n) = next {
                token.push(n);
            }
            i += 2;
            continue;
        }
        token.push(ch);
        i += 1;
    }
    if quote != '\0' {
        return None;
    }
    if started {
        words.push(token);
    }
    Some(words)
}

fn command_start(words: &[String]) -> usize {
    let re = Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").unwrap();
    let mut i = 0;
    while i < words.len() && re.is_match(&words[i]) {
        i += 1;
    }
    i
}

fn executable_name(word: &str) -> String {
    let idx = word.rfind(['/', '\\']).map(|p| p + 1).unwrap_or(0);
    word[idx..].to_lowercase()
}

pub fn extract_command_prefix(command: &str) -> String {
    if command.contains('`') || command.contains("$(") {
        return "command_injection_detected".to_string();
    }
    let parsed = split_command_words(command);
    let words: Vec<String> = parsed
        .clone()
        .unwrap_or_else(|| command.split_whitespace().map(String::from).collect());
    let start = command_start(&words);
    if start == words.len() {
        return "none".to_string();
    }
    let first = &words[start];
    let second = words.get(start + 1);
    if parsed.is_none() {
        return first.clone();
    }
    let subcommand_taking = [
        "git", "npm", "docker", "kubectl", "cargo", "go", "pip", "yarn",
    ];
    if subcommand_taking.contains(&first.as_str()) {
        if let Some(sec) = second {
            if sec.starts_with('-') {
                return first.clone();
            }
            return format!("{first} {sec}");
        }
    }
    words[..=start].join(" ")
}

pub fn extract_filepaths_from_command(command: &str) -> String {
    const EMPTY: &str = "<filepaths>\n</filepaths>";
    let Some(words) = split_command_words(command) else {
        return EMPTY.to_string();
    };
    let start = command_start(&words);
    if start == words.len() {
        return EMPTY.to_string();
    }
    let name = executable_name(&words[start]);
    let mut paths: Vec<String> = Vec::new();
    let readers = ["cat", "head", "tail", "less", "more", "bat", "type"];
    if readers.contains(&name.as_str()) {
        for w in words.iter().skip(start + 1) {
            if !w.starts_with('-') {
                paths.push(w.clone());
            }
        }
    } else if name == "grep" {
        let value_flags = ["-e", "-f", "-m", "-A", "-B", "-C", "--regexp"];
        let pattern_flags = ["-e", "-f", "--regexp"];
        let mut pattern_given = false;
        let mut i = start + 1;
        while i < words.len() {
            let w = &words[i];
            if !w.starts_with('-') {
                paths.push(w.clone());
                i += 1;
                continue;
            }
            if pattern_flags.contains(&w.as_str()) || w.starts_with("--regexp=") {
                pattern_given = true;
            }
            if value_flags.contains(&w.as_str()) {
                i += 1;
            }
            i += 1;
        }
        if !pattern_given && !paths.is_empty() {
            paths.remove(0);
        }
    }
    if paths.is_empty() {
        EMPTY.to_string()
    } else {
        format!("<filepaths>\n{}\n</filepaths>", paths.join("\n"))
    }
}

/// 尝试本地应答；命中时返回答案（不消耗上游请求）。
pub fn try_local_answer(body: &Value, enabled: &HashMap<String, bool>) -> Option<LocalAnswer> {
    let f = read_facts(body);
    let on = |id: &str| enabled.get(id).copied().unwrap_or(true);
    // 1) quota
    if on("quota") {
        if let Some(turn) = &f.only_turn {
            if f.max_tokens_one && turn.to_lowercase().contains("quota") {
                return Some(LocalAnswer {
                    kind: "quota",
                    text: "Quota check passed.".into(),
                    input: 10,
                    output: 5,
                });
            }
        }
    }
    // 2) shell prefix
    if on("prefix") {
        if let Some(turn) = &f.only_turn {
            if turn.contains("<policy_spec>") && turn.contains("Command:") {
                let pos = turn.rfind("Command:").unwrap_or(0) + "Command:".len();
                let cmd = turn[pos..].trim();
                return Some(LocalAnswer {
                    kind: "prefix",
                    text: extract_command_prefix(cmd),
                    input: 100,
                    output: 5,
                });
            }
        }
    }
    // 3) title
    if on("title") && !f.has_tools && asks_for_title(&f.system) {
        return Some(LocalAnswer {
            kind: "title",
            text: "Conversation".into(),
            input: 100,
            output: 5,
        });
    }
    // 4) suggestion mode
    if on("suggestion") && f.suggestion_marked {
        return Some(LocalAnswer {
            kind: "suggestion",
            text: String::new(),
            input: 100,
            output: 1,
        });
    }
    // 5) filepaths
    if on("filepath") && !f.has_tools {
        if let Some(turn) = &f.only_turn {
            if turn.contains("Command:")
                && turn.contains("Output:")
                && asks_for_filepaths(turn, &f.system)
            {
                let start = turn.find("Command:").unwrap_or(0) + "Command:".len();
                if let Some(rel_end) = turn[start..].find("Output:") {
                    let end = start + rel_end;
                    let cmd = turn[start..end].trim();
                    return Some(LocalAnswer {
                        kind: "filepath",
                        text: extract_filepaths_from_command(cmd),
                        input: 100,
                        output: 10,
                    });
                }
            }
        }
    }
    None
}

// ==================== 请求账本 ====================

#[derive(Clone, Debug)]
pub struct LedgerMeta {
    pub model: String,
    pub provider: String,
    pub combo: String,
    pub endpoint: String,
    pub stream: bool,
    pub status: String,
    pub error_category: String,
    pub error: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub total_tokens: i64,
    pub latency_ms: i64,
    pub ttft_ms: i64,
    pub speed_tps: f64,
    pub compressed_blocks: i64,
    pub bytes_before: i64,
    pub bytes_after: i64,
    pub local_answer: bool,
    pub attempts: i64,
    pub started: Instant,
}

impl LedgerMeta {
    pub fn new(model: &str, endpoint: &str, stream: bool) -> Self {
        LedgerMeta {
            model: model.to_string(),
            provider: String::new(),
            combo: String::new(),
            endpoint: endpoint.to_string(),
            stream,
            status: "success".into(),
            error_category: String::new(),
            error: String::new(),
            prompt_tokens: 0,
            completion_tokens: 0,
            total_tokens: 0,
            latency_ms: 0,
            ttft_ms: 0,
            speed_tps: 0.0,
            compressed_blocks: 0,
            bytes_before: 0,
            bytes_after: 0,
            local_answer: false,
            attempts: 1,
            started: Instant::now(),
        }
    }

    pub fn finalize(&mut self) {
        let elapsed = self.started.elapsed().as_millis() as i64;
        self.latency_ms = elapsed;
        if self.total_tokens == 0 {
            self.total_tokens = self.prompt_tokens + self.completion_tokens;
        }
        if self.completion_tokens > 0 && elapsed > self.ttft_ms && self.ttft_ms > 0 {
            let gen_ms = (elapsed - self.ttft_ms).max(1) as f64 / 1000.0;
            self.speed_tps = (self.completion_tokens as f64 / gen_ms * 10.0).round() / 10.0;
        } else if self.completion_tokens > 0 && elapsed > 0 {
            self.speed_tps =
                (self.completion_tokens as f64 / (elapsed as f64 / 1000.0) * 10.0).round() / 10.0;
        }
    }
}

pub fn classify_error(status: u16, msg: &str) -> &'static str {
    let m = msg.to_lowercase();
    if status == 401 || status == 403 || m.contains("unauthorized") || m.contains("invalid api key")
    {
        "auth"
    } else if status == 429
        || m.contains("rate limit")
        || m.contains("quota")
        || m.contains("limit reached")
    {
        "rate_limit"
    } else if status == 404 || m.contains("model not found") || m.contains("unavailable") {
        "not_found"
    } else if status == 400 || m.contains("invalid") || m.contains("bad request") {
        "bad_request"
    } else if status >= 500 {
        "upstream"
    } else if m.contains("timeout")
        || m.contains("connect")
        || m.contains("dns")
        || m.contains("network")
    {
        "network"
    } else {
        "unknown"
    }
}

pub fn record_ledger(state: &AppState, meta: &LedgerMeta) {
    let now = now_string();
    let ts = now_ts();
    let _ = state.db.execute(
        "INSERT INTO biz_gateway_request (model, provider, combo, endpoint, stream, status, error_category, error, prompt_tokens, completion_tokens, total_tokens, latency_ms, ttft_ms, speed_tps, compressed_blocks, bytes_before, bytes_after, local_answer, attempts, create_ts, create_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            json!(meta.model),
            json!(meta.provider),
            json!(meta.combo),
            json!(meta.endpoint),
            json!(meta.stream as i64),
            json!(meta.status),
            json!(meta.error_category),
            json!(meta.error.chars().take(500).collect::<String>()),
            json!(meta.prompt_tokens),
            json!(meta.completion_tokens),
            json!(meta.total_tokens),
            json!(meta.latency_ms),
            json!(meta.ttft_ms),
            json!(meta.speed_tps),
            json!(meta.compressed_blocks),
            json!(meta.bytes_before),
            json!(meta.bytes_after),
            json!(meta.local_answer as i64),
            json!(meta.attempts),
            json!(ts),
            json!(now),
        ],
    );
}

pub fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ==================== 用量聚合 ====================

pub fn stats_overview(state: &AppState, days: i64) -> Value {
    let days = days.clamp(1, 90);
    let since = now_ts() - days * 86400;
    let today_start = {
        // 以本地时区当天 00:00 近似：取 UTC 日起点
        let ts = now_ts();
        ts - ts % 86400
    };
    let q = |sql: &str, params: &[Value]| -> Value {
        state
            .db
            .query_one(sql, params)
            .ok()
            .flatten()
            .unwrap_or(Value::Null)
    };
    let all = q(
        "SELECT COUNT(*) AS requests, SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END)::BIGINT AS ok, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COALESCE(SUM(prompt_tokens),0)::BIGINT AS promptTokens, COALESCE(SUM(completion_tokens),0)::BIGINT AS completionTokens, COALESCE(AVG(CASE WHEN speed_tps > 0 THEN speed_tps END),0)::FLOAT8 AS avgSpeed, COALESCE(AVG(CASE WHEN ttft_ms > 0 THEN ttft_ms END),0)::FLOAT8 AS avgTtft, COALESCE(SUM(CASE WHEN compressed_blocks > 0 THEN bytes_before - bytes_after ELSE 0 END),0)::BIGINT AS savedBytes, COALESCE(SUM(compressed_blocks),0)::BIGINT AS compressedBlocks, COALESCE(SUM(local_answer),0)::BIGINT AS localAnswers, COALESCE(SUM(bytes_before),0)::BIGINT AS bytesBefore FROM biz_gateway_request WHERE create_ts >= ?",
        &[json!(since)],
    );
    let today = q(
        "SELECT COUNT(*) AS requests, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COALESCE(SUM(compressed_blocks),0)::BIGINT AS compressedBlocks FROM biz_gateway_request WHERE create_ts >= ?",
        &[json!(today_start)],
    );
    let requests = all["requests"].as_i64().unwrap_or(0);
    let ok = all["ok"].as_i64().unwrap_or(0);
    let success_rate = if requests > 0 {
        (ok as f64 / requests as f64 * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let before = all["bytes_before"].as_i64().unwrap_or(0);
    let saved = all["savedBytes"].as_i64().unwrap_or(0);
    json!({
        "days": days,
        "requests": requests,
        "success": ok,
        "failed": requests - ok,
        "successRate": success_rate,
        "totalTokens": all["tokens"].as_i64().unwrap_or(0),
        "promptTokens": all["promptTokens"].as_i64().unwrap_or(0),
        "completionTokens": all["completionTokens"].as_i64().unwrap_or(0),
        "avgSpeed": (all["avgSpeed"].as_f64().unwrap_or(0.0) * 10.0).round() / 10.0,
        "avgTtft": all["avgTtft"].as_i64().unwrap_or(0),
        "todayRequests": today["requests"].as_i64().unwrap_or(0),
        "todayTokens": today["tokens"].as_i64().unwrap_or(0),
        "compressedBlocks": all["compressedBlocks"].as_i64().unwrap_or(0),
        "savedBytes": saved,
        "savedPct": if before > 0 { (saved as f64 / before as f64 * 1000.0).round() / 10.0 } else { 0.0 },
        "localAnswers": all["localAnswers"].as_i64().unwrap_or(0),
    })
}

pub fn stats_heatmap(state: &AppState, weeks: i64) -> Value {
    let weeks = weeks.clamp(1, 53);
    let days = weeks * 7;
    let since = now_ts() - days * 86400;
    let rows = state
        .db
        .query_json(
            "SELECT (create_ts / 86400) AS day, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COUNT(*) AS requests FROM biz_gateway_request WHERE create_ts >= ? GROUP BY 1 ORDER BY 1",
            &[json!(since)],
        )
        .unwrap_or_default();
    let mut map: HashMap<i64, (i64, i64)> = HashMap::new();
    for r in rows {
        map.insert(
            r["day"].as_i64().unwrap_or(0),
            (
                r["tokens"].as_i64().unwrap_or(0),
                r["requests"].as_i64().unwrap_or(0),
            ),
        );
    }
    let today = now_ts() / 86400;
    let mut cells = Vec::new();
    let mut max = 0i64;
    for d in (today - days + 1)..=today {
        let (tokens, requests) = map.get(&d).copied().unwrap_or((0, 0));
        if tokens > max {
            max = tokens;
        }
        let date = chrono::DateTime::from_timestamp(d * 86400, 0)
            .map(|x| x.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        cells.push(json!({ "day": d, "date": date, "tokens": tokens, "requests": requests }));
    }
    json!({ "weeks": weeks, "max": max, "cells": cells })
}

pub fn stats_series(state: &AppState, days: i64, metric: &str, model: &str) -> Value {
    let days = days.clamp(1, 90);
    let since = now_ts() - days * 86400;
    let val_expr = if metric == "requests" {
        "COUNT(*)"
    } else if metric == "speed" {
        "COALESCE(AVG(CASE WHEN speed_tps > 0 THEN speed_tps END),0)::FLOAT8"
    } else {
        "COALESCE(SUM(total_tokens),0)::FLOAT8"
    };
    let mut sql = format!(
        "SELECT (create_ts / 86400) AS day, {val_expr} AS v FROM biz_gateway_request WHERE create_ts >= ?"
    );
    let mut params = vec![json!(since)];
    if !model.is_empty() {
        sql.push_str(" AND model = ?");
        params.push(json!(model));
    }
    sql.push_str(" GROUP BY 1 ORDER BY 1");
    let rows = state.db.query_json(&sql, &params).unwrap_or_default();
    let mut map: HashMap<i64, f64> = HashMap::new();
    for r in rows {
        map.insert(
            r["day"].as_i64().unwrap_or(0),
            r["v"].as_f64().unwrap_or(0.0),
        );
    }
    let today = now_ts() / 86400;
    let mut points = Vec::new();
    for d in (today - days + 1)..=today {
        let date = chrono::DateTime::from_timestamp(d * 86400, 0)
            .map(|x| x.format("%m-%d").to_string())
            .unwrap_or_default();
        points.push(json!({ "date": date, "value": map.get(&d).copied().unwrap_or(0.0) }));
    }
    json!({ "days": days, "metric": metric, "model": model, "points": points })
}

pub fn stats_models(state: &AppState, days: i64) -> Value {
    let days = days.clamp(1, 90);
    let since = now_ts() - days * 86400;
    let rows = state
        .db
        .query_json(
            "SELECT model, MAX(provider) AS provider, COUNT(*) AS requests, SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END)::BIGINT AS success, COALESCE(SUM(prompt_tokens),0)::BIGINT AS promptTokens, COALESCE(SUM(completion_tokens),0)::BIGINT AS completionTokens, COALESCE(SUM(total_tokens),0)::BIGINT AS totalTokens, COALESCE(AVG(latency_ms),0)::FLOAT8 AS avgLatency, COALESCE(AVG(CASE WHEN ttft_ms > 0 THEN ttft_ms END),0)::FLOAT8 AS avgTtft, COALESCE(AVG(CASE WHEN speed_tps > 0 THEN speed_tps END),0)::FLOAT8 AS avgSpeed FROM biz_gateway_request WHERE create_ts >= ? AND local_answer = 0 GROUP BY model ORDER BY \"totalTokens\" DESC, requests DESC LIMIT 100",
            &[json!(since)],
        )
        .unwrap_or_default();
    json!({ "days": days, "rows": rows })
}

pub fn list_requests(state: &AppState, limit: i64, status: &str, model: &str, q: &str) -> Value {
    let limit = limit.clamp(1, 500);
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = Vec::new();
    if status == "success" || status == "error" {
        where_sql.push_str(" AND status = ?");
        params.push(json!(status));
    }
    if !model.trim().is_empty() {
        where_sql.push_str(" AND (model LIKE ? OR provider LIKE ? OR combo LIKE ?)");
        let m = format!("%{}%", model.trim());
        params.push(json!(m.clone()));
        params.push(json!(m.clone()));
        params.push(json!(m));
    }
    if !q.trim().is_empty() {
        where_sql.push_str(" AND (error LIKE ? OR model LIKE ? OR endpoint LIKE ?)");
        let m = format!("%{}%", q.trim());
        params.push(json!(m.clone()));
        params.push(json!(m.clone()));
        params.push(json!(m));
    }
    let sql = format!(
        "SELECT request_id AS requestId, model, provider, combo, endpoint, stream, status, error_category AS errorCategory, error, prompt_tokens AS promptTokens, completion_tokens AS completionTokens, total_tokens AS totalTokens, latency_ms AS latencyMs, ttft_ms AS ttftMs, speed_tps AS speedTps, compressed_blocks AS compressedBlocks, bytes_before AS bytesBefore, bytes_after AS bytesAfter, local_answer AS localAnswer, attempts, create_time AS createTime FROM biz_gateway_request WHERE {where_sql} ORDER BY request_id DESC LIMIT ?"
    );
    params.push(json!(limit));
    let rows = state.db.query_json(&sql, &params).unwrap_or_default();
    json!({ "rows": rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_diff_compression_is_effective_and_idempotent() {
        let mut s = String::from(
            "diff --git a/src/main.rs b/src/main.rs\nindex 111..222 100644\n--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,5 +1,5 @@\n",
        );
        for i in 0..200 {
            s.push_str(&format!("+let added_line_{i} = some_function_call({i});\n"));
            s.push_str(&format!("-let removed_line_{i} = old_value({i});\n"));
            s.push_str(" context line\n");
        }
        let (out, name) = compress_tool_text(&s).expect("compressed");
        assert_eq!(name, "git-diff");
        assert!(out.len() < s.len() / 2, "should shrink substantially");
        assert!(out.contains("diff truncated by ruoyi token-saver") || out.contains("truncated"));
        // 幂等：压缩后的结果不再被改写
        assert!(compress_tool_text(&out).is_none());
    }

    #[test]
    fn local_optimize_detectors() {
        let all: HashMap<String, bool> = HashMap::new();
        let body = json!({"messages":[{"role":"user","content":"quota please"}],"max_tokens":1});
        let a = try_local_answer(&body, &all).unwrap();
        assert_eq!(a.kind, "quota");
        assert_eq!(a.text, "Quota check passed.");

        let body = json!({"messages":[{"role":"user","content":"<policy_spec>x</policy_spec>\nCommand: git status --short"}]});
        let a = try_local_answer(&body, &all).unwrap();
        assert_eq!(a.text, "git status");

        let body = json!({"messages":[{"role":"user","content":"<policy_spec>x</policy_spec>\nCommand: echo $(rm -rf /)"}]});
        assert_eq!(
            try_local_answer(&body, &all).unwrap().text,
            "command_injection_detected"
        );

        let body = json!({"messages":[{"role":"user","content":"[SUGGESTION MODE: x]"}]});
        assert_eq!(try_local_answer(&body, &all).unwrap().kind, "suggestion");

        let body = json!({"system":"Generate a sentence-case title for this session","messages":[{"role":"user","content":"hi"}]});
        assert_eq!(try_local_answer(&body, &all).unwrap().text, "Conversation");

        let body = json!({"messages":[{"role":"user","content":"Command: cat a.txt b.txt\nOutput:\nxx\nPlease extract filepaths"}]});
        assert_eq!(
            try_local_answer(&body, &all).unwrap().text,
            "<filepaths>\na.txt\nb.txt\n</filepaths>"
        );

        let body = json!({"messages":[{"role":"user","content":"hello"}]});
        assert!(try_local_answer(&body, &all).is_none());
    }

    #[test]
    fn prompt_style_is_idempotent() {
        let mut body = json!({"messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":"hi"}]});
        apply_prompt_style(&mut body, "chat", "caveman-lite");
        let first = body["messages"][0]["content"].as_str().unwrap().to_string();
        assert!(first.contains("RUOYI_STYLE:caveman-lite"));
        apply_prompt_style(&mut body, "chat", "caveman-lite");
        let second = body["messages"][0]["content"].as_str().unwrap().to_string();
        assert_eq!(first, second);
    }
}
