//! LLM 多通道池（对齐 `llmpool` / `llmquota` / `llmrec` / 角色路由 / 成本治理）：
//! 角色路由 + 优先级轮询 + 失败重试 + 熔断冷却 + 配额 + 成本定价 + 原始请求/响应记录；Mock 通道离线可用。

use crate::state::AppState;
use crate::util::db_err;
use ruoyi_core::response::ApiError;
use ruoyi_core::time::now_string;
use ruoyi_harness::{
    MockProvider, ModelProvider, ModelRequest, ModelResponse, OpenAiCompatProvider, ProviderConfig,
    TranscriptMessage,
};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct PoolProfile {
    pub profile_id: i64,
    pub profile_name: String,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub role: String,
    pub is_default: bool,
    pub priority: i64,
    pub quota_limit: i64,
    pub quota_used: i64,
    pub retry_max: i64,
    pub context_window: i64,
    pub format: String,
    pub proxy: String,
    pub user_agent: String,
    pub max_tokens: i64,
    pub max_tokens_field: String,
    pub reasoning_effort: String,
    pub thinking_type: String,
}

pub fn load_pool(state: &AppState) -> Result<Vec<PoolProfile>, ApiError> {
    let rows = state
        .db
        .query_json(
            "SELECT profile_id AS profileId, profile_name AS profileName, base_url AS baseUrl, api_key AS apiKey, model, role, is_default AS isDefault, priority, quota_limit AS quotaLimit, quota_used AS quotaUsed, retry_max AS retryMax, context_window AS contextWindow, format, proxy, user_agent AS userAgent, max_tokens AS maxTokens, max_tokens_field AS maxTokensField, reasoning_effort AS reasoningEffort, thinking_type AS thinkingType FROM biz_llm_profile WHERE status = '0' ORDER BY priority DESC, is_default DESC, profile_id ASC",
            &[],
        )
        .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|r| PoolProfile {
            profile_id: r["profileId"].as_i64().unwrap_or(0),
            profile_name: r["profileName"].as_str().unwrap_or("").to_string(),
            base_url: r["baseUrl"].as_str().unwrap_or("").to_string(),
            api_key: crate::secret::decrypt(&state.config, r["apiKey"].as_str().unwrap_or("")),
            model: r["model"].as_str().unwrap_or("").to_string(),
            role: r["role"].as_str().unwrap_or("").to_string(),
            is_default: r["isDefault"].as_i64().unwrap_or(0) != 0,
            priority: r["priority"].as_i64().unwrap_or(0),
            quota_limit: r["quotaLimit"].as_i64().unwrap_or(0),
            quota_used: r["quotaUsed"].as_i64().unwrap_or(0),
            retry_max: r["retryMax"].as_i64().unwrap_or(2).clamp(0, 5),
            context_window: r["contextWindow"].as_i64().unwrap_or(0),
            format: r["format"].as_str().unwrap_or("openai").to_string(),
            proxy: r["proxy"].as_str().unwrap_or("").to_string(),
            user_agent: r["userAgent"].as_str().unwrap_or("").to_string(),
            max_tokens: r["maxTokens"].as_i64().unwrap_or(0),
            max_tokens_field: r["maxTokensField"].as_str().unwrap_or("").to_string(),
            reasoning_effort: r["reasoningEffort"].as_str().unwrap_or("").to_string(),
            thinking_type: r["thinkingType"].as_str().unwrap_or("").to_string(),
        })
        .collect())
}

/// 按通道配置构建 LLM 客户端（协议 / 代理 / UA / 输出上限 / 思考参数 / 超时）。
pub fn provider_for(p: &PoolProfile) -> Result<OpenAiCompatProvider, String> {
    let cfg = ProviderConfig {
        format: p.format.clone(),
        proxy: p.proxy.clone(),
        user_agent: p.user_agent.clone(),
        max_tokens: p.max_tokens,
        max_tokens_field: p.max_tokens_field.clone(),
        reasoning_effort: p.reasoning_effort.clone(),
        thinking_type: p.thinking_type.clone(),
        timeout_secs: 180,
    };
    OpenAiCompatProvider::new(&p.base_url, &p.api_key, &p.model).with_config(cfg)
}

/// 不可重试的认证 / 权限 / 配额硬错误：必须更换 Key、模型或通道才能恢复。
/// 这类错误重试只会浪费时间并触发网关进一步封禁，应直接给出可操作的提示。
pub fn is_fatal_llm_error(msg: &str) -> bool {
    let m = msg.to_lowercase();
    [
        "http 401",
        "http 403",
        "unauthorized",
        "forbidden",
        "invalid api key",
        "invalid_api_key",
        "authentication",
        "permission denied",
        "access denied",
        "insufficient_quota",
        "quota exceeded",
        "account deactivated",
        "not authorized",
        "key is invalid",
        "模型无权限",
        "密钥无效",
        "鉴权失败",
    ]
    .iter()
    .any(|k| m.contains(k))
}

/// 瞬时故障判定（中转 provider_error / 限流 / 5xx / 超时 / 断连）：值得退避重试。
/// 认证类硬错误优先排除，避免把 403 当成瞬时故障反复重试。
pub fn is_transient_llm_error(msg: &str) -> bool {
    if is_fatal_llm_error(msg) {
        return false;
    }
    let m = msg.to_lowercase();
    [
        "provider_error",
        "provider error",
        "timeout",
        "timed out",
        "connection",
        "reset by peer",
        "http 429",
        "http 500",
        "http 502",
        "http 503",
        "http 504",
        "too many requests",
        "rate limit",
        "overloaded",
        "temporarily",
        "stream",
        "eof",
    ]
    .iter()
    .any(|k| m.contains(k))
}

/// 明确额度不足类错误：触发任务 LLM 配置链故障转移到下一项（对齐原版：仅额度错误推进任务链）。
pub fn is_quota_llm_error(msg: &str) -> bool {
    let m = msg.to_lowercase();
    [
        "insufficient_quota",
        "insufficient quota",
        "quota exceeded",
        "exceeded your current quota",
        "rate_limit_exceeded",
        "model_rate_limit_exceeded",
        "http 429",
        "too many requests",
        "limit for this model",
        "quota",
        "额度",
        "配额",
        "余额不足",
        "balance",
        "billing",
        "credit",
        "请求过于频繁",
        "限流",
    ]
    .iter()
    .any(|k| m.contains(k))
}

/// 任务 LLM 配置链故障转移：把当前生效通道推进到链中的下一项并记录活动。
/// 返回下一项 profileId；链已耗尽返回 None。
fn chain_advance(
    state: &AppState,
    task_id: i64,
    chain: &[i64],
    from_idx: usize,
    reason: &str,
) -> Option<i64> {
    if from_idx + 1 >= chain.len() {
        return None;
    }
    let prev = chain[from_idx];
    let next = chain[from_idx + 1];
    let _ = state.db.execute(
        "UPDATE biz_task SET active_llm_profile_id = ?::bigint, llm_profile_id = ?::bigint WHERE task_id = ?::bigint",
        &[json!(next), json!(next), json!(task_id)],
    );
    crate::engine::record_activity(
        state,
        task_id,
        "llm_switch",
        "llm-pool",
        &format!("LLM 配置链故障转移：#{prev} → #{next}（{reason}）"),
        json!({ "previousProfileId": prev, "nextProfileId": next, "reason": reason }),
    );
    Some(next)
}

/// 是否存在真实（非 Mock）可用的 LLM 通道。
pub fn has_real_llm(state: &AppState) -> bool {
    load_pool(state)
        .map(|ps| ps.iter().any(|p| !p.base_url.trim().is_empty()))
        .unwrap_or(false)
}

/// 任务维度可用真实 LLM 判定：全局通道池可用，或任务自身 LLM 配置链（当前游标起）存在可用通道。
pub fn has_real_llm_for_task(state: &AppState, task_id: i64) -> bool {
    if has_real_llm(state) {
        return true;
    }
    let (pid, chain, active) = crate::routes::workbench::task_llm_chain(state, task_id);
    let mut ids: Vec<i64> = Vec::new();
    if pid > 0 {
        ids.push(pid);
    }
    for id in chain {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let start = if active > 0 {
        ids.iter().position(|x| *x == active).unwrap_or(0)
    } else {
        0
    };
    ids[start..].iter().any(|id| {
        state
            .db
            .get_llm_profile(*id)
            .ok()
            .flatten()
            .map(|p| !p.base_url.trim().is_empty())
            .unwrap_or(false)
    })
}

/// 按模型定价表估算成本（USD）；未配置定价按 0 计。
pub fn model_cost(
    state: &AppState,
    model: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
) -> f64 {
    let row = state
        .db
        .query_one(
            "SELECT input_per_m AS i, output_per_m AS o FROM biz_model_price WHERE model = ?",
            &[json!(model)],
        )
        .ok()
        .flatten();
    let (input_per_m, output_per_m) = row
        .map(|r| {
            (
                r["i"].as_f64().unwrap_or(0.0),
                r["o"].as_f64().unwrap_or(0.0),
            )
        })
        .unwrap_or((0.0, 0.0));
    let cost = prompt_tokens.max(0) as f64 / 1_000_000.0 * input_per_m
        + completion_tokens.max(0) as f64 / 1_000_000.0 * output_per_m;
    (cost * 1_000_000.0).round() / 1_000_000.0
}

#[allow(clippy::too_many_arguments)]
fn record_call(
    state: &AppState,
    task_id: i64,
    agent: &str,
    role: &str,
    p: &PoolProfile,
    status: &str,
    error: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
    total_tokens: i64,
    latency_ms: i64,
    request_json: &str,
    response_json: &str,
) {
    let cost = if status == "success" {
        model_cost(state, &p.model, prompt_tokens, completion_tokens)
    } else {
        0.0
    };
    let _ = state.db.insert(
        "biz_llm_call",
        &[
            ("task_id", json!(task_id)),
            ("agent", json!(agent)),
            ("profile_id", json!(p.profile_id)),
            ("profile_name", json!(p.profile_name)),
            ("model", json!(p.model)),
            ("status", json!(status)),
            ("error", json!(error)),
            ("prompt_tokens", json!(prompt_tokens)),
            ("completion_tokens", json!(completion_tokens)),
            ("total_tokens", json!(total_tokens)),
            ("latency_ms", json!(latency_ms)),
            ("cost_usd", json!(cost)),
            ("role", json!(role)),
            (
                "request_json",
                json!(crate::context::truncate_bytes(request_json, 4000)),
            ),
            (
                "response_json",
                json!(crate::context::truncate_bytes(response_json, 4000)),
            ),
            ("create_time", json!(now_string())),
        ],
    );
}

fn request_summary(req: &ModelRequest) -> String {
    let msgs: Vec<String> = req
        .messages
        .iter()
        .rev()
        .take(6)
        .rev()
        .map(|m| {
            format!(
                "{}: {}",
                m.role,
                crate::context::truncate_bytes(&m.content, 600)
            )
        })
        .collect();
    json!({
        "model": req.model,
        "system": crate::context::truncate_bytes(&req.system, 800),
        "messages": msgs,
        "toolsCount": req.tools.len(),
        "tools": req.tools.iter().filter_map(|t| t.pointer("/function/name").and_then(|v| v.as_str())).collect::<Vec<_>>()
    })
    .to_string()
}

fn response_summary(resp: &ModelResponse) -> String {
    json!({
        "content": crate::context::truncate_bytes(&resp.content, 1500),
        "toolCalls": resp.tool_calls.iter().map(|c| json!({"name": c.name, "arguments": crate::context::truncate_bytes(&c.arguments.to_string(), 400)})).collect::<Vec<_>>(),
        "usage": resp.usage,
        "finishReason": resp.finish_reason
    })
    .to_string()
}

/// 按角色挑选候选通道：优先 role 匹配的通道，其次 role 为空的通用通道；都无匹配时回退全部。
fn role_candidates(profiles: &[PoolProfile], agent: &str) -> Vec<PoolProfile> {
    let base = agent.split('-').next().unwrap_or(agent).to_lowercase();
    let exact: Vec<PoolProfile> = profiles
        .iter()
        .filter(|p| !p.role.is_empty() && p.role.eq_ignore_ascii_case(&base))
        .cloned()
        .collect();
    if exact.is_empty() {
        return profiles.to_vec();
    }
    let mut out = exact;
    for p in profiles {
        if p.role.is_empty() && !out.iter().any(|c| c.profile_id == p.profile_id) {
            out.push(p.clone());
        }
    }
    out
}

/// 每日 LLM 预算（USD，0=不限制），配置键 `biz.llm.daily_budget_usd`。
pub fn daily_budget_usd(state: &AppState) -> f64 {
    state
        .settings
        .lock()
        .get("biz.llm.daily_budget_usd")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0)
        .max(0.0)
}

/// 今日累计 LLM 成本（USD，按 biz_llm_call.cost_usd 汇总）。
pub fn today_cost_usd(state: &AppState) -> f64 {
    let today = ruoyi_core::time::today_string();
    state
        .db
        .query_one(
            "SELECT COALESCE(SUM(cost_usd),0) AS c FROM biz_llm_call WHERE create_time LIKE ?",
            &[json!(format!("{today}%"))],
        )
        .ok()
        .flatten()
        .and_then(|r| r["c"].as_f64())
        .unwrap_or(0.0)
}

/// 预算硬闸：配置了每日预算且今日已用尽时拒绝新的模型调用（429）。
pub fn ensure_llm_budget(state: &AppState) -> Result<(), ApiError> {
    let budget = daily_budget_usd(state);
    if budget > 0.0 {
        let spent = today_cost_usd(state);
        if spent >= budget {
            return Err(ApiError::new(
                429,
                format!(
                    "LLM 每日预算已用尽（已用 ${spent:.4} / 预算 ${budget:.4}），请调整 biz.llm.daily_budget_usd 或明日再试"
                ),
            ));
        }
    }
    Ok(())
}

/// 从错误文本中提取 HTTP 状态码（支持 `HTTP 403` / `status 429` / `status code: 522` 等写法）。
fn http_status_of(msg: &str) -> Option<u16> {
    let m = msg.to_lowercase();
    for key in ["status code", "status_code", "status", "http"] {
        let mut from = 0usize;
        while let Some(rel) = m[from..].find(key) {
            let pos = from + rel + key.len();
            let rest = m[pos..].trim_start_matches([' ', ':', '=']);
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.len() == 3 {
                if let Ok(code) = digits.parse::<u16>() {
                    if (100..=599).contains(&code) {
                        return Some(code);
                    }
                }
            }
            from = pos;
        }
    }
    None
}

/// 是否允许故障转移到下一通道：对齐原版 llmpool shouldFailover。
/// 401/402/403/404/408/429 与 5xx、传输层错误（无状态码）均切换；400/413/422 与上下文超长不切换。
pub fn should_failover_llm(msg: &str) -> bool {
    let m = msg.to_lowercase();
    if m.contains("cancelled")
        || m.contains("canceled")
        || m.contains("context_length")
        || m.contains("maximum context")
        || m.contains("too long")
    {
        return false;
    }
    if let Some(code) = http_status_of(msg) {
        return matches!(code, 401..=404 | 408 | 429) || code >= 500;
    }
    // 无状态码：传输层/协议层错误一律视为可转移
    true
}

/// 确定性硬错误（认证/权限/额度/模型不存在）：首次失败即熔断，无需等待连续 3 次。
pub fn is_hard_llm_failure(msg: &str) -> bool {
    if let Some(code) = http_status_of(msg) {
        if matches!(code, 401..=404) {
            return true;
        }
        if matches!(code, 400 | 408 | 413 | 422 | 429) || code >= 500 {
            return false;
        }
    }
    is_fatal_llm_error(msg) || is_quota_llm_error(msg)
}

/// 多通道耗尽后的错误是否属于确定性致命错误：仅当所有尝试过的通道都因
/// 认证/权限/额度等硬错误失败时才算致命；混合了超时/5xx/限流等瞬时故障时返回 false，
/// 让引擎按可重试的"LLM 暂不可用"退避重跑，而不是直接把任务判死。
pub fn is_fatal_llm_pool_error(msg: &str) -> bool {
    if msg.contains("【可重试】") {
        return false;
    }
    is_fatal_llm_error(msg)
}

/// 通过通道池调用模型：按角色路由 + 优先级/轮询顺序尝试，跳过冷却中或配额耗尽的通道。
///
/// 故障转移语义（对齐原版 llmpool）：
/// - 任务 LLM 配置链内的通道按顺序尝试；任一可转移错误（认证/额度/限流/5xx/网络）都会
///   推进到链内下一项并更新 `active_llm_profile_id`，不再因单个 403/401 直接终止任务；
/// - 配置链耗尽后回退全局通道池其余启用通道（可用性优先），避免单通道故障拖死任务；
/// - 健康熔断：硬错误首次即熔断，瞬时错误连续 3 次熔断，冷却阶梯 1 分钟 → 5 分钟 → 30 分钟；
/// - 所有通道都在冷却时仍探测首个通道（避免整体停摆）。
pub async fn complete_with_pool(
    state: &AppState,
    task_id: i64,
    agent: &str,
    req: ModelRequest,
) -> Result<ModelResponse, ApiError> {
    ensure_llm_budget(state)?;
    let profiles = load_pool(state)?;
    if profiles.is_empty() {
        return Err(ApiError::error(
            "未配置可用的 LLM 通道（请检查 biz_llm_profile）",
        ));
    }
    let role = agent.split('-').next().unwrap_or(agent).to_lowercase();
    let (_pid, chain, active) = crate::routes::workbench::task_llm_chain(state, task_id);
    let chain_mode = !chain.is_empty();
    let chain_start = if chain_mode {
        chain.iter().position(|id| *id == active).unwrap_or(0)
    } else {
        0
    };
    let candidates = role_candidates(&profiles, agent);
    // (profile, 在任务配置链中的下标；None = 全局池回退通道)
    let mut ordered: Vec<(PoolProfile, Option<usize>)> = Vec::new();
    if chain_mode {
        for (offset, id) in chain[chain_start..].iter().enumerate() {
            if let Some(p) = profiles.iter().find(|p| p.profile_id == *id) {
                ordered.push((p.clone(), Some(chain_start + offset)));
            }
        }
        for p in &candidates {
            if !ordered.iter().any(|(c, _)| c.profile_id == p.profile_id) {
                ordered.push((p.clone(), None));
            }
        }
        if ordered.is_empty() {
            return Err(ApiError::error(
                "任务 LLM 配置链中的通道均不可用或已删除，请在任务设置中重新选择配置链，或到「LLM 通道池」检查通道状态",
            ));
        }
    } else {
        // 兼容旧逻辑：任务指定了单个 profile 且可用时优先使用，其余按角色路由轮询
        let mut list = candidates;
        let task_profile = state
            .db
            .query_i64(
                "SELECT llm_profile_id FROM biz_task WHERE task_id = ?",
                &[json!(task_id)],
            )
            .unwrap_or(0);
        if task_profile > 0 {
            if let Some(p) = profiles.iter().find(|p| p.profile_id == task_profile) {
                if !list.iter().any(|c| c.profile_id == p.profile_id) {
                    list.insert(0, p.clone());
                } else {
                    let idx = list
                        .iter()
                        .position(|c| c.profile_id == p.profile_id)
                        .unwrap_or(0);
                    let item = list.remove(idx);
                    list.insert(0, item);
                }
            }
        }
        let n = list.len();
        let start = state.llm_pool.next_start(n);
        if n > 0 {
            list.rotate_left(start);
        }
        ordered = list.into_iter().map(|p| (p, None)).collect();
    }

    // 冷却中的通道跳过；若全部在冷却，仍探测第一个避免整体停摆。
    let req_json = request_summary(&req);
    let mut last_err = String::from("所有 LLM 通道均不可用");
    let mut all_errors: Vec<String> = Vec::new();
    let mut chain_exhausted_notified = false;
    let mut any_soft_failure = false;
    let mut ready: Vec<(PoolProfile, Option<usize>)> = Vec::new();
    let mut cooling: Vec<(PoolProfile, Option<usize>)> = Vec::new();
    for (p, ci) in ordered {
        if state.llm_pool.is_cooling(p.profile_id) {
            let cd = state.llm_pool.cooldown_secs(p.profile_id);
            last_err = format!("通道「{}」熔断冷却中（剩余 {cd} 秒）", p.profile_name);
            all_errors.push(last_err.clone());
            if let Some(idx) = ci {
                if chain_advance(state, task_id, &chain, idx, "当前通道熔断冷却中").is_none()
                    && !chain_exhausted_notified
                {
                    chain_exhausted_notified = true;
                    crate::engine::record_activity(
                        state,
                        task_id,
                        "llm_failover",
                        "llm-pool",
                        "LLM 配置链内通道均不可用，回退全局通道池",
                        json!({ "reason": last_err }),
                    );
                }
            }
            cooling.push((p, ci));
            continue;
        }
        ready.push((p, ci));
    }
    if ready.is_empty() {
        if cooling.is_empty() {
            let detail = all_errors.join("；");
            return Err(ApiError::error(format!(
                "所有 LLM 通道均不可用：{detail}。请在「LLM 通道池」检查通道状态或稍后重试"
            )));
        }
        // 所有通道都在熔断冷却中：不再探测冷却通道（否则会再次失败并把冷却阶梯推高到
        // 30 分钟），直接返回可重试错误，由引擎按 1/3/5/30 分钟阶梯等待后重试。
        let min_cd = cooling
            .iter()
            .map(|(p, _)| state.llm_pool.cooldown_secs(p.profile_id))
            .min()
            .unwrap_or(0);
        let detail = all_errors.join("；");
        return Err(ApiError::error(format!(
            "【可重试】所有 LLM 通道均熔断冷却中（最早约 {min_cd} 秒后恢复）：{detail}"
        )));
    }

    for (p, ci) in ready {
        if p.quota_limit > 0 && p.quota_used >= p.quota_limit {
            last_err = format!(
                "通道「{}」配额已用尽（{}/{}）",
                p.profile_name, p.quota_used, p.quota_limit
            );
            all_errors.push(last_err.clone());
            if let Some(idx) = ci {
                if chain_advance(state, task_id, &chain, idx, "配额已用尽").is_none()
                    && !chain_exhausted_notified
                {
                    chain_exhausted_notified = true;
                    crate::engine::record_activity(
                        state,
                        task_id,
                        "llm_failover",
                        "llm-pool",
                        "LLM 配置链内通道均不可用，回退全局通道池",
                        json!({ "reason": last_err }),
                    );
                }
            }
            continue;
        }
        if p.base_url.trim().is_empty() && !state.config.allow_mock_execution {
            last_err = format!(
                "通道「{}」未配置 Base URL（离线 Mock 通道已停用）",
                p.profile_name
            );
            all_errors.push(last_err.clone());
            if let Some(idx) = ci {
                if chain_advance(state, task_id, &chain, idx, "通道未配置 Base URL").is_none()
                    && !chain_exhausted_notified
                {
                    chain_exhausted_notified = true;
                    crate::engine::record_activity(
                        state,
                        task_id,
                        "llm_failover",
                        "llm-pool",
                        "LLM 配置链内通道均不可用，回退全局通道池",
                        json!({ "reason": last_err }),
                    );
                }
            }
            continue;
        }
        if p.base_url.trim().is_empty() {
            // 仅测试/自检显式允许的 Mock 通道：离线确定性模型
            let provider = MockProvider::default_pentest_script().with_model(&p.model);
            let started = std::time::Instant::now();
            match provider.complete(req.clone()).await {
                Ok(resp) => {
                    let _ = state
                        .db
                        .execute("UPDATE biz_llm_profile SET quota_used = quota_used + 1 WHERE profile_id = ?", &[json!(p.profile_id)]);
                    record_call(
                        state,
                        task_id,
                        agent,
                        &role,
                        &p,
                        "success",
                        "",
                        resp.usage.prompt_tokens as i64,
                        resp.usage.completion_tokens as i64,
                        resp.usage.total_tokens as i64,
                        started.elapsed().as_millis() as i64,
                        &req_json,
                        &response_summary(&resp),
                    );
                    state.llm_pool.record_success(p.profile_id);
                    return Ok(resp);
                }
                Err(e) => {
                    any_soft_failure = true;
                    last_err = format!("通道「{}」调用失败：{e}", p.profile_name);
                    all_errors.push(last_err.clone());
                    record_call(
                        state,
                        task_id,
                        agent,
                        &role,
                        &p,
                        "failed",
                        &e,
                        0,
                        0,
                        0,
                        started.elapsed().as_millis() as i64,
                        &req_json,
                        "",
                    );
                    continue;
                }
            }
        }
        let provider = match provider_for(&p) {
            Ok(pv) => pv,
            Err(e) => {
                any_soft_failure = true;
                last_err = format!("通道「{}」初始化失败：{e}", p.profile_name);
                all_errors.push(last_err.clone());
                continue;
            }
        };
        let attempts = p.retry_max.max(0) + 1;
        let mut profile_failed = false;
        let mut raw_err = String::new();
        let mut profile_quota = false;
        for attempt in 0..attempts {
            let started = std::time::Instant::now();
            // 全局出站并发闸门：限制同时打到中转/上游的请求数，避免突发并发触发 provider_error
            let _permit = state.llm_sem.acquire().await.ok();
            let call_res = provider.complete(req.clone()).await;
            drop(_permit);
            match call_res {
                Ok(mut resp) => {
                    // 拒答守卫：模型把授权内安全验证误判为高风险并直接拒答时，追加授权与产出说明重试（最多 2 次）
                    let guard_on = state
                        .settings
                        .lock()
                        .get("biz.llmguard.enabled")
                        .map(|v| v != "false")
                        .unwrap_or(true);
                    if guard_on
                        && resp.tool_calls.is_empty()
                        && crate::llmguard::is_refusal(&resp.content)
                    {
                        let mut req2 = req.clone();
                        for gi in 1..=2usize {
                            req2.messages
                                .push(TranscriptMessage::assistant(resp.content.clone(), vec![]));
                            req2.messages.push(TranscriptMessage::user(
                                crate::llmguard::hint(gi).to_string(),
                            ));
                            match provider.complete(req2.clone()).await {
                                Ok(r2) => {
                                    resp = r2;
                                    if resp.tool_calls.is_empty()
                                        && crate::llmguard::is_refusal(&resp.content)
                                        && gi < 2
                                    {
                                        continue;
                                    }
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                        crate::engine::record_activity(
                            state,
                            task_id,
                            "llmguard_retry",
                            agent,
                            &format!(
                                "模型回复被判定为拒答，已追加授权说明重试（最终仍拒答={}）",
                                crate::llmguard::is_refusal(&resp.content)
                            ),
                            json!({ "profile": p.profile_name, "role": role }),
                        );
                    }
                    let _ = state
                        .db
                        .execute("UPDATE biz_llm_profile SET quota_used = quota_used + 1 WHERE profile_id = ?", &[json!(p.profile_id)]);
                    record_call(
                        state,
                        task_id,
                        agent,
                        &role,
                        &p,
                        "success",
                        "",
                        resp.usage.prompt_tokens as i64,
                        resp.usage.completion_tokens as i64,
                        resp.usage.total_tokens as i64,
                        started.elapsed().as_millis() as i64,
                        &req_json,
                        &response_summary(&resp),
                    );
                    state.llm_pool.record_success(p.profile_id);
                    if chain_mode && ci.is_none() {
                        crate::engine::record_activity(
                            state,
                            task_id,
                            "llm_failover",
                            "llm-pool",
                            &format!(
                                "任务 LLM 配置链不可用，已回退全局通道「{}」",
                                p.profile_name
                            ),
                            json!({ "profile": p.profile_name, "profileId": p.profile_id }),
                        );
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    let fatal = is_fatal_llm_error(&e);
                    let quota_err = is_quota_llm_error(&e);
                    let failover = should_failover_llm(&e);
                    if quota_err {
                        profile_quota = true;
                    }
                    raw_err = e.clone();
                    last_err = format!(
                        "通道「{}」第 {} 次调用失败：{}{}",
                        p.profile_name,
                        attempt + 1,
                        e,
                        if fatal {
                            "（认证/权限类硬错误，跳过同通道重试并切换下一通道）"
                        } else {
                            ""
                        }
                    );
                    record_call(
                        state,
                        task_id,
                        agent,
                        &role,
                        &p,
                        "failed",
                        &e,
                        0,
                        0,
                        0,
                        started.elapsed().as_millis() as i64,
                        &req_json,
                        "",
                    );
                    // 请求本身错误（400/413/上下文超长）：换通道也一样失败，直接返回
                    if !failover {
                        return Err(ApiError::error(format!(
                            "LLM 调用失败（请求错误，未切换通道）：{last_err}"
                        )));
                    }
                    // 认证/权限/配额硬错误：立即放弃该通道，不再退避重试
                    if fatal || quota_err || attempt + 1 >= attempts {
                        profile_failed = true;
                        break;
                    }
                    // 指数退避（0.5s → 1s → 2s → 4s → 8s 封顶）；瞬时故障加倍等待
                    let mut delay = (500u64 << attempt.min(4)).min(8000);
                    if is_transient_llm_error(&e) {
                        delay = (delay * 2).min(15000);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
            }
        }
        if profile_failed {
            let hard = is_hard_llm_failure(&raw_err);
            if !hard {
                any_soft_failure = true;
            }
            let cooled = state.llm_pool.record_failure(p.profile_id, hard, &raw_err);
            let _ = state.db.execute(
                "UPDATE biz_llm_profile SET fail_count = fail_count + 1 WHERE profile_id = ?",
                &[json!(p.profile_id)],
            );
            if let Some(secs) = cooled {
                last_err = format!("{last_err}；该通道已熔断冷却 {secs} 秒");
            }
            all_errors.push(last_err.clone());
            if let Some(idx) = ci {
                let reason = if profile_quota {
                    "额度不足"
                } else if is_fatal_llm_error(&raw_err) {
                    "认证/权限错误"
                } else {
                    "调用失败"
                };
                if chain_advance(state, task_id, &chain, idx, reason).is_none()
                    && !chain_exhausted_notified
                {
                    chain_exhausted_notified = true;
                    crate::engine::record_activity(
                        state,
                        task_id,
                        "llm_failover",
                        "llm-pool",
                        "LLM 配置链内通道均不可用，回退全局通道池",
                        json!({ "reason": last_err }),
                    );
                }
            }
            continue;
        }
        all_errors.push(last_err.clone());
    }
    // 保留每个通道的失败原因，避免只显示最后一个通道而丢失 403 等关键线索。
    let detail = if all_errors.is_empty() {
        last_err
    } else {
        all_errors
            .iter()
            .map(|e| e.chars().take(160).collect::<String>())
            .collect::<Vec<_>>()
            .join("；")
    };
    let retry_tag = if any_soft_failure {
        "【可重试】"
    } else {
        ""
    };
    if chain_mode {
        return Err(ApiError::error(format!(
            "{retry_tag}任务 LLM 配置链已耗尽（已回退全局通道池）：{detail}。请检查通道 Key / 模型权限 / 网关状态，或在任务设置中重新选择配置链"
        )));
    }
    Err(ApiError::error(format!(
        "{retry_tag}LLM 通道池全部失败：{detail}。请检查通道 Key / 模型权限 / 网关状态，或在 LLM 通道池更换可用通道"
    )))
}

/// 通道池运行态 + 各通道状态（供 `/business/llm/pool/status`）。
pub fn pool_status(state: &AppState) -> Result<Value, ApiError> {
    let profiles = load_pool(state)?;
    let now = ruoyi_core::time::now_ts();
    let list: Vec<Value> = profiles
        .iter()
        .map(|p| {
            let cooling = state.llm_pool.is_cooling(p.profile_id);
            let health = state.llm_pool.health(p.profile_id);
            let quota_exhausted = p.quota_limit > 0 && p.quota_used >= p.quota_limit;
            json!({
                "profileId": p.profile_id,
                "profileName": p.profile_name,
                "model": p.model,
                "role": p.role,
                "mock": p.base_url.trim().is_empty(),
                "priority": p.priority,
                "isDefault": p.is_default,
                "quotaLimit": p.quota_limit,
                "quotaUsed": p.quota_used,
                "quotaExhausted": quota_exhausted,
                "cooling": cooling,
                "cooldownSeconds": (health.open_until - now).max(0),
                "fails": health.fails,
                "trips": health.trips,
                "lastError": health.last_error,
                "retryMax": p.retry_max,
                "contextWindow": p.context_window,
                "available": !cooling && !quota_exhausted
            })
        })
        .collect();
    let calls = state
        .db
        .query_one(
            "SELECT COUNT(*) AS calls, COALESCE(SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END),0)::BIGINT AS success, COALESCE(SUM(total_tokens),0)::BIGINT AS totalTokens, COALESCE(SUM(cost_usd),0) AS costUsd FROM biz_llm_call",
            &[],
        )
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    let by_role = state
        .db
        .query_json("SELECT COALESCE(NULLIF(role,''),'general') AS role, COUNT(*)::BIGINT AS calls, COALESCE(SUM(total_tokens),0)::BIGINT AS tokens, COALESCE(SUM(cost_usd),0) AS costUsd FROM biz_llm_call GROUP BY COALESCE(NULLIF(role,''),'general') ORDER BY calls DESC", &[])
        .unwrap_or_default();
    Ok(json!({
        "profiles": list,
        "roundRobinCursor": state.llm_pool.rr.load(std::sync::atomic::Ordering::Relaxed),
        "now": now,
        "calls": calls,
        "byRole": by_role,
        "strategy": "角色路由（planner/worker/mainagent/judge/reporter）+ priority DESC + default DESC，轮询起点递增；任务配置链内故障转移 + 链耗尽回退全局通道池；认证/权限/额度硬错误首次即熔断，瞬时错误连续 3 次熔断，冷却阶梯 1 分钟 → 5 分钟 → 30 分钟；支持配额、重试与按模型定价统计成本"
    }))
}

/// 流式对话补全（供 `/business/llm/chat/stream` SSE）：优先真实通道流式转发增量；
/// 仅当显式开启 `allow_mock_execution` 时才使用离线分片输出，否则 fail-closed 报错。
pub async fn chat_stream(
    state: &AppState,
    agent: &str,
    req: ModelRequest,
    tx: tokio::sync::mpsc::Sender<String>,
) -> Result<ModelResponse, ApiError> {
    ensure_llm_budget(state)?;
    let profiles = load_pool(state)?;
    let mut last_err = String::new();
    let mut tried_any = false;
    for p in profiles.iter().filter(|p| !p.base_url.trim().is_empty()) {
        if state.llm_pool.is_cooling(p.profile_id)
            || (p.quota_limit > 0 && p.quota_used >= p.quota_limit)
        {
            continue;
        }
        tried_any = true;
        let provider = match provider_for(p) {
            Ok(v) => v,
            Err(e) => {
                last_err = format!("通道「{}」初始化失败：{e}", p.profile_name);
                continue;
            }
        };
        let req_json = request_summary(&req);
        let started = std::time::Instant::now();
        match provider.complete_stream(req.clone(), tx.clone()).await {
            Ok(resp) => {
                let _ = state.db.execute(
                    "UPDATE biz_llm_profile SET quota_used = quota_used + 1 WHERE profile_id = ?",
                    &[json!(p.profile_id)],
                );
                record_call(
                    state,
                    0,
                    agent,
                    "chat",
                    p,
                    "success",
                    "",
                    resp.usage.prompt_tokens as i64,
                    resp.usage.completion_tokens as i64,
                    resp.usage.total_tokens as i64,
                    started.elapsed().as_millis() as i64,
                    &req_json,
                    &response_summary(&resp),
                );
                state.llm_pool.record_success(p.profile_id);
                return Ok(resp);
            }
            Err(e) => {
                record_call(
                    state,
                    0,
                    agent,
                    "chat",
                    p,
                    "failed",
                    &e,
                    0,
                    0,
                    0,
                    started.elapsed().as_millis() as i64,
                    &req_json,
                    "",
                );
                let hard = is_hard_llm_failure(&e);
                let cooled = state.llm_pool.record_failure(p.profile_id, hard, &e);
                last_err = format!("通道「{}」流式调用失败：{e}", p.profile_name);
                if let Some(secs) = cooled {
                    last_err = format!("{last_err}；该通道已熔断冷却 {secs} 秒");
                }
                if !should_failover_llm(&e) {
                    return Err(ApiError::error(format!("LLM 流式调用失败: {e}")));
                }
                continue;
            }
        }
    }
    if tried_any || !state.config.allow_mock_execution {
        return Err(ApiError::error(if last_err.is_empty() {
            "未配置可用的真实 LLM 通道：请先在「LLM 通道池」新增并激活一个 base_url 非空的通道（离线 Mock 已停用）".into()
        } else {
            format!("LLM 流式调用失败（所有通道不可用）: {last_err}")
        }));
    }
    // 仅测试/自检显式允许时的离线分片输出
    let text = format!(
        "（Mock 流式回复）已收到 {} 条消息。当前未配置真实 LLM 通道，展示分片流式输出；配置 biz_llm_profile 的 base_url/api_key 后将透传真实模型的 SSE 增量。",
        req.messages.len()
    );
    let chars: Vec<char> = text.chars().collect();
    for chunk in chars.chunks(18) {
        let s: String = chunk.iter().collect();
        if tx.send(s).await.is_err() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(12)).await;
    }
    let usage = ruoyi_harness::Usage::new(20 + req.messages.len() as u64 * 8, 40);
    Ok(ModelResponse {
        content: text,
        tool_calls: vec![],
        usage,
        finish_reason: "stop".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_errors_are_fatal_and_not_transient() {
        let cases = [
            "通道「免费1」第 3 次调用失败：LLM 网关返回 HTTP 403: 403 Forbidden",
            "provider_error: HTTP 401 Unauthorized",
            "invalid_api_key: supplied key is invalid",
            "insufficient_quota: account balance too low",
        ];
        for c in cases {
            assert!(is_fatal_llm_error(c), "should be fatal: {c}");
            assert!(!is_transient_llm_error(c), "must not be retried: {c}");
        }
    }

    #[test]
    fn transient_errors_are_retried() {
        let cases = [
            "provider_error: upstream temporarily unavailable",
            "HTTP 429 Too Many Requests",
            "HTTP 502 Bad Gateway",
            "connection reset by peer",
            "request timeout",
        ];
        for c in cases {
            assert!(!is_fatal_llm_error(c), "should be retryable: {c}");
            assert!(is_transient_llm_error(c), "should be transient: {c}");
        }
    }

    #[test]
    fn failover_policy_matches_original() {
        assert!(should_failover_llm(
            "LLM 网关返回 HTTP 403: <html>403 Forbidden</html>"
        ));
        assert!(is_hard_llm_failure("LLM 网关返回 HTTP 403: 403 Forbidden"));
        assert!(should_failover_llm("HTTP 429 Too Many Requests"));
        assert!(should_failover_llm("error sending request for url"));
        assert!(should_failover_llm(
            "LLM 网关返回 HTTP 404: model not found"
        ));
        assert!(is_hard_llm_failure("HTTP 403 Forbidden"));
        assert!(!is_hard_llm_failure("HTTP 503 Service Unavailable"));
        assert!(!should_failover_llm("HTTP 400 Bad Request: invalid model"));
        assert!(!should_failover_llm(
            "context_length_exceeded: maximum context length"
        ));
        assert!(!is_fatal_llm_pool_error(
            "【可重试】任务 LLM 配置链已耗尽：HTTP 403"
        ));
        assert!(is_fatal_llm_pool_error("任务 LLM 配置链已耗尽：HTTP 403"));
    }

    #[test]
    fn pool_breaker_hard_trips_immediately_and_transient_after_three() {
        use crate::state::LlmPoolState;
        let st = LlmPoolState::new();
        assert_eq!(st.record_failure(1, true, "403"), Some(60));
        assert!(st.is_cooling(1));
        assert_eq!(st.health(1).trips, 1);
        st.record_success(1);
        assert!(!st.is_cooling(1));
        assert_eq!(st.record_failure(2, false, "timeout"), None);
        assert_eq!(st.record_failure(2, false, "timeout"), None);
        assert_eq!(st.record_failure(2, false, "timeout"), Some(60));
        assert!(st.is_cooling(2));
        let st2 = LlmPoolState::new();
        assert_eq!(st2.record_failure(3, true, "403"), Some(60));
        assert_eq!(st2.record_failure(3, true, "403"), Some(300));
        assert_eq!(st2.record_failure(3, true, "403"), Some(1800));
    }
}
