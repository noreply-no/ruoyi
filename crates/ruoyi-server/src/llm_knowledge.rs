//! LLM 厂商知识层（1:1 对齐 `llmpresets` / `server/llm_presets_api.go`）：
//! - 32 个厂商预设（官方 / 聚合 / 本地 / 中转），内嵌静态资源
//! - 模型元数据推断（上下文窗口 / 输出上限 / 推理 / 视觉 / 字段名）
//! - Base URL 确定性归一（能确定就改、不确定只建议），协议建议需用户确认
//! - 在线拉取模型列表（失败回退预置），连通分诊（错误分类讲人话）
//!
//! 所有接口只读或纯计算；不写库、不改变既有 LLM 端点行为。

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{Value, json};

const PRESETS_JSON: &str = include_str!("../assets/llm/presets.json");
const META_JSON: &str = include_str!("../assets/llm/meta.json");

static VERSION_SEGMENT_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^v\d+[a-z0-9.]*$").unwrap());

const ENDPOINT_SUFFIXES: [&str; 5] = [
    "/chat/completions",
    "/responses",
    "/v1/messages",
    "/messages",
    "/models",
];

/// 内嵌厂商预设（原样返回给前端）。
pub fn presets() -> Value {
    serde_json::from_str(PRESETS_JSON).unwrap_or_else(|_| json!([]))
}

/// 内嵌模型元数据快照。
fn meta_models() -> Value {
    let parsed: Value = serde_json::from_str(META_JSON).unwrap_or_else(|_| json!({}));
    parsed.get("models").cloned().unwrap_or_else(|| json!({}))
}

fn preset_contains(preset: &Value, key: &str) -> bool {
    preset
        .get("models")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .any(|x| x.get("id").and_then(|s| s.as_str()) == Some(key))
        })
        .unwrap_or(false)
}

/// 模型元数据推断：meta（快照）> preset（厂商预设条目）> none。
pub fn model_meta(model: &str, format: &str) -> Value {
    let model = model.trim();
    let lower = model.to_lowercase();
    let models = meta_models();
    let mut out = json!({
        "model": model,
        "context_k": 0,
        "reasoning": false,
        "source": "none",
        "vision": false,
        "vision_source": "default",
    });

    // 1) 元数据快照（精确匹配优先）
    let hit = models.get(model).or_else(|| {
        models.as_object().and_then(|obj| {
            obj.iter()
                .find(|(k, _)| k.to_lowercase() == lower)
                .map(|(_, v)| v)
        })
    });
    if let Some(m) = hit {
        out["context_k"] = json!(m.get("context_k").and_then(|v| v.as_i64()).unwrap_or(0));
        out["reasoning"] = json!(
            m.get("reasoning")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        );
        out["source"] = json!("meta");
        if let Some(v) = m.get("max_output") {
            out["max_output_k"] = v.clone();
        }
        if let Some(v) = m.get("max_tokens") {
            out["max_tokens"] = v.clone();
        }
        if let Some(v) = m.get("max_tokens_field") {
            out["max_tokens_field"] = v.clone();
        }
        if let Some(v) = m.get("thinking_type") {
            out["thinking_type"] = v.clone();
        }
        if let Some(v) = m.get("reasoning_effort") {
            out["reasoning_effort"] = v.clone();
        }
        if let Some(v) = m.get("vision") {
            out["vision"] = v.clone();
            out["vision_source"] = json!("preset");
        }
        return out;
    }

    // 2) 厂商预设条目
    if let Value::Array(ps) = presets() {
        for p in ps {
            if let Some(arr) = p.get("models").and_then(|m| m.as_array()) {
                if let Some(me) = arr.iter().find(|x| {
                    x.get("id")
                        .and_then(|s| s.as_str())
                        .map(|s| s.to_lowercase() == lower)
                        .unwrap_or(false)
                }) {
                    out["context_k"] =
                        json!(me.get("context_k").and_then(|v| v.as_i64()).unwrap_or(0));
                    out["reasoning"] = json!(
                        me.get("reasoning")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                    );
                    out["source"] = json!("preset");
                    for k in [
                        "max_tokens",
                        "max_tokens_field",
                        "thinking_type",
                        "reasoning_effort",
                        "user_agent",
                    ] {
                        if let Some(v) = me.get(k) {
                            out[k] = v.clone();
                        }
                    }
                    if let Some(v) = p.get("max_tokens") {
                        if out.get("max_tokens").map(|x| x.is_null()).unwrap_or(true) {
                            out["max_tokens"] = v.clone();
                        }
                    }
                    return out;
                }
            }
        }
    }

    // 3) 模型名启发式（视觉）
    let vision_words = [
        "gpt-4o",
        "claude-3",
        "claude-opus-4",
        "claude-sonnet-4",
        "gemini",
        "qwen-vl",
        "qwen2-vl",
        "qwen3-vl",
        "vl-",
        "vision",
        "glm-4v",
        "minicpm-v",
    ];
    if vision_words.iter().any(|w| lower.contains(w)) {
        out["vision"] = json!(true);
        out["vision_source"] = json!("name");
    }
    let _ = (preset_contains, format);
    out
}

pub fn normalize_format(format: &str) -> &str {
    match format {
        "anthropic" => "anthropic",
        "openai-responses" => "openai-responses",
        _ => "openai",
    }
}

fn versioned_path(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .map(|seg| VERSION_SEGMENT_RE.is_match(seg))
        .unwrap_or(false)
}

fn known_openai_path(host: &str) -> &'static str {
    let h = host.to_lowercase();
    if h.contains("dashscope") {
        return "/compatible-mode/v1";
    }
    if h.contains("generativelanguage.googleapis.com") {
        return "/v1beta/openai";
    }
    ""
}

/// Base URL 归一：确定才 confident，不确定只给 note。
pub fn normalize_base_url(format: &str, raw: &str) -> Value {
    let input = raw.trim();
    let mut out = json!({ "normalized": input, "changed": false, "confident": false, "note": "" });
    if input.is_empty() {
        return out;
    }
    // 纯字符串处理（Rust 标准库无 URL 解析依赖，这里做等价的确定性归一）
    let mut s = input.to_string();
    if let Some(pos) = s.find(['?', '#']) {
        s.truncate(pos);
        out["note"] = json!("已去掉查询参数/片段");
    }
    while s.ends_with('/') {
        s.pop();
    }
    let mut path_changed = false;
    loop {
        let mut trimmed = false;
        for suffix in ENDPOINT_SUFFIXES {
            if s.ends_with(suffix) {
                s.truncate(s.len() - suffix.len());
                while s.ends_with('/') {
                    s.pop();
                }
                trimmed = true;
                path_changed = true;
                break;
            }
        }
        if !trimmed {
            break;
        }
    }
    if path_changed {
        append_note(&mut out, "已去掉完整端点后缀");
    }
    let fmt = normalize_format(format);
    let (scheme_end, rest) = match s.find("://") {
        Some(p) => (p + 3, &s[p + 3..]),
        None => {
            out["note"] = json!("地址不是合法的 http(s) URL");
            return out;
        }
    };
    let scheme = &s[..scheme_end - 3];
    if scheme != "http" && scheme != "https" {
        out["note"] = json!("地址不是合法的 http(s) URL");
        return out;
    }
    let host_end = rest.find('/').unwrap_or(rest.len());
    let host = &rest[..host_end];
    if host.is_empty() {
        out["note"] = json!("地址不是合法的 http(s) URL");
        return out;
    }
    let path = if host_end < rest.len() {
        &rest[host_end..]
    } else {
        ""
    };
    let lower_path = path.to_lowercase();

    let mut final_path = path.to_string();
    let mut confident = path_changed;
    if fmt == "openai" || fmt == "openai-responses" {
        if path.is_empty() {
            let known = known_openai_path(host);
            final_path = if known.is_empty() {
                "/v1".to_string()
            } else {
                known.to_string()
            };
            confident = true;
            let note = if known.is_empty() {
                "已补全 /v1"
            } else {
                "已按常见网关补全路径"
            };
            append_note(&mut out, note);
        } else if lower_path.ends_with("/compatible-mode") {
            final_path.push_str("/v1");
            confident = true;
            append_note(&mut out, "已补全 /v1");
        } else if lower_path.ends_with("/openai") && !versioned_path(path) {
            final_path.push_str("/v1");
            confident = true;
            append_note(&mut out, "已补全 /v1");
        } else if !versioned_path(path) {
            out["note"] =
                json!("该地址可能缺少版本后缀（常见为 <base>/v1）；点「测试连接」可自动探测");
            final_path = path.to_string();
        }
    } else if fmt == "anthropic" && lower_path.ends_with("/v1") {
        final_path.truncate(final_path.len() - 3);
        confident = true;
        append_note(
            &mut out,
            "已去掉多余的 /v1（Anthropic 客户端会自行拼接 /v1/messages）",
        );
    }

    let normalized = format!("{}://{}{}", scheme, host, final_path.trim_end_matches('/'));
    out["normalized"] = json!(normalized);
    out["changed"] = json!(normalized != input);
    out["confident"] = json!(confident);
    out
}

fn append_note(out: &mut Value, note: &str) {
    let cur = out.get("note").and_then(|v| v.as_str()).unwrap_or("");
    let joined = if cur.is_empty() {
        note.to_string()
    } else {
        format!("{}；{}", cur, note)
    };
    out["note"] = json!(joined);
}

/// 协议建议（需用户确认才切换）：根据模型名与地址形状推断。
pub fn protocol_hint(format: &str, base_url: &str, model: &str) -> (String, String) {
    let fmt = normalize_format(format);
    let raw = base_url.trim();
    let lower_url = raw.to_lowercase();
    // 拆出 host / path（不依赖 URL 库）
    let (host, path) = match lower_url.find("://") {
        Some(p) => {
            let rest = &lower_url[p + 3..];
            match rest.find('/') {
                Some(i) => (
                    rest[..i].split(':').next().unwrap_or("").to_string(),
                    rest[i..].trim_end_matches('/').to_string(),
                ),
                None => (
                    rest.split(':').next().unwrap_or("").to_string(),
                    String::new(),
                ),
            }
        }
        None => (String::new(), lower_url.trim_end_matches('/').to_string()),
    };
    if path.contains("/compatible-mode") && fmt != "openai" {
        return ("openai".into(), "该地址是 OpenAI 兼容模式端点".into());
    }
    if path.ends_with("/anthropic") && fmt != "anthropic" {
        return (
            "anthropic".into(),
            "该地址以 /anthropic 结尾，通常走 Anthropic 协议".into(),
        );
    }
    if host == "api.anthropic.com" && fmt != "anthropic" {
        return ("anthropic".into(), "这是 Anthropic 官方地址".into());
    }
    if host.contains("dashscope.aliyuncs.com") && fmt != "openai" {
        return ("openai".into(), "百炼兼容模式走 OpenAI 协议".into());
    }
    let m = model.trim().to_lowercase();
    if m.starts_with("claude") && fmt != "anthropic" {
        return ("anthropic".into(), "模型名以 claude 开头".into());
    }
    if (m.starts_with("gpt-") || m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4"))
        && fmt == "anthropic"
    {
        return ("openai".into(), "该模型通常走 OpenAI 协议".into());
    }
    (String::new(), String::new())
}

/// 按协议补全默认 Base URL（与 fetchProviderModels / defaultModelBase 一致）。
pub fn default_base_url(format: &str, base: &str) -> String {
    let b = base.trim();
    if !b.is_empty() {
        return b.to_string();
    }
    match normalize_format(format) {
        "anthropic" => "https://api.anthropic.com".into(),
        _ => "https://api.openai.com/v1".into(),
    }
}

/// 协议对应的地址候选（首个是归一结果，其次补 /v1 变体），用于连通探测。
pub fn base_candidates(format: &str, raw: &str) -> Vec<String> {
    let fmt = normalize_format(format);
    let norm = normalize_base_url(fmt, raw);
    let normalized = norm
        .get("normalized")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: &str| {
        let t = s.trim().trim_end_matches('/').to_string();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    };
    add(&normalized);
    if normalized.is_empty() {
        return out;
    }
    let path = match normalized.find("://") {
        Some(p) => {
            let rest = &normalized[p + 3..];
            match rest.find('/') {
                Some(i) => &rest[i..],
                None => "",
            }
        }
        None => "",
    };
    if fmt == "anthropic" {
        if !path.to_lowercase().ends_with("/v1") {
            add(&format!("{normalized}/v1"));
        }
    } else if !versioned_path(path) {
        add(&format!("{normalized}/v1"));
    }
    out
}

/// 一次模型列表拉取的结果。
pub struct ModelFetchResult {
    pub models: Vec<String>,
    pub status_code: i64,
    pub error: String,
    pub reachable: bool,
}

fn build_llm_client(proxy: &str, timeout_secs: u64) -> Result<reqwest::Client, String> {
    let mut builder =
        reqwest::Client::builder().timeout(std::time::Duration::from_secs(timeout_secs));
    let p = proxy.trim();
    if !p.is_empty() {
        let proxy = reqwest::Proxy::all(p).map_err(|e| format!("非法代理地址 {p}: {e}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("构建 HTTP 客户端失败: {e}"))
}

fn parse_model_ids(text: &str) -> Result<Vec<String>, String> {
    let parsed: Value = serde_json::from_str(text).map_err(|e| format!("解析响应失败: {e}"))?;
    Ok(parsed
        .get("data")
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    m.get("id")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                })
                .collect()
        })
        .unwrap_or_default())
}

async fn fetch_candidates(
    candidates: Vec<(String, bool)>,
    api_key: &str,
    proxy: &str,
    user_agent: &str,
) -> ModelFetchResult {
    let client = match build_llm_client(proxy, 30) {
        Ok(c) => c,
        Err(e) => {
            return ModelFetchResult {
                models: vec![],
                status_code: 0,
                error: e,
                reachable: false,
            };
        }
    };
    let mut last_code = 0i64;
    let mut last_err = String::new();
    let mut reachable = false;
    let mut empty_ok = false;
    for (url, anthropic) in candidates {
        let mut req = client.get(&url);
        if anthropic {
            req = req
                .header("x-api-key", api_key)
                .header("anthropic-version", "2023-06-01");
        } else {
            req = req.header("Authorization", format!("Bearer {api_key}"));
        }
        if !user_agent.trim().is_empty() {
            req = req.header("User-Agent", user_agent.trim());
        }
        match req.send().await {
            Ok(resp) => {
                reachable = true;
                let code = resp.status().as_u16() as i64;
                last_code = code;
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                if status.is_success() {
                    match parse_model_ids(&text) {
                        Ok(models) if !models.is_empty() => {
                            return ModelFetchResult {
                                models,
                                status_code: code,
                                error: String::new(),
                                reachable: true,
                            };
                        }
                        Ok(_) => empty_ok = true,
                        Err(e) => last_err = e,
                    }
                } else {
                    let snippet: String = text.chars().take(512).collect();
                    last_err = format!("API 返回 {code}: {snippet}");
                }
            }
            Err(e) => {
                last_err = format!("请求失败: {e}");
            }
        }
    }
    if empty_ok && last_err.is_empty() {
        last_err = "all candidates returned empty lists".into();
    }
    ModelFetchResult {
        models: vec![],
        status_code: last_code,
        error: last_err,
        reachable,
    }
}

/// 在线拉取模型列表：按协议尝试候选端点，返回首个非空列表（对齐 fetchProviderModels）。
pub async fn fetch_models(
    format: &str,
    base_url: &str,
    api_key: &str,
    proxy: &str,
    user_agent: &str,
) -> ModelFetchResult {
    let fmt = normalize_format(format);
    let mut b = base_url.trim().trim_end_matches('/').to_string();
    let mut candidates: Vec<(String, bool)> = Vec::new();
    if fmt == "anthropic" {
        if b.is_empty() {
            b = "https://api.anthropic.com".into();
        }
        if let Some(x) = b.strip_suffix("/v1/messages") {
            b = x.trim_end_matches('/').to_string();
        }
        candidates.push((format!("{b}/v1/models"), true));
        // Anthropic 兼容第三方常把模型列表放在 OpenAI 路径
        if let Some(root) = b.strip_suffix("/anthropic") {
            let root = root.trim_end_matches('/');
            candidates.push((format!("{root}/models"), false));
            candidates.push((format!("{root}/v1/models"), false));
        }
    } else {
        if b.is_empty() {
            b = "https://api.openai.com/v1".into();
        }
        if let Some(x) = b.strip_suffix("/chat/completions") {
            b = x.trim_end_matches('/').to_string();
        }
        if let Some(x) = b.strip_suffix("/responses") {
            b = x.trim_end_matches('/').to_string();
        }
        candidates.push((format!("{b}/models"), false));
    }
    fetch_candidates(candidates, api_key, proxy, user_agent).await
}

/// 在指定 Base URL 上拉一次模型列表（探测专用，与 fetch_models 同候选逻辑）。
pub async fn fetch_models_at(
    format: &str,
    base_url: &str,
    api_key: &str,
    proxy: &str,
    user_agent: &str,
) -> ModelFetchResult {
    let fmt = normalize_format(format);
    let b = base_url.trim().trim_end_matches('/').to_string();
    let mut candidates: Vec<(String, bool)> = Vec::new();
    if fmt == "anthropic" {
        candidates.push((format!("{b}/v1/models"), true));
        if let Some(root) = b.strip_suffix("/anthropic") {
            let root = root.trim_end_matches('/');
            candidates.push((format!("{root}/models"), false));
            candidates.push((format!("{root}/v1/models"), false));
        }
    } else {
        candidates.push((format!("{b}/models"), false));
    }
    fetch_candidates(candidates, api_key, proxy, user_agent).await
}

/// 错误文本脱敏：绝不回显 API Key，并截断过长内容。
pub fn sanitize_error(s: &str, api_key: &str) -> String {
    let mut out = s.trim().to_string();
    let key = api_key.trim();
    if !key.is_empty() {
        out = out.replace(key, "***");
    }
    if out.chars().count() > 300 {
        out = out.chars().take(300).collect::<String>() + "…";
    }
    out
}

/// URL 失焦提示（纯本地计算，不发网络请求）。
pub fn url_hint(format: &str, base_url: &str, model: &str) -> Value {
    let norm = normalize_base_url(format, base_url);
    let (suggested, reason) = protocol_hint(format, base_url, model);
    let mut out = norm;
    out["suggested_format"] = json!(suggested);
    out["protocol_reason"] = json!(reason);
    if !suggested.is_empty() && suggested != normalize_format(format) {
        out["suggested_base_url"] = json!(normalize_base_url(&suggested, base_url)["normalized"]);
    }
    out
}

/// 按预设 id 取常用模型列表（供前端模型下拉回退）。
pub fn preset_models(preset_id: &str) -> Vec<String> {
    if let Value::Array(ps) = presets() {
        for p in ps {
            if p.get("id").and_then(|v| v.as_str()) == Some(preset_id) {
                return p
                    .get("models")
                    .and_then(|m| m.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| {
                                x.get("id").and_then(|s| s.as_str()).map(str::to_string)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
            }
        }
    }
    Vec::new()
}

/// 连通分诊：把 HTTP 状态码 / 错误文本归类成人话。
pub fn humanize_check_error(status: Option<i64>, error: &str) -> (String, String) {
    let e = error.to_lowercase();
    let code = status.unwrap_or(0);
    if e.contains("timed out")
        || e.contains("timeout")
        || e.contains("connect")
        || e.contains("dns")
    {
        return (
            "network".into(),
            "网络不可达或连接超时：检查地址、代理与防火墙".into(),
        );
    }
    if code == 401
        || e.contains("401")
        || e.contains("unauthorized")
        || e.contains("invalid api key")
        || e.contains("authentication")
    {
        return (
            "key_invalid".into(),
            "API Key 无效或已过期：到厂商控制台确认 Key".into(),
        );
    }
    if code == 404 || e.contains("404") || e.contains("not found") {
        return (
            "path_or_format".into(),
            "接口路径或协议不匹配：检查 Base URL 是否缺 /v1，或协议选错".into(),
        );
    }
    if code == 429 || e.contains("429") || e.contains("rate limit") {
        return (
            "quota".into(),
            "触发限流或额度不足：稍后重试或更换通道".into(),
        );
    }
    if code >= 500 || e.contains("500") || e.contains("502") || e.contains("503") {
        return (
            "server_error".into(),
            "服务端错误：厂商网关暂时不可用".into(),
        );
    }
    if e.contains("empty") || e.contains("no models") {
        return (
            "empty_list".into(),
            "返回空列表：网关兼容性问题，试试「测试连接」自动探测".into(),
        );
    }
    ("unknown".into(), error.chars().take(200).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_loaded() {
        let p = presets();
        assert!(p.as_array().map(|a| a.len() == 32).unwrap_or(false));
    }

    #[test]
    fn normalize_strips_endpoint_and_adds_v1() {
        let r = normalize_base_url("openai", "https://api.example.com/v1/chat/completions");
        assert_eq!(r["normalized"], "https://api.example.com/v1");
        assert_eq!(r["confident"], true);
    }

    #[test]
    fn normalize_anthropic_removes_v1() {
        let r = normalize_base_url("anthropic", "https://api.anthropic.com/v1");
        assert_eq!(r["normalized"], "https://api.anthropic.com");
    }

    #[test]
    fn protocol_hint_claude() {
        let (f, _) = protocol_hint("openai", "https://api.x.com/v1", "claude-opus-4-8");
        assert_eq!(f, "anthropic");
    }

    #[test]
    fn model_meta_from_snapshot() {
        let m = model_meta("gpt-5.2", "openai");
        assert_eq!(m["source"], "meta");
        assert!(m["context_k"].as_i64().unwrap_or(0) > 0);
    }
}
