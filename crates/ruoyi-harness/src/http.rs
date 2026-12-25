//! 原生 HTTP 执行器（对齐 `tools_http.go` 的核心能力）：
//! 在 Rust 内直接发请求（走统一出口/代理配置）、结构化回执、任务级 cookie 会话（可跨请求复用，持久化由服务端负责）。

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use ruoyi_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

// ==================== 按 host 共享限速池 ====================
//
// 进程内所有原生 HTTP 请求（agent 工具 / 手工请求）打同一 host 时共享最小间隔，
// 无论多少 worker / 工具并发都自动限速，防止并发打爆目标触发 WAF 封禁。
// 默认每 host 最小间隔 300ms（≈3.3 req/s），可用环境变量 RUOYI_HOST_MIN_INTERVAL_MS
// 或 set_host_min_interval_ms 调整（0 = 关闭）。

static HOST_MIN_INTERVAL_MS: AtomicU64 = AtomicU64::new(300);
static HOST_RATE_INIT: OnceLock<()> = OnceLock::new();
static HOST_RATE_LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

fn host_rate_map() -> &'static Mutex<HashMap<String, Instant>> {
    HOST_RATE_LAST.get_or_init(|| Mutex::new(HashMap::new()))
}

fn init_host_interval_from_env() {
    HOST_RATE_INIT.get_or_init(|| {
        if let Ok(v) = std::env::var("RUOYI_HOST_MIN_INTERVAL_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                HOST_MIN_INTERVAL_MS.store(ms, Ordering::Relaxed);
            }
        }
    });
}

/// 调整全局每 host 最小间隔（毫秒）；0 表示关闭限速。
pub fn set_host_min_interval_ms(ms: u64) {
    HOST_MIN_INTERVAL_MS.store(ms, Ordering::Relaxed);
}

pub fn host_min_interval_ms() -> u64 {
    init_host_interval_from_env();
    HOST_MIN_INTERVAL_MS.load(Ordering::Relaxed)
}

/// 从 URL 提取归一化 host（小写、去端口；IPv6 字面量保留方括号内地址）。
pub fn host_of_url(url: &str) -> String {
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let h = if host_port.starts_with('[') {
        match host_port.find(']') {
            Some(end) => &host_port[..=end],
            None => host_port,
        }
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    h.trim().to_lowercase()
}

/// 阻塞直到该 host 距上一次请求预约时间 ≥ 最小间隔（并发安全：预约未来槽位）。
pub async fn host_wait_url(url: &str) {
    let interval_ms = host_min_interval_ms();
    if interval_ms == 0 {
        return;
    }
    let host = host_of_url(url);
    if host.is_empty() {
        return;
    }
    let interval = Duration::from_millis(interval_ms);
    let wait = {
        let mut map = match host_rate_map().lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        // 简单清理：映射过大时移除已过期的条目
        if map.len() > 4096 {
            let now = Instant::now();
            map.retain(|_, t| *t + interval > now);
        }
        let now = Instant::now();
        let next = match map.get(&host) {
            Some(last) => (*last + interval).max(now),
            None => now,
        };
        map.insert(host, next);
        next.saturating_duration_since(now)
    };
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub timeout_s: u64,
}

impl HttpRequestSpec {
    pub fn new(method: &str, url: &str) -> Self {
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers: vec![],
            body: None,
            timeout_s: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpReceipt {
    pub url: String,
    pub method: String,
    pub status_code: i64,
    pub headers: Vec<(String, String)>,
    pub set_cookies: Vec<String>,
    /// 截断后的响应正文（最多 64KB，用于回执与流量存储）
    pub body: String,
    pub body_len: usize,
    pub body_sha256: String,
    pub elapsed_ms: u64,
}

const MAX_BODY: usize = 64 * 1024;

/// 发送一次原生 HTTP 请求；`cookie_header` 非空时自动附带 `Cookie` 头；
/// `proxy` 非空时通过指定代理（http/socks5）出网（出口回执 / 代理池）。
pub async fn send_http(
    spec: &HttpRequestSpec,
    cookie_header: Option<&str>,
    proxy: Option<&str>,
) -> Result<HttpReceipt, String> {
    let method = reqwest::Method::from_bytes(spec.method.trim().to_uppercase().as_bytes())
        .map_err(|e| format!("非法 HTTP 方法 {}: {e}", spec.method))?;
    // 按 host 共享限速池：多 worker 并发同目标自动限速（默认 300ms/host）
    host_wait_url(&spec.url).await;
    let timeout = std::time::Duration::from_secs(spec.timeout_s.clamp(1, 120));
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true);
    if let Some(proxy_url) = proxy {
        if !proxy_url.trim().is_empty() {
            let p = reqwest::Proxy::all(proxy_url.trim())
                .map_err(|e| format!("非法代理地址 {proxy_url}: {e}"))?;
            builder = builder.proxy(p);
        }
    }
    let client = builder
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;
    let mut headers = HeaderMap::new();
    for (k, v) in &spec.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, val);
        }
    }
    if let Some(cookie) = cookie_header {
        if !cookie.is_empty() {
            if let Ok(val) = HeaderValue::from_str(cookie) {
                headers.insert(reqwest::header::COOKIE, val);
            }
        }
    }
    let started = Instant::now();
    let mut req = client.request(method.clone(), &spec.url).headers(headers);
    if let Some(body) = &spec.body {
        req = req.body(body.clone());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("HTTP 请求失败: {e}"))?;
    let status = resp.status().as_u16() as i64;
    let mut out_headers = Vec::new();
    let mut set_cookies = Vec::new();
    for (name, value) in resp.headers().iter() {
        let v = value.to_str().unwrap_or("").to_string();
        out_headers.push((name.as_str().to_string(), v.clone()));
        if name.as_str().eq_ignore_ascii_case("set-cookie") {
            set_cookies.push(v);
        }
    }
    let full = resp
        .bytes()
        .await
        .map_err(|e| format!("读取响应体失败: {e}"))?;
    let body_len = full.len();
    let body_sha256 = sha256_hex(&full);
    let body = String::from_utf8_lossy(&full[..full.len().min(MAX_BODY)]).to_string();
    Ok(HttpReceipt {
        url: spec.url.clone(),
        method: method.as_str().to_string(),
        status_code: status,
        headers: out_headers,
        set_cookies,
        body,
        body_len,
        body_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// 判断响应是否更像「代理层失败」而非目标业务响应：
/// - 407 Proxy Authentication Required（代理要求认证）
/// - 403 + `x-content-type-options: nosniff` + 纯文本 `Forbidden`/空正文（Go 代理/网关拒绝）
/// - 501/502/503/504 + 小体积纯文本/空正文（免费代理/网关自身错误，非目标 HTML 错误页）
///
/// 免费代理池常见返回 `Forbidden\n`（Go `http.Error` 风格）或 502/503/504 纯文本，
/// 若不做识别，目标请求会被误判为 403/50x 导致登录/接口测试全盘失败。
pub fn looks_like_proxy_failure(r: &HttpReceipt) -> bool {
    let small_plain = r.body_len <= 256 && !r.body.contains('<');
    match r.status_code {
        407 => true,
        403 => {
            let nosniff = r.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("x-content-type-options")
                    && v.trim().eq_ignore_ascii_case("nosniff")
            });
            let body = r.body.trim();
            nosniff && (body.is_empty() || body.eq_ignore_ascii_case("forbidden"))
        }
        501..=504 => small_plain,
        _ => false,
    }
}

/// 带直连回退的 HTTP 发送：先按 `proxy` 出网；若命中代理层失败特征（或代理连接失败），
/// 自动直连重试一次。返回 `(回执, 代理失败原因)`：走代理成功时原因为 `None`。
pub async fn send_http_resilient(
    spec: &HttpRequestSpec,
    cookie_header: Option<&str>,
    proxy: Option<&str>,
) -> Result<(HttpReceipt, Option<String>), String> {
    let Some(p) = proxy.filter(|p| !p.trim().is_empty()) else {
        return send_http(spec, cookie_header, None)
            .await
            .map(|r| (r, None));
    };
    match send_http(spec, cookie_header, Some(p)).await {
        Ok(r) if !looks_like_proxy_failure(&r) => Ok((r, None)),
        Ok(r) => {
            let reason = format!("出口代理 {p} 返回疑似代理层错误 HTTP {}", r.status_code);
            match send_http(spec, cookie_header, None).await {
                Ok(d) => Ok((d, Some(reason))),
                Err(e) => Err(format!("{reason}；直连重试失败: {e}")),
            }
        }
        Err(e) => {
            let reason = format!("出口代理 {p} 请求失败: {e}");
            match send_http(spec, cookie_header, None).await {
                Ok(d) => Ok((d, Some(reason))),
                Err(e2) => Err(format!("{reason}；直连重试失败: {e2}")),
            }
        }
    }
}

/// 把 `Set-Cookie` 响应头合并进 cookie 列表（按 name 覆盖，保留 path 之外的最小语义）。
pub fn merge_set_cookies(jar: &mut Vec<(String, String)>, set_cookies: &[String]) {
    for sc in set_cookies {
        if let Some(pair) = sc.split(';').next() {
            if let Some((k, v)) = pair.split_once('=') {
                let name = k.trim().to_string();
                let value = v.trim().to_string();
                if name.is_empty() {
                    continue;
                }
                if let Some(existing) = jar.iter_mut().find(|(n, _)| *n == name) {
                    existing.1 = value;
                } else {
                    jar.push((name, value));
                }
            }
        }
    }
}

pub fn cookie_header(jar: &[(String, String)]) -> String {
    jar.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// 从 `username/password` 字段构造表单或 JSON 登录请求体。
pub fn build_login_body(
    username: &str,
    password: &str,
    user_field: &str,
    pass_field: &str,
    as_json: bool,
) -> (String, String) {
    let uf = if user_field.is_empty() {
        "username"
    } else {
        user_field
    };
    let pf = if pass_field.is_empty() {
        "password"
    } else {
        pass_field
    };
    if as_json {
        (
            "application/json".to_string(),
            serde_json::json!({ uf: username, pf: password }).to_string(),
        )
    } else {
        let encoded = format!(
            "{}={}&{}={}",
            urlencode(uf),
            urlencode(username),
            urlencode(pf),
            urlencode(password)
        );
        ("application/x-www-form-urlencoded".to_string(), encoded)
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_failure_signatures() {
        let mk = |code: i64, headers: Vec<(&str, &str)>, body: &str| HttpReceipt {
            url: "http://example.test/".into(),
            method: "GET".into(),
            status_code: code,
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            set_cookies: vec![],
            body: body.to_string(),
            body_len: body.len(),
            body_sha256: String::new(),
            elapsed_ms: 1,
        };
        // Go 风格代理拒绝：403 + nosniff + 纯文本 Forbidden
        assert!(looks_like_proxy_failure(&mk(
            403,
            vec![
                ("content-type", "text/plain; charset=utf-8"),
                ("x-content-type-options", "nosniff")
            ],
            "Forbidden\n"
        )));
        // 目标自己的 HTML/JSON 403 不是代理层失败
        assert!(!looks_like_proxy_failure(&mk(
            403,
            vec![("content-type", "text/html")],
            "<html>Forbidden</html>"
        )));
        assert!(!looks_like_proxy_failure(&mk(
            403,
            vec![],
            "{\"code\":403,\"msg\":\"无权限\"}"
        )));
        assert!(looks_like_proxy_failure(&mk(407, vec![], "")));
        assert!(looks_like_proxy_failure(&mk(502, vec![], "Bad Gateway")));
        assert!(!looks_like_proxy_failure(&mk(
            502,
            vec![("content-type", "text/html")],
            "<html>502 Bad Gateway</html>"
        )));
        assert!(!looks_like_proxy_failure(&mk(404, vec![], "Not Found")));
        assert!(!looks_like_proxy_failure(&mk(200, vec![], "ok")));
    }

    #[test]
    fn cookie_jar_merges_and_formats() {
        let mut jar = Vec::new();
        merge_set_cookies(
            &mut jar,
            &["JSESSIONID=abc123; Path=/; HttpOnly".to_string()],
        );
        merge_set_cookies(&mut jar, &["theme=dark; Path=/".to_string()]);
        merge_set_cookies(&mut jar, &["JSESSIONID=xyz789; Path=/".to_string()]);
        assert_eq!(cookie_header(&jar), "JSESSIONID=xyz789; theme=dark");
        let (ct, body) = build_login_body("admin", "p@ss word", "", "", false);
        assert_eq!(ct, "application/x-www-form-urlencoded");
        assert_eq!(body, "username=admin&password=p%40ss+word");
        let (ct2, body2) = build_login_body("admin", "123", "user", "pass", true);
        assert_eq!(ct2, "application/json");
        assert_eq!(body2, "{\"pass\":\"123\",\"user\":\"admin\"}");
    }
}
