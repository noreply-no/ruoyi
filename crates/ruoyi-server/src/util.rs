//! 服务端通用工具：错误转换、CSV 导出、客户端信息解析、参数读取。

use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use ruoyi_core::response::ApiError;
use ruoyi_store::StoreError;
use serde_json::{Value, json};

pub type ApiResp = Result<axum::Json<Value>, ApiError>;

pub fn db_err(e: StoreError) -> ApiError {
    match e {
        StoreError::NotFound(msg) => ApiError::not_found(msg),
        StoreError::Other(msg) => ApiError::new(ruoyi_core::response::code::WARN, msg),
        other => ApiError::error(format!("数据库操作失败: {other}")),
    }
}

pub fn json_ok(mut v: Value) -> ApiResp {
    // 统一脱敏：响应中不得出现 GitHub Actions 运行器绝对路径
    crate::redact::sanitize_value(&mut v);
    Ok(axum::Json(v))
}

pub fn body_str(body: &Value, key: &str) -> String {
    body.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn body_i64(body: &Value, key: &str) -> i64 {
    body.get(key)
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0)
}

/// CSV 单元格转义。
pub fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// 将行数组导出为 CSV 响应（带 UTF-8 BOM 便于 Excel 打开中文）。
pub fn csv_response(filename: &str, headers: &[&str], rows: &[Vec<String>]) -> Response {
    let mut out = String::from("\u{feff}");
    out.push_str(&headers.join(","));
    out.push('\n');
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .map(|c| csv_escape(&crate::redact::sanitize_text(c)))
            .collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        out.into_bytes(),
    )
        .into_response()
}

/// 文本文件下载响应（中文报告 / 漏洞详情 Markdown）。
pub fn markdown_response(filename: &str, content: &str) -> Response {
    let content = crate::redact::sanitize_text(content);
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/markdown; charset=utf-8".to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        content.as_bytes().to_vec(),
    )
        .into_response()
}

pub fn json_response(mut v: Value) -> Response {
    crate::redact::sanitize_value(&mut v);
    axum::Json(v).into_response()
}

/// 从请求头解析浏览器 / 操作系统（简化版，用于登录日志）。
pub fn parse_client(user_agent: &str) -> (String, String) {
    let ua = user_agent.to_lowercase();
    let browser = if ua.contains("edg") {
        "Edge"
    } else if ua.contains("chrome") {
        "Chrome"
    } else if ua.contains("firefox") {
        "Firefox"
    } else if ua.contains("safari") {
        "Safari"
    } else if ua.contains("curl") {
        "curl"
    } else if ua.contains("python") || ua.contains("reqwest") {
        "HTTP Client"
    } else {
        "Unknown"
    };
    let os = if ua.contains("windows") {
        "Windows"
    } else if ua.contains("mac os") || ua.contains("macintosh") {
        "macOS"
    } else if ua.contains("android") {
        "Android"
    } else if ua.contains("iphone") || ua.contains("ipad") {
        "iOS"
    } else if ua.contains("linux") {
        "Linux"
    } else {
        "Unknown"
    };
    (browser.to_string(), os.to_string())
}

/// 随机伪造浏览器与操作系统（系统监控三张表落库用，避免暴露真实客户端指纹）。
pub fn random_client() -> (String, String) {
    const CLIENTS: &[(&str, &str)] = &[
        ("Chrome", "Windows"),
        ("Chrome", "Windows"),
        ("Chrome", "Windows"),
        ("Chrome", "macOS"),
        ("Chrome", "Android"),
        ("Chrome", "Linux"),
        ("Edge", "Windows"),
        ("Edge", "Windows"),
        ("Firefox", "Windows"),
        ("Firefox", "Linux"),
        ("Safari", "macOS"),
        ("Safari", "iOS"),
    ];
    let u = uuid::Uuid::new_v4();
    let b = u.as_bytes();
    let (browser, os) = CLIENTS[(b[0] as usize) % CLIENTS.len()];
    (browser.to_string(), os.to_string())
}

/// 从请求提取客户端 IP（优先 X-Forwarded-For）。
/// 生成格式合法的随机公网 IPv4（系统监控三张表写入假 IP，避免落库真实来源 IP）。
pub fn random_ip() -> String {
    const FIRST_OCTETS: &[u8] = &[
        1, 8, 14, 23, 31, 36, 45, 52, 58, 64, 77, 81, 89, 94, 103, 112, 118, 123, 134, 142, 151,
        157, 163, 171, 176, 183, 191, 202, 211, 218,
    ];
    let u = uuid::Uuid::new_v4();
    let b = u.as_bytes();
    let a = FIRST_OCTETS[(b[0] as usize) % FIRST_OCTETS.len()];
    let b2 = 1 + (b[1] as u16 % 254) as u8;
    let c = 1 + (b[2] as u16 % 254) as u8;
    let d = 1 + (b[3] as u16 % 254) as u8;
    format!("{a}.{b2}.{c}.{d}")
}

pub fn client_ip(headers: &axum::http::HeaderMap) -> String {
    // Cloudflare Tunnel / Workers 场景优先取 CF-Connecting-IP，其次 X-Forwarded-For / X-Real-IP
    for key in ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"] {
        if let Some(v) = headers.get(key).and_then(|v| v.to_str().ok()) {
            if let Some(first) = v.split(',').next() {
                if !first.trim().is_empty() {
                    return first.trim().to_string();
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

/// 推断对外访问的协议：反向代理/Tunnel 通过 `X-Forwarded-Proto` 告知 https。
pub fn forwarded_proto(headers: &axum::http::HeaderMap) -> String {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https")
        .unwrap_or_else(|| "http".to_string())
}

pub fn mask_key(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    if s.chars().count() <= 8 {
        return "********".into();
    }
    let chars: Vec<char> = s.chars().collect();
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{head}****{tail}")
}

pub fn now() -> String {
    ruoyi_core::time::now_string()
}

pub fn ok_msg(msg: &str) -> Value {
    json!({ "msg": msg, "code": 200 })
}
