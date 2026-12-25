//! 社交网络 OSINT 画像与定向弱口令测试工具（移植 Sherlock 513 站点数据）：
//! - `sherlock_search`：按用户名/邮箱/手机派生标识到 513 个社交网络检索账号（真实并发 HTTP 探测，复刻 Sherlock 判定逻辑与 WAF 指纹）。
//! - `osint_profile`：由邮箱/账号/手机/姓名构建用户画像（账号、平台、兴趣、职业、城市、习惯、风险信号与口令线索），可抓取公开主页并落库为事实证据。
//! - `weak_password_generate`：基于画像线索生成定向弱口令候选（姓名/拼音/用户名/生日/手机片段/关键词/Leet/常见弱口令）。
//! - `weak_password_test`：在授权范围内对登录接口做低速率弱口令验证（锁定/验证码保护、成功即停、凭据加密入库、流量与证据留存）。

use super::agent_tools_ext::a_bool;
use super::*;
use base64::Engine as _;
use futures_util::stream::{self, StreamExt};
use once_cell::sync::Lazy;
use ruoyi_core::crypto::seal_secret;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const SHERLOCK_SITES_JSON: &str = include_str!("../assets/sherlock_sites.json");
const SHERLOCK_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:129.0) Gecko/20100101 Firefox/129.0";

static SHERLOCK_SITES: Lazy<Vec<(String, SherlockSite)>> = Lazy::new(|| {
    let root: Value = serde_json::from_str(SHERLOCK_SITES_JSON).unwrap_or_else(|_| json!({}));
    let mut out = Vec::new();
    if let Some(obj) = root.as_object() {
        for (name, v) in obj {
            if let Ok(site) = serde_json::from_value::<SherlockSite>(v.clone()) {
                out.push((name.clone(), site));
            }
        }
    }
    out
});

pub(super) fn osint_tool_specs() -> Vec<Value> {
    vec![
        tool(
            "sherlock_search",
            "Search a username/email/phone-derived handle across 513 social networks using the embedded Sherlock site database (real HTTP probes, Sherlock status_code/message/response_url detection + WAF fingerprint filtering). Returns claimed accounts with profile URLs.",
            json!({
                "username": {"type": "string", "description": "Username, email (local part is used) or phone number; supports Sherlock {?} placeholder for _ - . variants"},
                "sites": {"type": "array", "items": {"type": "string"}, "description": "Optional site-name allowlist (case-insensitive)"},
                "max_sites": {"type": "integer", "description": "Limit number of sites checked (0 = all, default 0)"},
                "include_nsfw": {"type": "boolean", "description": "Include NSFW sites (default false)"},
                "include_full_identifier": {"type": "boolean", "description": "For email input also query the full email address in addition to local part"},
                "include_all": {"type": "boolean", "description": "Include every site result (available/unknown/illegal) in the response"},
                "custom_sites": {"type": "array", "items": {"type": "object"}, "description": "Custom site definitions (same schema as Sherlock data.json) — used instead of the embedded list"},
                "timeout_s": {"type": "integer", "description": "Per-site timeout seconds (default 8)"},
                "concurrency": {"type": "integer", "description": "Concurrent requests (default 20, max 32)"}
            }),
            &["username"],
        ),
        tool(
            "osint_profile",
            "Build a social-network OSINT profile from email/username/phone/name: derives handles, searches social networks (Sherlock), optionally fetches public profiles and web search, infers interests/occupations/location/habits/password clues, saves a fact evidence node, and recommends next steps for targeted weak-password testing.",
            json!({
                "email": {"type": "string"},
                "username": {"type": "string"},
                "phone": {"type": "string"},
                "name": {"type": "string"},
                "pinyin": {"type": "string", "description": "Pinyin/English spelling of the name (used for password clues and handle variants)"},
                "aliases": {"type": "array", "items": {"type": "string"}},
                "keywords": {"type": "array", "items": {"type": "string"}, "description": "Known interests/company/school/pet keywords"},
                "birthday": {"type": "string", "description": "YYYY-MM-DD or YYYYMMDD"},
                "birth_year": {"type": "integer"},
                "birth_month": {"type": "integer"},
                "birth_day": {"type": "integer"},
                "location": {"type": "string"},
                "company": {"type": "string"},
                "school": {"type": "string"},
                "extra_evidence": {"type": "array", "items": {"type": "string"}, "description": "Additional bios/snippets collected by the agent"},
                "search_social": {"type": "boolean", "description": "Run Sherlock social search (default true)"},
                "sites": {"type": "array", "items": {"type": "string"}},
                "max_sites": {"type": "integer", "description": "Limit sites per handle (0 = all)"},
                "custom_sites": {"type": "array", "items": {"type": "object"}},
                "timeout_s": {"type": "integer"},
                "concurrency": {"type": "integer"},
                "include_nsfw": {"type": "boolean"},
                "max_handles": {"type": "integer", "description": "Max derived handles to search (default 2)"},
                "fetch_profiles": {"type": "boolean", "description": "Fetch found profile pages for bio analysis (default true)"},
                "max_profile_fetch": {"type": "integer", "description": "Max profile pages to fetch (default 6)"},
                "web_search": {"type": "boolean", "description": "Also run configured web_search for email/phone/name/handle (default false)"},
                "save_fact": {"type": "boolean", "description": "Persist profile as fact evidence node (default true)"}
            }),
            &[],
        ),
        tool(
            "weak_password_generate",
            "Generate targeted weak-password candidates from an OSINT profile or direct clues (names/pinyin/usernames/email/phone/birthday/keywords/location/company/school) using case/leet/date/phone-fragment/combination rules plus a common weak-password baseline.",
            json!({
                "profile": {"type": "object", "description": "Output object from osint_profile (uses password_clues/identifiers) or a clue object"},
                "names": {"type": "array", "items": {"type": "string"}},
                "pinyin": {"type": "array", "items": {"type": "string"}},
                "usernames": {"type": "array", "items": {"type": "string"}},
                "emails": {"type": "array", "items": {"type": "string"}},
                "phones": {"type": "array", "items": {"type": "string"}},
                "keywords": {"type": "array", "items": {"type": "string"}},
                "extra_words": {"type": "array", "items": {"type": "string"}},
                "birthday": {"type": "string"},
                "birth_year": {"type": "integer"},
                "birth_month": {"type": "integer"},
                "birth_day": {"type": "integer"},
                "company": {"type": "string"},
                "school": {"type": "string"},
                "city": {"type": "string"},
                "include_common": {"type": "boolean", "description": "Include common weak-password baseline (default true)"},
                "max_candidates": {"type": "integer", "description": "Max candidates returned (default 500, max 5000)"},
                "min_length": {"type": "integer", "description": "Min password length (default 6)"},
                "max_length": {"type": "integer", "description": "Max password length (default 32)"},
                "save_file": {"type": "boolean", "description": "Write full list to task workdir wordlists/ and return savedPath"}
            }),
            &[],
        ),
        tool(
            "weak_password_test",
            "Authorized low-rate weak-password login test against a scope-guarded login endpoint. Iterates candidates (or generates from profile), stops on success or lockout/captcha detection, masks credentials in traffic, stores matched credential encrypted in biz_credential, and records evidence. Never returns the plaintext password.",
            json!({
                "login_url": {"type": "string", "description": "Login endpoint URL (must be inside approved task scope)"},
                "username": {"type": "string", "description": "Account username/email to test"},
                "usernames": {"type": "array", "items": {"type": "string"}, "description": "Optional multiple accounts for low-rate spraying"},
                "passwords": {"type": "array", "items": {"type": "string"}, "description": "Candidate passwords (explicit list)"},
                "candidates": {"type": "array", "items": {"type": "string"}, "description": "Alias of passwords (output of weak_password_generate)"},
                "wordlist": {"type": "string", "description": "Newline-separated candidate passwords"},
                "password_file": {"type": "string", "description": "Path to wordlist file under platform data directory"},
                "profile": {"type": "object", "description": "OSINT profile object; candidates are generated internally"},
                "mode": {"type": "string", "description": "form (default) | json | basic"},
                "user_field": {"type": "string", "description": "Username field name (default username)"},
                "pass_field": {"type": "string", "description": "Password field name (default password)"},
                "extra_fields": {"type": "object", "description": "Extra fixed form/JSON fields"},
                "success_keywords": {"type": "array", "items": {"type": "string"}, "description": "Body must contain one of these to count as success"},
                "failure_keywords": {"type": "array", "items": {"type": "string"}, "description": "Additional body keywords indicating failure"},
                "success_status": {"type": "array", "items": {"type": "integer"}, "description": "HTTP statuses that count as success"},
                "lockout_keywords": {"type": "array", "items": {"type": "string"}, "description": "Override default lockout/captcha keywords"},
                "max_attempts": {"type": "integer", "description": "Max HTTP login attempts (default 20, max 200)"},
                "delay_ms": {"type": "integer", "description": "Delay between attempts in ms (default 500)"},
                "timeout_s": {"type": "integer", "description": "Per-request timeout seconds (default 10)"},
                "stop_on_success": {"type": "boolean", "description": "Stop immediately on success (default true)"},
                "session": {"type": "string", "description": "Session name to store cookies on success"}
            }),
            &["login_url"],
        ),
    ]
}

// ==================== 通用辅助 ====================

fn osint_str_list(args: &Value, key: &str) -> Vec<String> {
    match args.get(key) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .split(['\n', ','])
            .map(|x| x.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => vec![],
    }
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    let t = s.trim();
    if !t.is_empty() && !v.iter().any(|x| x == t) {
        v.push(t.to_string());
    }
}

fn push_unique_ci(v: &mut Vec<String>, s: &str) {
    let t = s.trim();
    if t.is_empty() {
        return;
    }
    let lower = t.to_lowercase();
    if !v.iter().any(|x| x.to_lowercase() == lower) {
        v.push(t.to_string());
    }
}

fn normalize_digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn looks_like_email(s: &str) -> bool {
    let s = s.trim();
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn leet(s: &str) -> String {
    s.chars()
        .map(|c| match c.to_ascii_lowercase() {
            'a' => '4',
            'e' => '3',
            'i' => '1',
            'o' => '0',
            's' => '5',
            't' => '7',
            'g' => '9',
            'l' => '1',
            'b' => '8',
            other => other,
        })
        .collect()
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else if c == ' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn phone_carrier(digits: &str) -> Option<&'static str> {
    let d = digits.strip_prefix("86").unwrap_or(digits);
    if d.len() != 11 || !d.starts_with('1') {
        return None;
    }
    let p = &d[..3];
    let mobile = [
        "134", "135", "136", "137", "138", "139", "147", "148", "150", "151", "152", "157", "158",
        "159", "172", "178", "182", "183", "184", "187", "188", "195", "197", "198",
    ];
    let unicom = [
        "130", "131", "132", "145", "146", "155", "156", "166", "167", "171", "175", "176", "185",
        "186", "196",
    ];
    let telecom = [
        "133", "149", "153", "173", "174", "177", "180", "181", "189", "190", "191", "193", "199",
    ];
    if mobile.contains(&p) {
        Some("中国移动")
    } else if unicom.contains(&p) {
        Some("中国联通")
    } else if telecom.contains(&p) {
        Some("中国电信")
    } else if p == "192" {
        Some("中国广电")
    } else {
        None
    }
}

fn email_provider(domain: &str) -> &'static str {
    let d = domain.to_ascii_lowercase();
    if d == "gmail.com" || d == "googlemail.com" {
        "Gmail"
    } else if d == "qq.com" || d == "foxmail.com" {
        "QQ邮箱"
    } else if d == "163.com" || d == "126.com" || d == "yeah.net" {
        "网易邮箱"
    } else if d == "outlook.com" || d == "hotmail.com" || d == "live.com" || d == "msn.com" {
        "Microsoft Outlook"
    } else if d == "yahoo.com" {
        "Yahoo"
    } else if d == "icloud.com" || d == "me.com" || d == "mac.com" {
        "iCloud"
    } else if d == "protonmail.com" || d == "proton.me" {
        "ProtonMail"
    } else if d == "sina.com" || d == "sina.cn" {
        "新浪邮箱"
    } else if d == "sohu.com" {
        "搜狐邮箱"
    } else if d == "aliyun.com" {
        "阿里云邮箱"
    } else if d == "189.cn" {
        "天翼邮箱"
    } else if d == "139.com" {
        "中国移动139邮箱"
    } else if d == "vip.qq.com" {
        "QQ VIP邮箱"
    } else {
        "其他/企业邮箱"
    }
}

fn parse_birthday(s: &str) -> Option<(i64, i64, i64)> {
    let raw = s.trim();
    if raw.is_empty() {
        return None;
    }
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_ascii_digit() { c } else { '-' })
        .collect();
    let parts: Vec<&str> = cleaned.split('-').filter(|x| !x.is_empty()).collect();
    let (y, m, d) = if parts.len() >= 3 {
        (
            parts[0].parse::<i64>().ok()?,
            parts[1].parse::<i64>().ok()?,
            parts[2].parse::<i64>().ok()?,
        )
    } else if parts.len() == 1 && parts[0].len() == 8 {
        (
            parts[0][0..4].parse::<i64>().ok()?,
            parts[0][4..6].parse::<i64>().ok()?,
            parts[0][6..8].parse::<i64>().ok()?,
        )
    } else {
        return None;
    };
    if (1900..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
        Some((y, m, d))
    } else {
        None
    }
}

// ==================== Sherlock 移植 ====================

#[derive(Debug, Clone, serde::Deserialize, Default)]
struct SherlockSite {
    #[serde(default)]
    url: String,
    #[serde(rename = "urlMain", default)]
    url_main: String,
    #[serde(rename = "errorType", default)]
    error_type: Value,
    #[serde(rename = "errorMsg", default)]
    error_msg: Value,
    #[serde(rename = "errorCode", default)]
    error_code: Value,
    #[serde(rename = "regexCheck", default)]
    regex_check: Value,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(rename = "urlProbe", default)]
    url_probe: Value,
    #[serde(rename = "request_method", default)]
    request_method: Value,
    #[serde(rename = "request_payload", default)]
    request_payload: Value,
    #[serde(rename = "isNSFW", default)]
    is_nsfw: bool,
}

fn as_string_list(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => {
            if s.is_empty() {
                vec![]
            } else {
                vec![s.clone()]
            }
        }
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        _ => vec![],
    }
}

fn as_i64_list(v: &Value) -> Vec<i64> {
    match v {
        Value::Number(n) => n.as_i64().map(|x| vec![x]).unwrap_or_default(),
        Value::Array(a) => a.iter().filter_map(|x| x.as_i64()).collect(),
        _ => vec![],
    }
}

fn interpolate_json(v: &Value, username: &str) -> Value {
    match v {
        Value::String(s) => Value::String(s.replace("{}", username)),
        Value::Array(a) => Value::Array(a.iter().map(|x| interpolate_json(x, username)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, val)| (k.clone(), interpolate_json(val, username)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn url_host_valid(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else {
        return false;
    };
    let Some(host) = u.host_str() else {
        return false;
    };
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.')
        .all(|label| !label.is_empty() && label.len() <= 63)
}

async fn read_body_capped(mut resp: reqwest::Response, cap: usize) -> String {
    let mut buf: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        buf.extend_from_slice(&chunk);
        if buf.len() >= cap {
            buf.truncate(cap);
            break;
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

fn sherlock_waf_hit(body: &str, headers: &BTreeMap<String, String>) -> bool {
    const WAF_MSGS: &[&str] = &[
        r".loading-spinner{visibility:hidden}body.no-js .challenge-running{display:none}",
        r#"<span id="challenge-error-text">"#,
        "AwsWafIntegration.forceRefreshToken",
        r#"{return l.onPageView}}),Object.defineProperty(r,"perimeterxIdentifiers",{enumerable:"#,
        r#"name="jsc_token""#,
        "fetch('/validate-captcha', {",
        "Client does not have access rights to the content so server is rejecting to give proper response.",
        "SlardarWAF",
        "<title>Client Challenge</title>",
    ];
    if WAF_MSGS.iter().any(|m| body.contains(m)) {
        return true;
    }
    headers
        .get("cf-mitigated")
        .map(|v| v.eq_ignore_ascii_case("challenge"))
        .unwrap_or(false)
}

async fn sherlock_check_site(
    redirect_client: &reqwest::Client,
    no_redirect_client: &reqwest::Client,
    site_name: &str,
    site: &SherlockSite,
    username: &str,
) -> Value {
    let started = Instant::now();
    let url = site.url.replace("{}", &username.replace(' ', "%20"));
    let regex_ok = match site.regex_check.as_str() {
        Some(pat) if !pat.is_empty() => Regex::new(pat)
            .map(|re| re.is_match(username))
            .unwrap_or(true),
        _ => true,
    };
    let probe_raw = site
        .url_probe
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| site.url.clone());
    let probe_url = probe_raw.replace("{}", &username.replace(' ', "%20"));
    if username.is_empty() || !regex_ok || !url_host_valid(&url) || !url_host_valid(&probe_url) {
        return json!({
            "site": site_name,
            "url": url,
            "status": "ILLEGAL",
            "httpStatus": Value::Null,
            "elapsedMs": started.elapsed().as_millis() as i64
        });
    }

    let error_types: Vec<String> = {
        let et = as_string_list(&site.error_type);
        if et.is_empty() {
            vec!["status_code".to_string()]
        } else {
            et
        }
    };
    let method = site
        .request_method
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_uppercase())
        .unwrap_or_else(|| {
            if error_types.len() == 1 && error_types[0] == "status_code" {
                "HEAD".to_string()
            } else {
                "GET".to_string()
            }
        });
    let allow_redirect = !error_types.iter().any(|t| t == "response_url");
    let client = if allow_redirect {
        redirect_client
    } else {
        no_redirect_client
    };
    let mut headers = reqwest::header::HeaderMap::new();
    if let Ok(ua) = reqwest::header::HeaderValue::from_str(SHERLOCK_UA) {
        headers.insert(reqwest::header::USER_AGENT, ua);
    }
    for (k, v) in &site.headers {
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            reqwest::header::HeaderValue::from_str(v),
        ) {
            headers.insert(name, val);
        }
    }
    let req_method = match method.as_str() {
        "HEAD" => reqwest::Method::HEAD,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "GET" => reqwest::Method::GET,
        other => {
            return json!({
                "site": site_name,
                "url": url,
                "status": "ERROR",
                "error": format!("unsupported request_method {other}"),
                "elapsedMs": started.elapsed().as_millis() as i64
            });
        }
    };
    let mut req = client.request(req_method, &probe_url).headers(headers);
    if matches!(method.as_str(), "POST" | "PUT") && !site.request_payload.is_null() {
        let payload = interpolate_json(&site.request_payload, username);
        req = req.json(&payload);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            return json!({
                "site": site_name,
                "url": url,
                "status": "ERROR",
                "error": format!("{e}"),
                "elapsedMs": started.elapsed().as_millis() as i64
            });
        }
    };
    let status = resp.status().as_u16() as i64;
    let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in resp.headers() {
        resp_headers.insert(
            k.as_str().to_ascii_lowercase(),
            v.to_str().unwrap_or("").to_string(),
        );
    }
    let body = if method == "HEAD" {
        String::new()
    } else {
        read_body_capped(resp, 512 * 1024).await
    };

    let mut query_status = "UNKNOWN";
    if sherlock_waf_hit(&body, &resp_headers) {
        query_status = "WAF";
    } else if error_types
        .iter()
        .any(|t| !matches!(t.as_str(), "message" | "status_code" | "response_url"))
    {
        query_status = "UNKNOWN";
    } else {
        let error_codes = as_i64_list(&site.error_code);
        let no_answer = |st: i64| -> bool {
            !error_codes.contains(&st) && (st == 429 || (500..600).contains(&st))
        };
        if error_types.iter().any(|t| t == "message") {
            let msgs = as_string_list(&site.error_msg);
            if msgs.iter().any(|m| !m.is_empty() && body.contains(m)) {
                query_status = "AVAILABLE";
            } else if status >= 500 || status == 429 {
                query_status = "UNKNOWN";
            } else {
                query_status = "CLAIMED";
            }
        }
        if error_types.iter().any(|t| t == "status_code") && query_status != "AVAILABLE" {
            query_status = "CLAIMED";
            if error_codes.contains(&status) {
                query_status = "AVAILABLE";
            } else if no_answer(status) {
                query_status = "UNKNOWN";
            } else if !(200..300).contains(&status) {
                query_status = "AVAILABLE";
            }
        }
        if error_types.iter().any(|t| t == "response_url") && query_status != "AVAILABLE" {
            if (200..300).contains(&status) {
                query_status = "CLAIMED";
            } else if no_answer(status) {
                query_status = "UNKNOWN";
            } else {
                query_status = "AVAILABLE";
            }
        }
    }

    json!({
        "site": site_name,
        "url": url,
        "urlMain": site.url_main,
        "status": query_status,
        "httpStatus": status,
        "elapsedMs": started.elapsed().as_millis() as i64
    })
}

fn build_sherlock_queries(raw: &str, include_full_identifier: bool) -> Vec<String> {
    let raw = raw.trim();
    let mut out: Vec<String> = Vec::new();
    if raw.contains("{?}") {
        for sym in ["_", "-", "."] {
            push_unique_ci(&mut out, &raw.replace("{?}", sym));
        }
        return out;
    }
    if looks_like_email(raw) {
        if let Some((local, _)) = raw.split_once('@') {
            let base = local.split('+').next().unwrap_or(local);
            push_unique_ci(&mut out, base);
            let no_sep: String = base
                .chars()
                .filter(|c| *c != '.' && *c != '_' && *c != '-')
                .collect();
            push_unique_ci(&mut out, &no_sep);
        }
        if include_full_identifier {
            push_unique_ci(&mut out, raw);
        }
        return out;
    }
    let digits = normalize_digits(raw);
    if digits.len() >= 7
        && digits.len()
            == raw
                .chars()
                .filter(|c| !c.is_whitespace() && !matches!(c, '+' | '-' | '(' | ')'))
                .count()
    {
        let d = if digits.len() == 13 && digits.starts_with("86") {
            digits[2..].to_string()
        } else {
            digits
        };
        push_unique_ci(&mut out, &d);
        return out;
    }
    push_unique_ci(&mut out, raw);
    if let Some((local, _)) = raw.split_once('@') {
        if !local.is_empty() {
            push_unique_ci(&mut out, local);
        }
    }
    out
}

async fn sherlock_search_impl(args: &Value) -> Result<Value, String> {
    let raw_username = a_str(args, "username");
    if raw_username.trim().is_empty() {
        return Err("username 必填".into());
    }
    let include_full = a_bool(args, "include_full_identifier");
    let queries = build_sherlock_queries(&raw_username, include_full);
    if queries.is_empty() {
        return Err("无法从输入派生有效用户名".into());
    }
    let include_nsfw = a_bool(args, "include_nsfw");
    let max_sites = a_i64(args, "max_sites").max(0) as usize;
    let timeout_s = {
        let t = a_i64(args, "timeout_s");
        if t <= 0 { 8 } else { t.clamp(1, 30) as u64 }
    };
    let concurrency = {
        let c = a_i64(args, "concurrency");
        if c <= 0 { 20 } else { c.clamp(1, 32) as usize }
    };
    let site_filter: Vec<String> = osint_str_list(args, "sites")
        .into_iter()
        .map(|s| s.to_lowercase())
        .collect();

    let mut sites: Vec<(String, SherlockSite)> = Vec::new();
    if let Some(custom) = args.get("custom_sites").and_then(|v| v.as_array()) {
        if !custom.is_empty() {
            for item in custom {
                let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                if let Ok(site) = serde_json::from_value::<SherlockSite>(item.clone()) {
                    sites.push((name.to_string(), site));
                }
            }
        }
    }
    if sites.is_empty() {
        sites = SHERLOCK_SITES.clone();
    }
    let total_available = sites.len();
    if !site_filter.is_empty() {
        sites.retain(|(name, _)| site_filter.iter().any(|f| name.to_lowercase() == *f));
    }
    if !include_nsfw {
        sites.retain(|(_, s)| !s.is_nsfw);
    }
    if max_sites > 0 && sites.len() > max_sites {
        sites.truncate(max_sites);
    }

    let redirect_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_s))
        .redirect(reqwest::redirect::Policy::limited(5))
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;
    let no_redirect_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_s))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;

    let started = Instant::now();
    let mut all_results: Vec<Value> = Vec::new();
    let mut found: Vec<Value> = Vec::new();
    let mut waf_hits: Vec<Value> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    let mut checked = 0usize;
    let mut unknown = 0usize;
    let mut available = 0usize;
    let mut illegal = 0usize;

    for query in &queries {
        let tasks: Vec<(String, SherlockSite)> = sites.clone();
        let results: Vec<Value> = stream::iter(tasks.into_iter().map(|(name, site)| {
            let rc = redirect_client.clone();
            let nc = no_redirect_client.clone();
            let q = query.clone();
            async move { sherlock_check_site(&rc, &nc, &name, &site, &q).await }
        }))
        .buffer_unordered(concurrency)
        .collect()
        .await;
        for r in results {
            let st = r["status"].as_str().unwrap_or("");
            match st {
                "CLAIMED" => {
                    checked += 1;
                    let mut f = r.clone();
                    f["username"] = json!(query);
                    found.push(f.clone());
                    all_results.push(f);
                }
                "WAF" => {
                    checked += 1;
                    let mut f = r.clone();
                    f["username"] = json!(query);
                    waf_hits.push(f.clone());
                    all_results.push(f);
                }
                "UNKNOWN" => {
                    checked += 1;
                    unknown += 1;
                    all_results.push(r);
                }
                "AVAILABLE" => {
                    checked += 1;
                    available += 1;
                    all_results.push(r);
                }
                "ILLEGAL" => {
                    illegal += 1;
                    all_results.push(r);
                }
                _ => {
                    errors.push(r.clone());
                    all_results.push(r);
                }
            }
        }
    }
    found.sort_by(|a, b| {
        a["site"]
            .as_str()
            .unwrap_or("")
            .to_lowercase()
            .cmp(&b["site"].as_str().unwrap_or("").to_lowercase())
    });
    if errors.len() > 20 {
        errors.truncate(20);
    }
    let mut out = json!({
        "username": raw_username.trim(),
        "queries": queries,
        "sites_total": total_available,
        "sites_selected": sites.len(),
        "sites_checked": checked,
        "found_count": found.len(),
        "found": found,
        "waf_count": waf_hits.len(),
        "waf": waf_hits,
        "available_count": available,
        "unknown_count": unknown,
        "illegal_count": illegal,
        "error_count": errors.len(),
        "errors": errors,
        "durationMs": started.elapsed().as_millis() as i64
    });
    if a_bool(args, "include_all") {
        out["results"] = json!(all_results);
    }
    Ok(out)
}

// ==================== 画像分析辅助 ====================

#[derive(Default, Clone)]
struct Identifiers {
    emails: Vec<String>,
    usernames: Vec<String>,
    phones: Vec<String>,
    names: Vec<String>,
    pinyins: Vec<String>,
    aliases: Vec<String>,
    keywords: Vec<String>,
    birthday: Option<(i64, i64, i64)>,
    birth_year: Option<i64>,
    location: String,
    company: String,
    school: String,
}

fn collect_identifiers(args: &Value) -> Identifiers {
    let mut id = Identifiers::default();
    let email = a_str(args, "email");
    if !email.trim().is_empty() {
        push_unique(&mut id.emails, &email.trim().to_lowercase());
    }
    for e in osint_str_list(args, "emails") {
        push_unique(&mut id.emails, &e.to_lowercase());
    }
    let username = a_str(args, "username");
    if !username.trim().is_empty() {
        push_unique(&mut id.usernames, username.trim());
    }
    for u in osint_str_list(args, "usernames") {
        push_unique(&mut id.usernames, &u);
    }
    let phone = a_str(args, "phone");
    if !phone.trim().is_empty() {
        let d = normalize_digits(&phone);
        if !d.is_empty() {
            push_unique(&mut id.phones, &d);
        }
    }
    for p in osint_str_list(args, "phones") {
        let d = normalize_digits(&p);
        if !d.is_empty() {
            push_unique(&mut id.phones, &d);
        }
    }
    let name = a_str(args, "name");
    if !name.trim().is_empty() {
        push_unique(&mut id.names, name.trim());
    }
    for n in osint_str_list(args, "names") {
        push_unique(&mut id.names, &n);
    }
    let pinyin = a_str(args, "pinyin");
    if !pinyin.trim().is_empty() {
        push_unique(&mut id.pinyins, pinyin.trim());
    }
    for p in osint_str_list(args, "pinyin") {
        push_unique(&mut id.pinyins, &p);
    }
    for a in osint_str_list(args, "aliases") {
        push_unique(&mut id.aliases, &a);
    }
    for k in osint_str_list(args, "keywords") {
        push_unique(&mut id.keywords, &k);
    }
    id.birthday = parse_birthday(&a_str(args, "birthday"));
    let by = a_i64(args, "birth_year");
    if by > 0 {
        id.birth_year = Some(by);
    }
    if id.birthday.is_none() && id.birth_year.is_some() {
        let bm = a_i64(args, "birth_month");
        let bd = a_i64(args, "birth_day");
        if (1..=12).contains(&bm) && (1..=31).contains(&bd) {
            id.birthday = Some((id.birth_year.unwrap_or(0), bm, bd));
        }
    }
    if id.birth_year.is_none() {
        if let Some((y, _, _)) = id.birthday {
            id.birth_year = Some(y);
        }
    }
    id.location = a_str(args, "location");
    id.company = a_str(args, "company");
    id.school = a_str(args, "school");

    // 从邮箱/手机/姓名/拼音派生用户名
    let emails = id.emails.clone();
    for e in &emails {
        if let Some((local, _)) = e.split_once('@') {
            let base = local.split('+').next().unwrap_or(local);
            push_unique_ci(&mut id.usernames, base);
            let no_sep: String = base
                .chars()
                .filter(|c| *c != '.' && *c != '_' && *c != '-')
                .collect();
            if no_sep.len() >= 2 {
                push_unique_ci(&mut id.usernames, &no_sep);
            }
        }
    }
    for n in id.names.clone() {
        let lower = n.to_ascii_lowercase();
        if lower.is_ascii() && !lower.trim().is_empty() {
            let compact = lower.replace(' ', "");
            let dotted = lower.replace(' ', ".");
            let underscored = lower.replace(' ', "_");
            push_unique_ci(&mut id.usernames, &compact);
            push_unique_ci(&mut id.usernames, &dotted);
            push_unique_ci(&mut id.usernames, &underscored);
        }
    }
    for p in id.pinyins.clone() {
        let lower = p.to_lowercase();
        let compact: String = lower
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        if compact.len() >= 2 {
            push_unique_ci(&mut id.usernames, &compact);
        }
        let parts: Vec<&str> = lower.split_whitespace().filter(|x| !x.is_empty()).collect();
        if parts.len() >= 2 {
            push_unique_ci(&mut id.usernames, &parts.join("."));
            push_unique_ci(&mut id.usernames, &parts.join("_"));
            push_unique_ci(&mut id.usernames, &parts.join("-"));
            let initials: String = parts.iter().filter_map(|x| x.chars().next()).collect();
            if initials.len() >= 2 {
                push_unique_ci(&mut id.usernames, &initials);
            }
        }
    }
    for a in id.aliases.clone() {
        push_unique_ci(&mut id.usernames, &a);
    }
    id
}

const INTEREST_KEYWORDS: &[(&str, &[&str])] = &[
    (
        "摄影",
        &[
            "摄影",
            "相机",
            "photo",
            "photography",
            "canon",
            "nikon",
            "sony",
            "fujifilm",
        ],
    ),
    (
        "骑行",
        &["骑行", "自行车", "单车", "cycling", "bike", "bicycle"],
    ),
    (
        "跑步/马拉松",
        &["跑步", "马拉松", "running", "marathon", "跑者"],
    ),
    (
        "健身",
        &["健身", "撸铁", "crossfit", "fitness", "gym", "力量训练"],
    ),
    ("篮球", &["篮球", "nba", "basketball"]),
    ("足球", &["足球", "英超", "西甲", "football", "soccer"]),
    (
        "游戏/电竞",
        &[
            "游戏",
            "电竞",
            "steam",
            "gaming",
            "gamer",
            "原神",
            "王者荣耀",
            "英雄联盟",
            "lol",
            "ps5",
            "switch",
        ],
    ),
    (
        "二次元/动漫",
        &["二次元", "动漫", "acg", "anime", "漫画", "cosplay", "手办"],
    ),
    (
        "音乐",
        &[
            "音乐",
            "吉他",
            "钢琴",
            "music",
            "guitar",
            "piano",
            "乐队",
            "演唱会",
        ],
    ),
    ("电影", &["电影", "movie", "film", "追剧", "影视"]),
    (
        "阅读",
        &["阅读", "读书", "书单", "reading", "books", "goodreads"],
    ),
    (
        "旅行/户外",
        &[
            "旅行", "旅游", "户外", "露营", "徒步", "爬山", "travel", "hiking", "camping",
        ],
    ),
    (
        "美食/烹饪",
        &["美食", "做饭", "烹饪", "food", "cooking", "烘焙"],
    ),
    (
        "宠物",
        &["宠物", "猫", "狗", "cat", "dog", "铲屎官", "养猫", "养狗"],
    ),
    (
        "编程/技术",
        &[
            "编程",
            "代码",
            "开发者",
            "程序猿",
            "程序员",
            "developer",
            "coding",
            "programming",
            "github",
            "开源",
            "open source",
            "linux",
            "python",
            "rust",
            "java",
        ],
    ),
    (
        "网络安全",
        &[
            "网络安全",
            "安全研究员",
            "渗透测试",
            "hacker",
            "security",
            "ctf",
            "红队",
            "bug bounty",
        ],
    ),
    (
        "投资/理财",
        &[
            "投资",
            "股票",
            "基金",
            "币圈",
            "区块链",
            "crypto",
            "bitcoin",
            "trading",
            "理财",
        ],
    ),
    (
        "汽车/机车",
        &["汽车", "机车", "摩托", "car", "motorcycle", "改装车"],
    ),
    ("咖啡", &["咖啡", "coffee", "手冲", "拿铁"]),
    (
        "酒/夜生活",
        &[
            "威士忌",
            "精酿",
            "啤酒",
            "whisky",
            "craft beer",
            "调酒",
            "夜店",
        ],
    ),
    ("游泳", &["游泳", "swimming"]),
    (
        "羽毛球/乒乓球",
        &["羽毛球", "乒乓球", "badminton", "tennis", "网球"],
    ),
    ("滑雪", &["滑雪", "ski", "snowboard"]),
    (
        "数码/科技",
        &[
            "数码",
            "科技",
            "gadget",
            "apple",
            "iphone",
            "安卓",
            "android",
            "ai",
            "人工智能",
        ],
    ),
    (
        "时尚/穿搭",
        &["穿搭", "时尚", "fashion", "ootd", "美妆", "化妆"],
    ),
];

const CITY_KEYWORDS: &[&str] = &[
    "北京",
    "上海",
    "广州",
    "深圳",
    "杭州",
    "成都",
    "重庆",
    "武汉",
    "西安",
    "南京",
    "苏州",
    "天津",
    "长沙",
    "郑州",
    "青岛",
    "厦门",
    "福州",
    "济南",
    "合肥",
    "昆明",
    "沈阳",
    "大连",
    "哈尔滨",
    "长春",
    "石家庄",
    "太原",
    "南昌",
    "贵阳",
    "南宁",
    "海口",
    "兰州",
    "银川",
    "西宁",
    "乌鲁木齐",
    "呼和浩特",
    "拉萨",
    "香港",
    "澳门",
    "台北",
    "东莞",
    "佛山",
    "珠海",
    "无锡",
    "宁波",
    "温州",
    "泉州",
    "烟台",
    "beijing",
    "shanghai",
    "shenzhen",
    "guangzhou",
    "hangzhou",
    "chengdu",
    "wuhan",
    "xian",
    "nanjing",
    "suzhou",
    "tianjin",
    "chongqing",
    "xiamen",
    "qingdao",
    "changsha",
    "tokyo",
    "singapore",
    "london",
    "new york",
    "san francisco",
    "seattle",
    "berlin",
    "sydney",
];

const OCCUPATION_KEYWORDS: &[(&str, &[&str])] = &[
    ("学生", &["学生", "在读", "大学生", "研究生", "student"]),
    (
        "软件工程师",
        &[
            "工程师",
            "程序员",
            "开发",
            "前端",
            "后端",
            "全栈",
            "架构师",
            "developer",
            "engineer",
            "swe",
        ],
    ),
    ("运维/DevOps", &["运维", "devops", "sre", "系统管理员"]),
    (
        "安全从业者",
        &[
            "安全工程师",
            "渗透测试",
            "安全研究员",
            "security engineer",
            "pentester",
        ],
    ),
    (
        "设计师",
        &["设计师", "ui", "ux", "视觉", "平面设计", "designer"],
    ),
    ("产品经理", &["产品经理", "product manager", "pm"]),
    (
        "教师/教育",
        &["教师", "老师", "讲师", "teacher", "professor"],
    ),
    ("医生/医疗", &["医生", "医师", "护士", "doctor", "nurse"]),
    (
        "金融从业",
        &["金融", "投行", "券商", "银行", "finance", "banker"],
    ),
    (
        "销售/运营",
        &["销售", "运营", "市场", "sales", "marketing", "operations"],
    ),
    ("律师/法务", &["律师", "法务", "lawyer"]),
    (
        "自由职业/创业",
        &[
            "自由职业",
            "创业者",
            "创始人",
            "freelance",
            "founder",
            "entrepreneur",
        ],
    ),
];

const PLATFORM_HABITS: &[(&str, &str, &str)] = &[
    (
        "github",
        "技术/开源社区活跃",
        "使用 GitHub，习惯关注代码与开源项目",
    ),
    (
        "gitlab",
        "技术/开源社区活跃",
        "使用 GitLab，偏向研发/企业技术环境",
    ),
    ("gitee", "技术/开源社区活跃", "使用 Gitee，国内开发者习惯"),
    (
        "stackoverflow",
        "技术/问答社区活跃",
        "使用 Stack Overflow，习惯通过问答解决技术问题",
    ),
    (
        "juejin",
        "技术/中文开发者社区",
        "使用掘金，关注国内前端/后端技术内容",
    ),
    ("csdn", "技术/中文开发者社区", "使用 CSDN，关注国内技术文章"),
    ("steam", "游戏", "使用 Steam，有游戏消费习惯"),
    ("epicgames", "游戏", "使用 Epic Games"),
    ("strava", "运动/骑行/跑步", "使用 Strava，有运动记录习惯"),
    ("goodreads", "阅读", "使用 Goodreads，有阅读习惯"),
    ("behance", "设计/视觉", "使用 Behance，关注设计作品"),
    ("dribbble", "设计/视觉", "使用 Dribbble，设计师/视觉创作者"),
    ("flickr", "摄影", "使用 Flickr，摄影爱好者"),
    ("last.fm", "音乐", "使用 Last.fm，音乐偏好明显"),
    ("spotify", "音乐", "使用 Spotify"),
    (
        "telegram",
        "即时通讯/社群",
        "使用 Telegram，可能活跃于技术/兴趣群组",
    ),
    ("discord", "游戏/社群", "使用 Discord，活跃于游戏或兴趣社区"),
    ("reddit", "社区/论坛", "使用 Reddit，习惯英文社区讨论"),
    ("weibo", "社交媒体", "使用微博，内容公开发布较多"),
    ("douyin", "短视频", "使用抖音，短视频内容消费/创作"),
    ("tiktok", "短视频", "使用 TikTok"),
    ("instagram", "图片社交", "使用 Instagram，注重图片/生活分享"),
    ("twitter", "社交媒体", "使用 Twitter/X，关注实时资讯"),
    ("x.com", "社交媒体", "使用 X/Twitter，关注实时资讯"),
    ("zhihu", "问答社区", "使用知乎，习惯中文问答/专栏"),
    ("bilibili", "视频/二次元", "使用 B 站，关注视频/二次元内容"),
    (
        "xiaohongshu",
        "生活方式",
        "使用小红书，关注生活方式/消费内容",
    ),
    ("linkedin", "职业社交", "使用 LinkedIn，职业信息可能公开"),
    ("facebook", "社交网络", "使用 Facebook"),
    ("pinterest", "兴趣收藏", "使用 Pinterest，兴趣/审美线索较多"),
    ("youtube", "视频", "使用 YouTube"),
    ("twitch", "游戏直播", "使用 Twitch，关注游戏直播"),
    (
        "hackerone",
        "漏洞赏金",
        "在 HackerOne 有档案，安全从业/白帽倾向",
    ),
    (
        "bugcrowd",
        "漏洞赏金",
        "在 Bugcrowd 有档案，安全从业/白帽倾向",
    ),
];

fn platform_habit(site: &str) -> Option<(&'static str, &'static str)> {
    let lower = site.to_lowercase();
    PLATFORM_HABITS
        .iter()
        .find(|(k, _, _)| lower == *k || lower.contains(k))
        .map(|(_, a, b)| (*a, *b))
}

fn extract_title(html: &str) -> String {
    static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    RE.captures(html)
        .and_then(|c| c.get(1))
        .map(|m| html_unescape(m.as_str().trim()))
        .unwrap_or_default()
}

fn extract_meta(html: &str) -> String {
    static RE1: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?is)<meta[^>]+(?:name|property)\s*=\s*["'](?:description|og:description|og:title|twitter:description)["'][^>]*content\s*=\s*["']([^"']*)["']"#).unwrap()
    });
    static RE2: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r#"(?is)<meta[^>]+content\s*=\s*["']([^"']*)["'][^>]+(?:name|property)\s*=\s*["'](?:description|og:description|og:title|twitter:description)["']"#).unwrap()
    });
    for re in [&*RE1, &*RE2] {
        if let Some(c) = re.captures(html) {
            if let Some(m) = c.get(1) {
                let s = html_unescape(m.as_str().trim());
                if !s.is_empty() {
                    return s;
                }
            }
        }
    }
    String::new()
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&nbsp;", " ")
}

fn html_to_text(html: &str) -> String {
    static RE_BLOCK: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?is)<(script|style|noscript|svg)[^>]*>.*?</(script|style|noscript|svg)>")
            .unwrap()
    });
    static RE_TAG: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?s)<[^>]+>").unwrap());
    static RE_WS: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s+").unwrap());
    let stripped = RE_BLOCK.replace_all(html, " ");
    let text = RE_TAG.replace_all(&stripped, " ");
    let text = html_unescape(&text);
    RE_WS.replace_all(text.trim(), " ").to_string()
}

fn scan_keyword_map(
    text: &str,
    lower: &str,
    map: &[(&'static str, &[&'static str])],
) -> Vec<String> {
    let mut out = Vec::new();
    for (label, kws) in map {
        if kws.iter().any(|k| {
            if k.is_ascii() {
                lower.contains(&k.to_lowercase())
            } else {
                text.contains(k)
            }
        }) {
            push_unique(&mut out, label);
        }
    }
    out
}

fn extract_emails_phones(text: &str) -> (Vec<String>, Vec<String>) {
    static RE_MAIL: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap());
    static RE_PHONE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?:\+?86[\s\-]?)?1[3-9]\d{9}").unwrap());
    let mut emails = Vec::new();
    for m in RE_MAIL.find_iter(text) {
        push_unique_ci(&mut emails, m.as_str());
    }
    let mut phones = Vec::new();
    for m in RE_PHONE.find_iter(text) {
        let d = normalize_digits(m.as_str());
        if d.len() >= 11 {
            push_unique(&mut phones, &d);
        }
    }
    (emails, phones)
}

fn extract_years(text: &str) -> Vec<String> {
    static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(19[5-9]\d|20[0-1]\d)\b").unwrap());
    let mut out = Vec::new();
    for m in RE.find_iter(text) {
        push_unique(&mut out, m.as_str());
    }
    out
}

fn extract_orgs(text: &str) -> Vec<String> {
    static RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"[\p{Han}A-Za-z0-9]{2,16}(?:大学|学院|中学|小学|公司|科技|集团|工作室|实验室)")
            .unwrap()
    });
    let mut out = Vec::new();
    for m in RE.find_iter(text) {
        let s = m.as_str().trim();
        if s.chars().count() >= 4 {
            push_unique(&mut out, s);
        }
    }
    out
}

fn collect_cities(text: &str, lower: &str) -> Vec<String> {
    let mut out = Vec::new();
    for c in CITY_KEYWORDS {
        if c.is_ascii() {
            if lower.contains(c) {
                push_unique(&mut out, c);
            }
        } else if text.contains(c) {
            push_unique(&mut out, c);
        }
    }
    out
}

fn build_password_clues(
    id: &Identifiers,
    interests: &[String],
    locations: &[String],
    orgs: &[String],
    mentioned_years: &[String],
) -> Value {
    let mut usernames: Vec<String> = Vec::new();
    for u in &id.usernames {
        push_unique_ci(&mut usernames, u);
    }
    let mut email_locals: Vec<String> = Vec::new();
    for e in &id.emails {
        if let Some((local, _)) = e.split_once('@') {
            push_unique_ci(&mut email_locals, local);
            let base = local.split('+').next().unwrap_or(local);
            push_unique_ci(&mut email_locals, base);
        }
    }
    let mut phone_fragments: Vec<String> = Vec::new();
    for p in &id.phones {
        let d = p.strip_prefix("86").unwrap_or(p);
        if d.len() >= 4 {
            push_unique(&mut phone_fragments, &d[d.len() - 4..]);
        }
        if d.len() >= 6 {
            push_unique(&mut phone_fragments, &d[d.len() - 6..]);
        }
        if d.len() >= 8 {
            push_unique(&mut phone_fragments, &d[d.len() - 8..]);
        }
        push_unique(&mut phone_fragments, d);
    }
    let mut birth_years: Vec<String> = Vec::new();
    let mut birth_dates: Vec<String> = Vec::new();
    if let Some((y, m, d)) = id.birthday {
        push_unique(&mut birth_years, &y.to_string());
        push_unique(&mut birth_years, &format!("{:02}", y % 100));
        push_unique(&mut birth_dates, &format!("{y:04}{m:02}{d:02}"));
        push_unique(&mut birth_dates, &format!("{:02}{:02}{:02}", y % 100, m, d));
        push_unique(&mut birth_dates, &format!("{m:02}{d:02}"));
        push_unique(&mut birth_dates, &format!("{d:02}{m:02}"));
        if m == 5 && d == 20 {
            push_unique(&mut birth_dates, "520");
        }
        if m == 1 && d == 4 {
            push_unique(&mut birth_dates, "114");
        }
    }
    if let Some(y) = id.birth_year {
        push_unique(&mut birth_years, &y.to_string());
        push_unique(&mut birth_years, &format!("{:02}", y % 100));
    }
    for y in mentioned_years {
        push_unique(&mut birth_years, y);
    }
    let mut keywords: Vec<String> = Vec::new();
    for k in &id.keywords {
        push_unique(&mut keywords, k);
    }
    for i in interests {
        push_unique(&mut keywords, i);
    }
    let mut locations_out: Vec<String> = Vec::new();
    if !id.location.trim().is_empty() {
        push_unique(&mut locations_out, id.location.trim());
    }
    for l in locations {
        push_unique(&mut locations_out, l);
    }
    let mut orgs_out: Vec<String> = Vec::new();
    if !id.company.trim().is_empty() {
        push_unique(&mut orgs_out, id.company.trim());
    }
    if !id.school.trim().is_empty() {
        push_unique(&mut orgs_out, id.school.trim());
    }
    for o in orgs {
        push_unique(&mut orgs_out, o);
    }
    json!({
        "names": id.names,
        "pinyin": id.pinyins,
        "usernames": usernames,
        "emails": id.emails,
        "email_local": email_locals,
        "phones": id.phones,
        "phone_fragments": phone_fragments,
        "birth_years": birth_years,
        "birth_dates": birth_dates,
        "keywords": keywords,
        "interests": interests,
        "locations": locations_out,
        "companies": orgs_out,
        "aliases": id.aliases
    })
}

fn profile_text_sources(args: &Value) -> Vec<String> {
    osint_str_list(args, "extra_evidence")
}

// ==================== 弱口令生成 ====================

const COMMON_WEAK_PASSWORDS: &[&str] = &[
    "123456",
    "password",
    "12345678",
    "qwerty",
    "123456789",
    "12345",
    "1234",
    "111111",
    "1234567",
    "dragon",
    "123123",
    "baseball",
    "abc123",
    "football",
    "monkey",
    "letmein",
    "696969",
    "shadow",
    "master",
    "666666",
    "qwertyuiop",
    "123321",
    "mustang",
    "1234567890",
    "michael",
    "654321",
    "pussy",
    "superman",
    "1qaz2wsx",
    "7777777",
    "fuckyou",
    "121212",
    "000000",
    "qazwsx",
    "123qwe",
    "killer",
    "trustno1",
    "jordan",
    "jennifer",
    "zxcvbnm",
    "asdfgh",
    "hunter",
    "buster",
    "soccer",
    "harley",
    "batman",
    "andrew",
    "tigger",
    "sunshine",
    "iloveyou",
    "fuckme",
    "2000",
    "charlie",
    "robert",
    "thomas",
    "hockey",
    "ranger",
    "daniel",
    "starwars",
    "klaster",
    "112233",
    "george",
    "asshole",
    "computer",
    "michelle",
    "jessica",
    "pepper",
    "1111",
    "zxcvbn",
    "555555",
    "11111111",
    "131313",
    "freedom",
    "777777",
    "pass",
    "fuck",
    "maggie",
    "159753",
    "aaaaaa",
    "ginger",
    "princess",
    "joshua",
    "cheese",
    "amanda",
    "summer",
    "love",
    "ashley",
    "nicole",
    "chelsea",
    "biteme",
    "matthew",
    "access",
    "yankees",
    "987654321",
    "dallas",
    "austin",
    "thunder",
    "taylor",
    "matrix",
    "william",
    "corvette",
    "hello",
    "martin",
    "heather",
    "secret",
    "merlin",
    "diamond",
    "1234qwer",
    "gfhjkm",
    "hammer",
    "silver",
    "222222",
    "88888888",
    "anthony",
    "justin",
    "test",
    "bailey",
    "q1w2e3r4t5",
    "patrick",
    "internet",
    "scooter",
    "orange",
    "11111",
    "golfer",
    "cookie",
    "richard",
    "samantha",
    "bigdog",
    "guitar",
    "jackson",
    "whatever",
    "mickey",
    "chicken",
    "sparky",
    "snoopy",
    "maverick",
    "phoenix",
    "camaro",
    "sexy",
    "peanut",
    "morgan",
    "welcome",
    "falcon",
    "cowboy",
    "ferrari",
    "samsung",
    "andrea",
    "smokey",
    "steelers",
    "joseph",
    "mercedes",
    "dakota",
    "arsenal",
    "eagles",
    "melissa",
    "boomer",
    "booboo",
    "spider",
    "nascar",
    "monster",
    "tigers",
    "yellow",
    "xxxxxx",
    "123123123",
    "gateway",
    "marina",
    "diablo",
    "bulldog",
    "qwer1234",
    "compaq",
    "purple",
    "hardcore",
    "banana",
    "junior",
    "hannah",
    "123654",
    "porsche",
    "lakers",
    "iceman",
    "money",
    "cowboys",
    "987654",
    "london",
    "tennis",
    "999999",
    "ncc1701",
    "coffee",
    "scooby",
    "0000",
    "miller",
    "boston",
    "q1w2e3r4",
    "fuckoff",
    "brandon",
    "yamaha",
    "chester",
    "mother",
    "forever",
    "johnny",
    "edward",
    "333333",
    "oliver",
    "redsox",
    "player",
    "nikita",
    "knight",
    "fender",
    "barney",
    "midnight",
    "please",
    "brandy",
    "chicago",
    "badboy",
    "iwantu",
    "slayer",
    "rangers",
    "charles",
    "angel",
    "flower",
    "bigdaddy",
    "rabbit",
    "wizard",
    "bigdick",
    "jasper",
    "enter",
    "rachel",
    "chris",
    "steven",
    "winner",
    "adidas",
    "victoria",
    "natasha",
    "1q2w3e4r",
    "jasmine",
    "winter",
    "prince",
    "panties",
    "marine",
    "ghbdtn",
    "fishing",
    "cocacola",
    "casper",
    "james",
    "232323",
    "raiders",
    "888888",
    "marlboro",
    "gandalf",
    "asdfasdf",
    "crystal",
    "87654321",
    "12344321",
    "sexsex",
    "golden",
    "blowme",
    "bigtits",
    "8675309",
    "panther",
    "lauren",
    "angela",
    "bitch",
    "spanky",
    "thx1138",
    "angels",
    "madison",
    "winston",
    "shannon",
    "mike",
    "toyota",
    "blowjob",
    "jordan23",
    "canada",
    "sophie",
    "apples",
    "dick",
    "tiger",
    "razz",
    "123abc",
    "eagle1",
    "1111111",
    "samson",
    "a123456",
    "123456a",
    "123456789a",
    "abc123456",
    "a123456789",
    "aa123456",
    "a12345678",
    "woaini1314",
    "woaini520",
    "woaini",
    "aini1314",
    "5201314",
    "1314520",
    "5201314520",
    "13145201314",
    "7758521",
    "woaichina",
    "zhongguo",
    "admin123",
    "admin888",
    "admin@123",
    "Admin@123",
    "root123",
    "root@123",
    "qwer123456",
    "qwe123456",
    "asd123456",
    "zxc123456",
    "1qaz2wsx3edc",
    "1q2w3e",
    "q1w2e3",
    "a1b2c3",
    "a1b2c3d4",
    "abcd1234",
    "abc12345",
    "qwerty123",
    "qwerty12",
    "qwerty1",
    "qwe123",
    "asd123",
    "zxc123",
    "asdf1234",
    "zxcv1234",
    "password1",
    "password123",
    "p@ssw0rd",
    "Passw0rd!",
    "Passw0rd",
    "P@ssw0rd",
    "letmein123",
    "welcome123",
    "test123",
    "test1234",
    "guest123",
    "8888888",
    "666888",
    "168168",
    "518518",
    "66666666",
    "88886666",
    "1234567890a",
    "a1234567890",
    "qq123456",
    "qq123456789",
    "abc123456789",
    "woaini123",
    "woaini5201314",
    "520520",
    "1314",
    "a5201314",
    "wodemima",
    "mima123456",
    "woshishui",
    "nihao123",
    "hello123",
    "hello1234",
    "123456!",
    "123456@",
    "123456#",
    "123456a!",
    "a123456!",
    "Admin123",
    "Admin123456",
];

#[derive(Default, Clone)]
struct PasswordInputs {
    names: Vec<String>,
    pinyins: Vec<String>,
    usernames: Vec<String>,
    emails: Vec<String>,
    phones: Vec<String>,
    keywords: Vec<String>,
    locations: Vec<String>,
    orgs: Vec<String>,
    extra_words: Vec<String>,
    birthday: Option<(i64, i64, i64)>,
    birth_year: Option<i64>,
}

fn push_words_from_value(v: &Value, key: &str, out: &mut Vec<String>) {
    match v.get(key) {
        Some(Value::Array(a)) => {
            for x in a {
                if let Some(s) = x.as_str() {
                    push_unique(out, s);
                }
            }
        }
        Some(Value::String(s)) => {
            for part in s.split(['\n', ',']) {
                push_unique(out, part);
            }
        }
        _ => {}
    }
}

fn gather_password_inputs(args: &Value) -> PasswordInputs {
    let mut inp = PasswordInputs::default();
    let sources: Vec<&Value> = {
        let mut v = vec![args];
        if let Some(p) = args.get("profile") {
            v.push(p);
            if let Some(clues) = p.get("password_clues") {
                v.push(clues);
            }
            if let Some(ident) = p.get("identifiers") {
                v.push(ident);
            }
        }
        v
    };
    for src in sources {
        push_words_from_value(src, "names", &mut inp.names);
        push_words_from_value(src, "name", &mut inp.names);
        push_words_from_value(src, "pinyin", &mut inp.pinyins);
        push_words_from_value(src, "usernames", &mut inp.usernames);
        push_words_from_value(src, "username", &mut inp.usernames);
        push_words_from_value(src, "emails", &mut inp.emails);
        push_words_from_value(src, "email", &mut inp.emails);
        push_words_from_value(src, "email_local", &mut inp.emails);
        push_words_from_value(src, "phones", &mut inp.phones);
        push_words_from_value(src, "phone", &mut inp.phones);
        push_words_from_value(src, "phone_fragments", &mut inp.phones);
        push_words_from_value(src, "keywords", &mut inp.keywords);
        push_words_from_value(src, "interests", &mut inp.keywords);
        push_words_from_value(src, "locations", &mut inp.locations);
        push_words_from_value(src, "city", &mut inp.locations);
        push_words_from_value(src, "companies", &mut inp.orgs);
        push_words_from_value(src, "company", &mut inp.orgs);
        push_words_from_value(src, "school", &mut inp.orgs);
        push_words_from_value(src, "schools", &mut inp.orgs);
        push_words_from_value(src, "extra_words", &mut inp.extra_words);
        if inp.birthday.is_none() {
            inp.birthday = parse_birthday(&a_str(src, "birthday"));
        }
        if inp.birth_year.is_none() {
            let y = a_i64(src, "birth_year");
            if y > 0 {
                inp.birth_year = Some(y);
            }
        }
    }
    if inp.birthday.is_none() {
        if let Some(y) = inp.birth_year {
            let m = a_i64(args, "birth_month");
            let d = a_i64(args, "birth_day");
            if (1..=12).contains(&m) && (1..=31).contains(&d) {
                inp.birthday = Some((y, m, d));
            }
        }
    }
    if inp.birth_year.is_none() {
        if let Some((y, _, _)) = inp.birthday {
            inp.birth_year = Some(y);
        }
    }
    inp
}

fn base_word_variants(inputs: &PasswordInputs) -> Vec<String> {
    let mut bases: Vec<String> = Vec::new();
    let mut add = |w: &str| {
        let t = w.trim();
        if t.chars().count() >= 2 && t.chars().count() <= 24 {
            push_unique_ci(&mut bases, t);
        }
    };
    for n in &inputs.names {
        add(n);
        let lower = n.to_ascii_lowercase();
        if lower.is_ascii() {
            add(&lower.replace(' ', ""));
            add(&lower.replace(' ', "_"));
        }
    }
    for p in &inputs.pinyins {
        let lower = p.to_lowercase();
        let compact: String = lower
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        add(&compact);
        for part in lower.split_whitespace() {
            add(part);
        }
        let parts: Vec<&str> = lower.split_whitespace().filter(|x| !x.is_empty()).collect();
        if parts.len() >= 2 {
            add(&parts.join("."));
            add(&parts.join("_"));
            add(&parts.join("-"));
            let initials: String = parts.iter().filter_map(|x| x.chars().next()).collect();
            add(&initials);
        }
    }
    for u in &inputs.usernames {
        add(u);
        let lower = u.to_lowercase();
        let alpha: String = lower.chars().filter(|c| c.is_ascii_alphabetic()).collect();
        if alpha.len() >= 2 {
            add(&alpha);
        }
        let digits: String = lower.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 2 {
            add(&digits);
        }
    }
    for e in &inputs.emails {
        let local = e.split('@').next().unwrap_or(e);
        let base = local.split('+').next().unwrap_or(local);
        add(base);
        let alpha: String = base.chars().filter(|c| c.is_ascii_alphabetic()).collect();
        if alpha.len() >= 2 {
            add(&alpha);
        }
    }
    for k in &inputs.keywords {
        add(k);
        let lower = k.to_lowercase();
        if lower.is_ascii() {
            add(&lower.replace(' ', ""));
        }
    }
    for l in &inputs.locations {
        add(l);
        let lower = l.to_lowercase();
        if lower.is_ascii() {
            add(&lower.replace(' ', ""));
        }
    }
    for o in &inputs.orgs {
        add(o);
        let lower = o.to_lowercase();
        if lower.is_ascii() {
            add(&lower.replace(' ', ""));
        }
    }
    for w in &inputs.extra_words {
        add(w);
    }
    // 中文姓名/关键词无拼音时，至少保留原词；同时从用户名里拆出的字母串作为主基词
    bases
}

fn generate_candidates(
    inputs: &PasswordInputs,
    include_common: bool,
    max_candidates: usize,
    min_len: usize,
    max_len: usize,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let push =
        |out: &mut Vec<String>, seen: &mut BTreeSet<String>, cand: String, cap: usize| -> bool {
            if out.len() >= cap {
                return false;
            }
            let len = cand.chars().count();
            if len < min_len || len > max_len {
                return true;
            }
            if seen.insert(cand.clone()) {
                out.push(cand);
            }
            true
        };

    let common_count = if include_common {
        COMMON_WEAK_PASSWORDS.len().min(max_candidates / 3).max(1)
    } else {
        0
    };
    let targeted_cap = if include_common {
        max_candidates.saturating_sub(common_count).max(1)
    } else {
        max_candidates
    };

    // 手机片段
    let mut phone_frags: Vec<String> = Vec::new();
    for p in &inputs.phones {
        let d = normalize_digits(p);
        let d = d.strip_prefix("86").unwrap_or(&d).to_string();
        if d.len() >= 4 {
            push_unique(&mut phone_frags, &d[d.len() - 4..]);
        }
        if d.len() >= 6 {
            push_unique(&mut phone_frags, &d[d.len() - 6..]);
        }
        if d.len() >= 8 {
            push_unique(&mut phone_frags, &d[d.len() - 8..]);
        }
        if d.len() >= 11 {
            push_unique(&mut phone_frags, &d);
        }
    }
    // 生日 token
    let mut date_tokens: Vec<String> = Vec::new();
    let mut year_tokens: Vec<String> = Vec::new();
    if let Some(y) = inputs.birth_year {
        push_unique(&mut year_tokens, &y.to_string());
        push_unique(&mut year_tokens, &format!("{:02}", y % 100));
        for dy in [-1i64, 1, 2] {
            let yy = y + dy;
            if (1950..=2020).contains(&yy) {
                push_unique(&mut year_tokens, &yy.to_string());
            }
        }
    }
    if let Some((y, m, d)) = inputs.birthday {
        push_unique(&mut date_tokens, &format!("{y:04}{m:02}{d:02}"));
        push_unique(&mut date_tokens, &format!("{:02}{:02}{:02}", y % 100, m, d));
        push_unique(&mut date_tokens, &format!("{m:02}{d:02}"));
        push_unique(&mut date_tokens, &format!("{d:02}{m:02}"));
        push_unique(&mut date_tokens, &format!("{m}{d}"));
        push_unique(&mut date_tokens, &format!("{d}{m}"));
        if m == 5 && d == 20 {
            push_unique(&mut date_tokens, "520");
        }
    }
    for tok in ["2020", "2021", "2022", "2023", "2024", "2025", "2026"] {
        push_unique(&mut year_tokens, tok);
    }
    let mut numeric_suffixes: Vec<String> = vec![
        "1".into(),
        "12".into(),
        "123".into(),
        "1234".into(),
        "12345".into(),
        "123456".into(),
        "12345678".into(),
        "0".into(),
        "00".into(),
        "000".into(),
        "111".into(),
        "666".into(),
        "888".into(),
        "999".into(),
        "520".into(),
        "1314".into(),
        "5201314".into(),
        "1314520".into(),
        "!".into(),
        "@".into(),
        "#".into(),
        "!@#".into(),
        "123!".into(),
        "@123".into(),
        "#123".into(),
        "!@#$".into(),
    ];
    for y in &year_tokens {
        push_unique(&mut numeric_suffixes, y);
    }
    for d in &date_tokens {
        push_unique(&mut numeric_suffixes, d);
    }
    for f in &phone_frags {
        push_unique(&mut numeric_suffixes, f);
    }

    let bases = base_word_variants(inputs);
    let keywords: Vec<String> = inputs
        .keywords
        .iter()
        .chain(inputs.locations.iter())
        .chain(inputs.orgs.iter())
        .chain(inputs.extra_words.iter())
        .filter(|w| w.chars().count() >= 2)
        .cloned()
        .collect();

    // 1) 基词 + 后缀（含年份/日期/手机片段）
    'outer: for base in bases.iter().take(60) {
        let lower = base.to_lowercase();
        let cap = capitalize(&lower);
        let upper = lower.to_uppercase();
        let mut variants: Vec<String> = Vec::new();
        push_unique(&mut variants, &lower);
        push_unique(&mut variants, &cap);
        push_unique(&mut variants, &upper);
        let l = leet(&lower);
        if l != lower {
            push_unique(&mut variants, &l);
        }
        let lc = capitalize(&l);
        if lc != l {
            push_unique(&mut variants, &lc);
        }
        for w in &variants {
            for suf in &numeric_suffixes {
                if !push(&mut out, &mut seen, format!("{w}{suf}"), targeted_cap) {
                    break 'outer;
                }
            }
            // 带分隔符的年份/日期/手机片段组合
            let special: Vec<&String> = year_tokens
                .iter()
                .chain(date_tokens.iter())
                .chain(phone_frags.iter())
                .take(14)
                .collect();
            for tok in special {
                for sep in ["@", "_", "-", ".", "#"] {
                    if !push(&mut out, &mut seen, format!("{w}{sep}{tok}"), targeted_cap) {
                        break 'outer;
                    }
                }
            }
            // 关键词组合
            for kw in keywords.iter().take(5) {
                let kwl = kw.to_lowercase();
                for sep in ["", "_", "@", "-"] {
                    if !push(&mut out, &mut seen, format!("{w}{sep}{kwl}"), targeted_cap) {
                        break 'outer;
                    }
                    if !push(&mut out, &mut seen, format!("{kwl}{sep}{w}"), targeted_cap) {
                        break 'outer;
                    }
                }
            }
            if !push(&mut out, &mut seen, format!("{w}{w}"), targeted_cap) {
                break 'outer;
            }
        }
        // 常见中文弱口令拼接
        for suffix in ["520", "1314", "woaini", "aini", "5201314"] {
            if !push(
                &mut out,
                &mut seen,
                format!("{lower}{suffix}"),
                targeted_cap,
            ) {
                break 'outer;
            }
        }
    }

    // 2) 纯生日/手机/年份组合
    for tok in year_tokens
        .iter()
        .chain(date_tokens.iter())
        .chain(phone_frags.iter())
    {
        if tok.chars().count() >= min_len {
            if !push(&mut out, &mut seen, tok.clone(), targeted_cap) {
                break;
            }
        }
        for suf in ["!", "@", "#", "a", "A", "@123", "123"] {
            if !push(&mut out, &mut seen, format!("{tok}{suf}"), targeted_cap) {
                break;
            }
        }
    }

    // 3) 常见弱口令基线
    if include_common {
        for p in COMMON_WEAK_PASSWORDS {
            if !push(&mut out, &mut seen, (*p).to_string(), max_candidates) {
                break;
            }
        }
    }
    out.truncate(max_candidates);
    out
}

fn mask_secret(s: &str) -> String {
    let n = s.chars().count();
    if n <= 2 {
        return "**".into();
    }
    if n <= 6 {
        let first = s.chars().next().unwrap_or('*');
        let last = s.chars().last().unwrap_or('*');
        return format!("{first}***{last}");
    }
    let first: String = s.chars().take(2).collect();
    let last: String = s.chars().skip(n - 2).collect();
    format!("{first}***{last}")
}

fn default_lockout_keywords() -> Vec<String> {
    [
        "账号已锁",
        "账户已锁",
        "账号被锁",
        "账号锁定",
        "账户锁定",
        "account locked",
        "account has been locked",
        "too many attempts",
        "too many failed",
        "尝试次数过多",
        "登录尝试过于频繁",
        "请稍后再试",
        "captcha",
        "验证码",
        "人机验证",
        "rate limit",
        "try again later",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn default_failure_keywords() -> Vec<String> {
    [
        "incorrect",
        "invalid password",
        "wrong password",
        "password incorrect",
        "authentication failed",
        "login failed",
        "bad credentials",
        "invalid credentials",
        "invalid username or password",
        "incorrect username or password",
        "用户名或密码错误",
        "账号或密码错误",
        "用户名不存在",
        "账号不存在",
        "密码错误",
        "登录失败",
        "认证失败",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

struct PwTestCfg {
    success_keywords: Vec<String>,
    failure_keywords: Vec<String>,
    success_status: Vec<i64>,
    lockout_keywords: Vec<String>,
}

fn password_attempt_success(
    status: i64,
    headers: &[(String, String)],
    body: &str,
    cfg: &PwTestCfg,
) -> bool {
    let lower = body.to_lowercase();
    if cfg
        .failure_keywords
        .iter()
        .any(|k| !k.is_empty() && lower.contains(&k.to_lowercase()))
    {
        return false;
    }
    if !cfg.success_keywords.is_empty() {
        return cfg
            .success_keywords
            .iter()
            .any(|k| !k.is_empty() && lower.contains(&k.to_lowercase()));
    }
    if !cfg.success_status.is_empty() {
        return cfg.success_status.contains(&status);
    }
    if !(200..400).contains(&status) {
        return false;
    }
    let default_success = [
        "登录成功",
        "login success",
        "welcome",
        "dashboard",
        "logout",
        "退出登录",
        "\"token\"",
        "access_token",
        "\"ok\":true",
        "\"ok\": true",
        "\"success\":true",
        "\"success\": true",
        "\"code\":200",
        "\"code\": 200",
    ];
    if default_success.iter().any(|k| lower.contains(k)) {
        return true;
    }
    if (300..400).contains(&status) {
        if let Some((_, loc)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        {
            let l = loc.to_lowercase();
            if !l.contains("login") && !l.contains("error") && !l.contains("fail") {
                return true;
            }
        }
    }
    false
}

fn password_lockout_hit(body: &str, keywords: &[String]) -> bool {
    let lower = body.to_lowercase();
    keywords
        .iter()
        .any(|k| !k.is_empty() && lower.contains(&k.to_lowercase()))
}

impl AgentToolExecutor {
    // ==================== sherlock_search ====================

    async fn tool_sherlock_search(&self, args: &Value) -> Result<String, String> {
        let v = sherlock_search_impl(args).await?;
        Ok(v.to_string())
    }

    // ==================== osint_profile ====================

    async fn tool_osint_profile(&self, args: &Value) -> Result<String, String> {
        let id = collect_identifiers(args);
        if id.emails.is_empty()
            && id.usernames.is_empty()
            && id.phones.is_empty()
            && id.names.is_empty()
            && id.pinyins.is_empty()
        {
            return Err("至少提供 email/username/phone/name 之一".into());
        }

        // 1) 社交网络账号检索（Sherlock）
        let mut accounts: Vec<Value> = Vec::new();
        let mut social_errors: Vec<String> = Vec::new();
        let search_social = args
            .get("search_social")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let mut handles: Vec<String> = Vec::new();
        for u in &id.usernames {
            push_unique_ci(&mut handles, u);
        }
        if handles.is_empty() {
            for p in &id.phones {
                let d = p.strip_prefix("86").unwrap_or(p);
                push_unique_ci(&mut handles, d);
            }
        }
        let max_handles = {
            let m = a_i64(args, "max_handles");
            if m <= 0 { 2 } else { m.clamp(1, 6) as usize }
        };
        handles.truncate(max_handles);
        if search_social {
            for handle in &handles {
                let mut sargs = args.clone();
                if let Some(obj) = sargs.as_object_mut() {
                    obj.insert("username".into(), json!(handle));
                    obj.remove("include_all");
                }
                match sherlock_search_impl(&sargs).await {
                    Ok(res) => {
                        if let Some(found) = res["found"].as_array() {
                            for f in found {
                                let site = f["site"].as_str().unwrap_or("").to_string();
                                let url = f["url"].as_str().unwrap_or("").to_string();
                                if !accounts.iter().any(|a| {
                                    a["site"].as_str() == Some(site.as_str())
                                        && a["url"].as_str() == Some(url.as_str())
                                }) {
                                    accounts.push(json!({
                                        "site": site,
                                        "url": url,
                                        "urlMain": f["urlMain"],
                                        "username": f["username"],
                                        "confidence": "medium",
                                        "httpStatus": f["httpStatus"],
                                        "evidence": "sherlock_search claimed"
                                    }));
                                }
                            }
                        }
                        if let Some(waf) = res["waf"].as_array() {
                            for w in waf {
                                social_errors.push(format!(
                                    "{}: WAF 拦截（{}）",
                                    w["site"].as_str().unwrap_or(""),
                                    w["url"].as_str().unwrap_or("")
                                ));
                            }
                        }
                    }
                    Err(e) => social_errors.push(format!("{handle}: {e}")),
                }
            }
        }

        // 2) 抓取公开主页并提取简介
        let fetch_profiles = args
            .get("fetch_profiles")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let max_fetch = {
            let m = a_i64(args, "max_profile_fetch");
            if m <= 0 { 6 } else { m.clamp(1, 20) as usize }
        };
        let mut snippets: Vec<Value> = Vec::new();
        let mut evidence_texts: Vec<(String, String)> = Vec::new();
        for (idx, ev) in profile_text_sources(args).into_iter().enumerate() {
            evidence_texts.push((format!("extra_evidence#{idx}"), ev));
        }
        if fetch_profiles && !accounts.is_empty() {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .redirect(reqwest::redirect::Policy::limited(5))
                .danger_accept_invalid_certs(true)
                .build()
                .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;
            for acc in accounts.iter_mut().take(max_fetch) {
                let url = acc["url"].as_str().unwrap_or("").to_string();
                if url.is_empty() || !url_host_valid(&url) {
                    continue;
                }
                let req = client
                    .get(&url)
                    .header(reqwest::header::USER_AGENT, SHERLOCK_UA);
                match req.send().await {
                    Ok(resp) => {
                        let status = resp.status().as_u16() as i64;
                        let body = read_body_capped(resp, 512 * 1024).await;
                        let title = extract_title(&body);
                        let desc = extract_meta(&body);
                        let text = html_to_text(&body);
                        let snippet: String = text.chars().take(600).collect();
                        let username = acc["username"].as_str().unwrap_or("");
                        let confirmed = !username.is_empty()
                            && (title.to_lowercase().contains(&username.to_lowercase())
                                || snippet.to_lowercase().contains(&username.to_lowercase()));
                        if confirmed {
                            acc["confidence"] = json!("high");
                            acc["evidence"] = json!("sherlock_search + profile page fetched");
                        }
                        if !title.is_empty() || !desc.is_empty() || !snippet.is_empty() {
                            snippets.push(json!({
                                "site": acc["site"],
                                "url": url,
                                "httpStatus": status,
                                "title": title,
                                "description": desc,
                                "snippet": snippet
                            }));
                            evidence_texts.push((
                                format!("profile:{}", acc["site"].as_str().unwrap_or("")),
                                format!("{title} {desc} {snippet}"),
                            ));
                        }
                    }
                    Err(e) => {
                        snippets.push(json!({
                            "site": acc["site"],
                            "url": url,
                            "error": format!("{e}")
                        }));
                    }
                }
            }
        }

        // 3) 可选联网搜索
        let mut web_results: Vec<Value> = Vec::new();
        if a_bool(args, "web_search") {
            let mut queries: Vec<String> = Vec::new();
            for e in id.emails.iter().take(1) {
                push_unique(&mut queries, e);
            }
            for p in id.phones.iter().take(1) {
                push_unique(&mut queries, p);
            }
            for h in handles.iter().take(1) {
                push_unique(&mut queries, h);
            }
            for n in id.names.iter().take(1) {
                push_unique(&mut queries, n);
            }
            for q in queries.iter().take(4) {
                match crate::capabilities::web_search(&self.state, q, 5, false).await {
                    Ok(res) => {
                        if let Some(arr) = res["results"].as_array() {
                            for r in arr {
                                let text = format!(
                                    "{} {} {}",
                                    r["title"].as_str().unwrap_or(""),
                                    r["snippet"].as_str().unwrap_or(""),
                                    r["content"].as_str().unwrap_or("")
                                );
                                evidence_texts.push((format!("web:{q}"), text));
                                web_results.push(json!({
                                    "query": q,
                                    "title": r["title"],
                                    "url": r["url"],
                                    "snippet": r["snippet"]
                                }));
                            }
                        } else if res["configured"] == false {
                            web_results.push(json!({"query": q, "configured": false}));
                        }
                    }
                    Err(e) => web_results.push(json!({"query": q, "error": e.msg})),
                }
            }
        }

        // 4) 文本线索分析（兴趣/职业/城市/机构/联系方式/年份）
        let mut interests: Vec<String> = Vec::new();
        let mut occupations: Vec<String> = Vec::new();
        let mut cities: Vec<String> = Vec::new();
        let mut orgs: Vec<String> = Vec::new();
        let mut mentioned_years: Vec<String> = Vec::new();
        let mut exposed_emails: Vec<String> = Vec::new();
        let mut exposed_phones: Vec<String> = Vec::new();
        for (_, text) in &evidence_texts {
            let lower = text.to_lowercase();
            for i in scan_keyword_map(text, &lower, INTEREST_KEYWORDS) {
                push_unique(&mut interests, &i);
            }
            for (label, kws) in OCCUPATION_KEYWORDS {
                if kws.iter().any(|k| {
                    if k.is_ascii() {
                        lower.contains(&k.to_lowercase())
                    } else {
                        text.contains(k)
                    }
                }) {
                    push_unique(&mut occupations, label);
                }
            }
            for c in collect_cities(text, &lower) {
                push_unique(&mut cities, &c);
            }
            for o in extract_orgs(text) {
                push_unique(&mut orgs, &o);
            }
            for y in extract_years(text) {
                push_unique(&mut mentioned_years, &y);
            }
            let (es, ps) = extract_emails_phones(text);
            for e in es {
                push_unique_ci(&mut exposed_emails, &e);
            }
            for p in ps {
                push_unique(&mut exposed_phones, &p);
            }
        }
        // 显式输入的兴趣关键词也计入
        for k in &id.keywords {
            let lower = k.to_lowercase();
            if let Some(label) = INTEREST_KEYWORDS
                .iter()
                .find(|(_, kws)| {
                    kws.iter().any(|x| {
                        if x.is_ascii() {
                            lower.contains(&x.to_lowercase())
                        } else {
                            k.contains(x)
                        }
                    })
                })
                .map(|(l, _)| l.to_string())
            {
                push_unique(&mut interests, &label);
            }
        }
        if !id.location.trim().is_empty() {
            push_unique(&mut cities, id.location.trim());
        }
        if !id.company.trim().is_empty() {
            push_unique(&mut orgs, id.company.trim());
        }
        if !id.school.trim().is_empty() {
            push_unique(&mut orgs, id.school.trim());
        }

        // 5) 习惯与风险信号
        let mut habits: Vec<Value> = Vec::new();
        let mut habit_labels: Vec<String> = Vec::new();
        for acc in &accounts {
            let site = acc["site"].as_str().unwrap_or("");
            if let Some((label, desc)) = platform_habit(site) {
                if !habit_labels.iter().any(|x| x == label) {
                    push_unique(&mut habit_labels, label);
                    habits.push(json!({
                        "habit": label,
                        "detail": desc,
                        "evidence": site,
                        "confidence": 0.6
                    }));
                }
            }
        }
        for i in &interests {
            let key = format!("兴趣：{i}");
            if !habit_labels.iter().any(|x| x == &key) {
                push_unique(&mut habit_labels, &key);
                habits.push(json!({
                    "habit": key,
                    "detail": "来自公开简介/主页文本的兴趣关键词",
                    "evidence": "profile text",
                    "confidence": 0.55
                }));
            }
        }
        for o in &occupations {
            habits.push(json!({
                "habit": format!("职业/身份倾向：{o}"),
                "detail": "来自公开简介/主页文本",
                "evidence": "profile text",
                "confidence": 0.5
            }));
        }
        for c in &cities {
            habits.push(json!({
                "habit": format!("常驻/关注地区：{c}"),
                "detail": "来自公开简介或输入",
                "evidence": "profile text",
                "confidence": 0.5
            }));
        }
        let mut risk_signals: Vec<Value> = Vec::new();
        if accounts.len() >= 3 {
            risk_signals.push(json!({
                "signal": "多平台账号复用",
                "detail": format!("同一/相似用户名命中 {} 个社交平台，存在撞库与口令复用风险", accounts.len()),
                "severity": "medium"
            }));
        }
        if !exposed_emails.is_empty() || !exposed_phones.is_empty() {
            risk_signals.push(json!({
                "signal": "公开联系方式暴露",
                "detail": format!("公开页面/文本中发现邮箱 {} 个、手机号 {} 个", exposed_emails.len(), exposed_phones.len()),
                "severity": "medium"
            }));
        }
        for u in &id.usernames {
            let digits: String = u.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                if let Ok(y) = digits[..4].parse::<i64>() {
                    if (1950..=2015).contains(&y) {
                        risk_signals.push(json!({
                            "signal": "用户名疑似包含出生年份",
                            "detail": format!("用户名 {u} 含 4 位年份 {y}，显著缩小口令猜测空间"),
                            "severity": "medium"
                        }));
                        break;
                    }
                }
            }
        }
        if !id.phones.is_empty() {
            risk_signals.push(json!({
                "signal": "手机号可能作为口令来源",
                "detail": "手机号尾号/号段常被用作口令或找回凭据，建议在授权测试中验证",
                "severity": "low"
            }));
        }

        // 6) 口令线索
        let clues = build_password_clues(&id, &interests, &cities, &orgs, &mentioned_years);

        // 7) 风险与建议
        let mut next_steps: Vec<String> = Vec::new();
        next_steps.push("调用 weak_password_generate(profile=本结果) 生成定向弱口令候选".into());
        next_steps.push(
            "仅在已授权登录接口上调用 weak_password_test 低速率验证（检测锁定/验证码立即停止）"
                .into(),
        );
        next_steps.push("命中后使用自动加密保存的 credential_id 配合 session_login/auth_request 做最小化复现并登记漏洞".into());
        if accounts.is_empty() && search_social {
            next_steps.push("社交检索无命中：补充别名/手机号/邮箱重新调用 osint_profile，或开启 web_search 做公开检索".into());
        }
        if fetch_profiles && snippets.is_empty() && !accounts.is_empty() {
            next_steps.push(
                "主页抓取失败/为空：可手动用 http_request 或 browser_render 查看账号主页补充画像"
                    .into(),
            );
        }

        let profile_summary = json!({
            "identifiers": {
                "emails": id.emails,
                "usernames": id.usernames,
                "phones": id.phones,
                "phoneCarrier": id.phones.iter().find_map(|p| phone_carrier(p.as_str()).map(|c| json!({"phone": p, "carrier": c}))),
                "emailProvider": id.emails.iter().find_map(|e| e.split_once('@').map(|(_, d)| json!({"email": e, "provider": email_provider(d), "domain": d}))),
                "names": id.names,
                "pinyin": id.pinyins,
                "aliases": id.aliases,
                "keywords": id.keywords,
                "birthday": id.birthday.map(|(y, m, d)| format!("{y:04}-{m:02}-{d:02}")),
                "location": id.location,
                "company": id.company,
                "school": id.school
            },
            "handles_searched": handles,
            "accounts": accounts,
            "account_count": accounts.len(),
            "platforms": accounts.iter().filter_map(|a| a["site"].as_str().map(|s| s.to_string())).collect::<Vec<_>>(),
            "profile_snippets": snippets,
            "web_results": web_results,
            "interests": interests,
            "occupations": occupations,
            "locations": cities,
            "organizations": orgs,
            "mentioned_years": mentioned_years,
            "exposed_contacts": {
                "emails": exposed_emails,
                "phones": exposed_phones
            },
            "habits": habits,
            "risk_signals": risk_signals,
            "password_clues": clues,
            "recommended_next_steps": next_steps,
            "social_search_notes": social_errors.into_iter().take(20).collect::<Vec<_>>()
        });

        // 8) 落库为事实证据
        let mut evidence_id: Option<i64> = None;
        let mut node_id: Option<i64> = None;
        let save_fact = args
            .get("save_fact")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if save_fact {
            let ident_label = id
                .emails
                .first()
                .cloned()
                .or_else(|| id.usernames.first().cloned())
                .or_else(|| id.phones.first().cloned())
                .or_else(|| id.names.first().cloned())
                .unwrap_or_else(|| "unknown".into());
            let title = format!("OSINT 用户画像：{ident_label}");
            let content = serde_json::to_string_pretty(&profile_summary)
                .unwrap_or_else(|_| profile_summary.to_string());
            let sha = sha256_hex(content.as_bytes());
            if let Ok(ev_id) = self.state.db.create_evidence(&Evidence {
                task_id: self.task_id,
                kind: "fact".into(),
                title: title.clone(),
                content,
                sha256: sha,
                create_time: now_string(),
                ..Default::default()
            }) {
                evidence_id = Some(ev_id);
                let key = format!(
                    "osint-profile-{}-{}",
                    now_millis(),
                    &uuid::Uuid::new_v4().simple().to_string()[..6]
                );
                let nid = upsert_graph_node(
                    &self.state,
                    self.task_id,
                    "fact",
                    &key,
                    &title,
                    json!({ "evidenceId": ev_id, "identifiers": ident_label }),
                    0,
                );
                node_id = Some(nid);
                let intent_node = self.intent_node();
                if intent_node > 0 {
                    add_graph_edge(&self.state, self.task_id, intent_node, nid, "yields");
                }
                record_activity(
                    &self.state,
                    self.task_id,
                    "osint_profile",
                    &self.actor,
                    &format!(
                        "完成 OSINT 画像：{ident_label}（命中 {} 个平台，提取 {} 条口令线索）",
                        profile_summary["account_count"].as_i64().unwrap_or(0),
                        profile_summary["password_clues"]
                            .as_object()
                            .map(|o| o
                                .values()
                                .filter_map(|v| v.as_array().map(|a| a.len()))
                                .sum::<usize>())
                            .unwrap_or(0)
                    ),
                    json!({ "evidenceId": ev_id, "accounts": profile_summary["account_count"] }),
                );
            }
        }

        let mut out = profile_summary;
        out["evidenceId"] = json!(evidence_id);
        out["nodeId"] = json!(node_id);
        Ok(wrap_untrusted("osint_profile", &out.to_string()))
    }

    // ==================== weak_password_generate ====================

    fn tool_weak_password_generate(&self, args: &Value) -> Result<String, String> {
        let inputs = gather_password_inputs(args);
        let include_common = args
            .get("include_common")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let max_candidates = {
            let m = a_i64(args, "max_candidates");
            if m <= 0 {
                500
            } else {
                m.clamp(20, 5000) as usize
            }
        };
        let min_len = {
            let m = a_i64(args, "min_length");
            if m <= 0 { 6 } else { m.clamp(4, 64) as usize }
        };
        let max_len = {
            let m = a_i64(args, "max_length");
            if m <= 0 {
                32
            } else {
                m.clamp(min_len as i64, 128) as usize
            }
        };
        let candidates =
            generate_candidates(&inputs, include_common, max_candidates, min_len, max_len);
        if candidates.is_empty() {
            return Err("未能生成候选口令：请提供画像线索（names/pinyin/usernames/emails/phones/birthday/keywords）".into());
        }
        let mut saved_path: Option<String> = None;
        if a_bool(args, "save_file") {
            let dir = self
                .state
                .config
                .data_dir
                .join("tasks")
                .join(self.task_id.to_string())
                .join("wordlists");
            std::fs::create_dir_all(&dir).map_err(|e| format!("创建字典目录失败: {e}"))?;
            let name = format!("weak_{}.txt", now_millis());
            let path = dir.join(name);
            std::fs::write(&path, candidates.join("\n"))
                .map_err(|e| format!("写入口令字典失败: {e}"))?;
            saved_path = Some(path.to_string_lossy().to_string());
        }
        let clues_used = json!({
            "names": inputs.names.len(),
            "pinyin": inputs.pinyins.len(),
            "usernames": inputs.usernames.len(),
            "emails": inputs.emails.len(),
            "phones": inputs.phones.len(),
            "keywords": inputs.keywords.len(),
            "locations": inputs.locations.len(),
            "orgs": inputs.orgs.len(),
            "has_birthday": inputs.birthday.is_some(),
            "birth_year": inputs.birth_year
        });
        let out = json!({
            "count": candidates.len(),
            "candidates": candidates,
            "clues_used": clues_used,
            "rules": [
                "case-variants(lower/Capitalize/UPPER)",
                "leet(a→4,e→3,i→1,o→0,s→5,t→7,g→9,l→1,b→8)",
                "suffix(common digits/520/1314/year/birthday/phone fragments/symbols)",
                "separator(@ _ - . #) with year/date/phone/keyword",
                "keyword/word combinations and doubled words",
                "common weak-password baseline"
            ],
            "saved_path": saved_path,
            "note": "仅用于已授权测试；命中后由 weak_password_test 自动加密保存凭据，切勿在对话/报告中回显明文口令"
        });
        Ok(out.to_string())
    }

    // ==================== weak_password_test ====================

    async fn tool_weak_password_test(&self, args: &Value) -> Result<String, String> {
        let login_url = a_str(args, "login_url");
        if login_url.trim().is_empty() {
            return Err("login_url 必填".into());
        }
        scope_guard(&self.state, self.task_id, &login_url).map_err(|e| e.msg)?;
        let outcome = evaluate_action(
            &self.state,
            self.task_id,
            "http",
            &format!("POST {login_url} login"),
            &self.actor,
            true,
            args.get("approval_id").and_then(|v| v.as_i64()),
        )
        .map_err(|e| e.msg)?;
        if outcome.action != "allow" {
            return Err(format!(
                "弱口令测试被拦截/待审批：{}（pendingId={}）",
                outcome.reason,
                outcome.pending_id.unwrap_or(0)
            ));
        }

        let mut usernames: Vec<String> = Vec::new();
        let u = a_str(args, "username");
        if !u.trim().is_empty() {
            push_unique(&mut usernames, u.trim());
        }
        for x in osint_str_list(args, "usernames") {
            push_unique(&mut usernames, &x);
        }
        if usernames.is_empty() {
            return Err("username 或 usernames 必填".into());
        }

        let max_attempts = {
            let m = a_i64(args, "max_attempts");
            if m <= 0 { 20 } else { m.clamp(1, 200) as usize }
        };
        let mut passwords: Vec<String> = Vec::new();
        for k in ["passwords", "candidates"] {
            for p in osint_str_list(args, k) {
                push_unique(&mut passwords, &p);
            }
        }
        let wordlist = a_str(args, "wordlist");
        if !wordlist.trim().is_empty() {
            for line in wordlist.lines() {
                push_unique(&mut passwords, line.trim());
            }
        }
        let pw_file = a_str(args, "password_file");
        if !pw_file.trim().is_empty() {
            let p = std::path::PathBuf::from(pw_file.trim());
            let base = std::fs::canonicalize(&self.state.config.data_dir)
                .unwrap_or_else(|_| self.state.config.data_dir.clone());
            let canon = std::fs::canonicalize(&p)
                .map_err(|e| format!("password_file 不存在或不可读: {e}"))?;
            if !canon.starts_with(&base) {
                return Err("password_file 必须位于平台数据目录内".into());
            }
            let text = std::fs::read_to_string(&canon).map_err(|e| format!("读取字典失败: {e}"))?;
            for line in text.lines() {
                push_unique(&mut passwords, line.trim());
            }
        }
        if passwords.is_empty() {
            if let Some(profile) = args.get("profile") {
                let mut pargs = json!({ "profile": profile });
                if let Some(obj) = pargs.as_object_mut() {
                    for (k, v) in args.as_object().into_iter().flatten() {
                        if matches!(
                            k.as_str(),
                            "names"
                                | "pinyin"
                                | "usernames"
                                | "emails"
                                | "phones"
                                | "keywords"
                                | "birthday"
                                | "birth_year"
                                | "birth_month"
                                | "birth_day"
                                | "company"
                                | "school"
                                | "city"
                                | "extra_words"
                        ) {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                }
                let inputs = gather_password_inputs(&pargs);
                passwords = generate_candidates(&inputs, true, max_attempts.min(500), 4, 32);
            }
        }
        if passwords.is_empty() {
            return Err(
                "未提供候选口令：请传 passwords/candidates/wordlist/password_file 或 profile"
                    .into(),
            );
        }

        let mode = {
            let m = a_str(args, "mode").to_lowercase();
            if m.is_empty() { "form".into() } else { m }
        };
        if !matches!(mode.as_str(), "form" | "json" | "basic") {
            return Err("mode 仅支持 form/json/basic".into());
        }
        let user_field = {
            let f = a_str(args, "user_field");
            if f.is_empty() { "username".into() } else { f }
        };
        let pass_field = {
            let f = a_str(args, "pass_field");
            if f.is_empty() { "password".into() } else { f }
        };
        let extra_fields: Vec<(String, String)> = args
            .get("extra_fields")
            .and_then(|v| v.as_object())
            .map(|o| {
                o.iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            v.as_str()
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| v.to_string()),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let delay_ms = {
            let d = a_i64(args, "delay_ms");
            if d < 0 { 0 } else { d.min(60_000) as u64 }
        };
        let timeout_s = {
            let t = a_i64(args, "timeout_s");
            if t <= 0 { 10 } else { t.clamp(1, 60) as u64 }
        };
        let stop_on_success = args
            .get("stop_on_success")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let session = {
            let s = a_str(args, "session");
            if s.is_empty() {
                format!(
                    "pwtest-{}",
                    usernames[0]
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .collect::<String>()
                )
            } else {
                s
            }
        };
        let cfg = PwTestCfg {
            success_keywords: osint_str_list(args, "success_keywords"),
            failure_keywords: {
                let mut v = default_failure_keywords();
                for k in osint_str_list(args, "failure_keywords") {
                    push_unique(&mut v, &k);
                }
                v
            },
            success_status: {
                let mut v = Vec::new();
                if let Some(arr) = args.get("success_status").and_then(|x| x.as_array()) {
                    for x in arr {
                        if let Some(n) = x.as_i64() {
                            v.push(n);
                        }
                    }
                }
                v
            },
            lockout_keywords: {
                let custom = osint_str_list(args, "lockout_keywords");
                if custom.is_empty() {
                    default_lockout_keywords()
                } else {
                    custom
                }
            },
        };
        let proxy = pick_proxy(&self.state).map_err(|e| e.msg)?;
        let maxc = program_max_concurrent(&self.state, self.task_id);
        let cred_name = {
            let n = a_str(args, "credential_name");
            if n.is_empty() {
                format!("weak-password:{}", usernames[0])
            } else {
                n
            }
        };

        let mut attempts: Vec<Value> = Vec::new();
        let mut tested = 0usize;
        let mut success = false;
        let mut matched_user: Option<String> = None;
        let mut matched_index: Option<usize> = None;
        let mut matched_password: Option<String> = None;
        let mut matched_traffic: Option<i64> = None;
        let mut stopped_reason: Option<String> = None;
        let mut total_attempts = 0usize;

        'users: for user in &usernames {
            for (idx, pw) in passwords.iter().enumerate() {
                if total_attempts >= max_attempts {
                    stopped_reason = Some("max_attempts_reached".into());
                    break 'users;
                }
                let (ct, body, extra_header): (String, String, Option<(String, String)>) =
                    match mode.as_str() {
                        "json" => {
                            let mut obj = serde_json::Map::new();
                            for (k, v) in &extra_fields {
                                obj.insert(k.clone(), json!(v));
                            }
                            obj.insert(user_field.clone(), json!(user));
                            obj.insert(pass_field.clone(), json!(pw));
                            (
                                "application/json".into(),
                                Value::Object(obj).to_string(),
                                None,
                            )
                        }
                        "basic" => {
                            let raw = format!("{user}:{pw}");
                            let token =
                                base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
                            (
                                String::new(),
                                String::new(),
                                Some(("Authorization".to_string(), format!("Basic {token}"))),
                            )
                        }
                        _ => {
                            let mut parts: Vec<String> = Vec::new();
                            for (k, v) in &extra_fields {
                                parts.push(format!(
                                    "{}={}",
                                    url_encode_component(k),
                                    url_encode_component(v)
                                ));
                            }
                            parts.push(format!(
                                "{}={}",
                                url_encode_component(&user_field),
                                url_encode_component(user)
                            ));
                            parts.push(format!(
                                "{}={}",
                                url_encode_component(&pass_field),
                                url_encode_component(pw)
                            ));
                            (
                                "application/x-www-form-urlencoded".into(),
                                parts.join("&"),
                                None,
                            )
                        }
                    };
                let mut headers: Vec<(String, String)> = Vec::new();
                if !ct.is_empty() {
                    headers.push(("Content-Type".into(), ct));
                }
                if let Some((k, v)) = extra_header {
                    headers.push((k, v));
                }
                for (k, v) in program_extra_headers(&self.state, self.task_id) {
                    if !headers.iter().any(|(hk, _)| hk.eq_ignore_ascii_case(&k)) {
                        headers.push((k, v));
                    }
                }
                let spec = HttpRequestSpec {
                    method: "POST".into(),
                    url: login_url.clone(),
                    headers,
                    body: if body.is_empty() { None } else { Some(body) },
                    timeout_s,
                };
                if !self.state.try_acquire_slot(self.task_id, maxc) {
                    stopped_reason = Some("concurrency_limited".into());
                    break 'users;
                }
                let receipt = match send_http_resilient(&spec, None, proxy.as_deref()).await {
                    Ok((r, fallback)) => {
                        if let Some(reason) = fallback {
                            if let Some(p) = proxy.as_deref() {
                                record_proxy_failure(&self.state, p);
                            }
                            record_activity(
                                &self.state,
                                self.task_id,
                                "egress_fallback",
                                &self.actor,
                                &format!("出口代理不可用，已自动直连重试：{reason}"),
                                json!({ "reason": reason }),
                            );
                        }
                        r
                    }
                    Err(e) => {
                        self.state.release_slot(self.task_id);
                        if let Some(p) = proxy.as_deref() {
                            record_proxy_failure(&self.state, p);
                        }
                        attempts.push(json!({
                            "username": user,
                            "index": idx,
                            "error": format!("{e}")
                        }));
                        tested += 1;
                        total_attempts += 1;
                        continue;
                    }
                };
                self.state.release_slot(self.task_id);
                total_attempts += 1;
                tested += 1;
                let is_success = password_attempt_success(
                    receipt.status_code,
                    &receipt.headers,
                    &receipt.body,
                    &cfg,
                );
                let lockout = password_lockout_hit(&receipt.body, &cfg.lockout_keywords);
                let traffic_id = persist_traffic_with_role(
                    &self.state,
                    self.task_id,
                    &session,
                    &spec,
                    &receipt,
                    "username=***&password=***",
                    "agent_pwtest",
                    if is_success { "proof" } else { "supporting" },
                )
                .unwrap_or(0);
                attempts.push(json!({
                    "username": user,
                    "index": idx,
                    "statusCode": receipt.status_code,
                    "elapsedMs": receipt.elapsed_ms,
                    "success": is_success,
                    "lockoutSuspected": lockout,
                    "trafficId": traffic_id,
                    "snippet": crate::context::truncate_bytes(&receipt.body, 160)
                }));
                if is_success {
                    if !success {
                        let mut jar = load_cookies(&self.state, self.task_id, &session);
                        merge_set_cookies(&mut jar, &receipt.set_cookies);
                        save_cookies(&self.state, self.task_id, &session, &jar);
                        success = true;
                        matched_user = Some(user.clone());
                        matched_index = Some(idx);
                        matched_password = Some(pw.clone());
                        matched_traffic = Some(traffic_id);
                    }
                    if stop_on_success {
                        break 'users;
                    }
                    continue;
                }
                if lockout {
                    stopped_reason = Some("lockout_or_captcha_suspected".into());
                    break 'users;
                }
                if total_attempts >= max_attempts {
                    stopped_reason = Some("max_attempts_reached".into());
                    break 'users;
                }
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }

        let mut credential_id: Option<i64> = None;
        let mut evidence_id: Option<i64> = None;
        let mut matched_mask: Option<String> = None;
        if success {
            let user = matched_user.clone().unwrap_or_default();
            let pw = matched_password.clone().unwrap_or_default();
            matched_mask = Some(mask_secret(&pw));
            let sealed = seal_secret(self.state.config.jwt_secret.as_bytes(), &pw);
            match self.state.db.insert(
                "biz_credential",
                &[
                    ("task_id", json!(self.task_id)),
                    ("name", json!(cred_name)),
                    ("role", json!("weak-password")),
                    ("username", json!(user)),
                    ("secret", json!(sealed)),
                    ("login_url", json!(login_url)),
                    ("status", json!("valid")),
                    (
                        "remark",
                        json!(format!(
                            "weak_password_test 命中（第 {} 次尝试，共 {} 次）",
                            total_attempts, tested
                        )),
                    ),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            ) {
                Ok(id) => credential_id = Some(id),
                Err(e) => {
                    stopped_reason = Some(format!("credential_save_failed: {e}"));
                }
            }
            let ev_content = json!({
                "type": "weak_password_hit",
                "loginUrl": login_url,
                "username": user,
                "passwordMasked": matched_mask,
                "candidateIndex": matched_index,
                "attempts": total_attempts,
                "credentialId": credential_id,
                "trafficId": matched_traffic,
                "note": "明文口令已加密保存至 biz_credential，禁止在报告/对话中回显"
            })
            .to_string();
            if let Ok(ev_id) = self.state.db.create_evidence(&Evidence {
                task_id: self.task_id,
                kind: "http".into(),
                title: format!("弱口令命中：{user} @ {login_url}"),
                content: ev_content,
                sha256: sha256_hex(format!("{user}:{login_url}:{total_attempts}").as_bytes()),
                create_time: now_string(),
                ..Default::default()
            }) {
                evidence_id = Some(ev_id);
            }
            record_activity(
                &self.state,
                self.task_id,
                "weak_password_found",
                &self.actor,
                &format!(
                    "弱口令测试命中：{user} @ {login_url}（第 {} 次尝试，凭据已加密保存 #{}）",
                    total_attempts,
                    credential_id.unwrap_or(0)
                ),
                json!({
                    "username": user,
                    "credentialId": credential_id,
                    "trafficId": matched_traffic,
                    "evidenceId": evidence_id
                }),
            );
        } else if stopped_reason.is_none() {
            stopped_reason = Some("candidates_exhausted".into());
        }

        let attempt_tail = if attempts.len() > 30 {
            attempts[attempts.len() - 30..].to_vec()
        } else {
            attempts
        };
        let out = json!({
            "login_url": login_url,
            "mode": mode,
            "usernames": usernames,
            "tested": tested,
            "attempts_total": total_attempts,
            "success": success,
            "matched_user": matched_user,
            "matched_index": matched_index,
            "matched_mask": matched_mask,
            "credential_id": credential_id,
            "evidence_id": evidence_id,
            "traffic_id": matched_traffic,
            "stopped_reason": stopped_reason,
            "attempts": attempt_tail,
            "note": "明文口令不返回；命中凭据已加密保存至 biz_credential，可用 credential_id 配合 session_login/auth_request 复现"
        });
        Ok(wrap_untrusted("weak_password_test", &out.to_string()))
    }

    pub(super) async fn dispatch_osint(&self, tool: &str, args: &Value) -> Result<String, String> {
        match tool {
            "sherlock_search" => self.tool_sherlock_search(args).await,
            "osint_profile" => self.tool_osint_profile(args).await,
            "weak_password_generate" => self.tool_weak_password_generate(args),
            "weak_password_test" => self.tool_weak_password_test(args).await,
            other => Err(format!("unknown tool: {other}")),
        }
    }
}
