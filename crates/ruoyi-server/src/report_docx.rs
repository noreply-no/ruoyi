//! Word 报告导出（每步带 HTTP 数据包与 Burp 风格截图）。
//!
//! 每个漏洞的每个验证步骤都输出：完整 HTTP 请求/响应数据包（头 + 正文预览）+
//! 按 Burp Suite Repeater 浅色主题渲染的截图（由服务端 chrome-headless-shell /
//! Chromium 渲染，无需本机安装 Burp；找不到浏览器时优雅降级为仅数据包文本）。
//! 纯标准库 + 现有 OOXML 生成器实现，零新增依赖。

use crate::state::AppState;
use ruoyi_core::time::now_string;
use ruoyi_domain::{DocxBlock, Finding, Task, blocks_to_docx};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_SHOT_CAP: usize = 60;
pub const MAX_SHOT_CAP: usize = 300;

/// 解析报告截图上限：query 参数 `shots` 优先，其次系统设置 `biz.report.shot_cap`，
/// 最后使用默认值 60；上限 300（避免单份报告过大 / 渲染超时）。
pub fn resolve_shot_cap(state: &AppState, query: Option<&str>) -> usize {
    let from_q = query.and_then(|s| s.trim().parse::<usize>().ok());
    let from_cfg = state
        .settings
        .lock()
        .get("biz.report.shot_cap")
        .and_then(|v| v.trim().parse::<usize>().ok());
    from_q
        .or(from_cfg)
        .unwrap_or(DEFAULT_SHOT_CAP)
        .min(MAX_SHOT_CAP)
}

struct TrafficStep {
    index: usize,
    method: String,
    url: String,
    status: i64,
    req_text: String,
    resp_text: String,
    note: String,
    png: Option<Vec<u8>>,
    err: String,
}

fn sev_cn(s: &str) -> &'static str {
    match s.to_lowercase().as_str() {
        "critical" => "严重",
        "high" => "高危",
        "medium" => "中危",
        "low" => "低危",
        "info" => "信息",
        _ => "未知",
    }
}

fn severity_order(s: &str) -> usize {
    match s.to_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 5,
    }
}

fn trunc(s: &str, max_bytes: usize) -> String {
    crate::context::truncate_bytes(s, max_bytes)
}

fn url_path(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    match rest.find(['/', '?', '#']) {
        Some(i) => {
            let p = &rest[i..];
            if p.starts_with('/') {
                p.to_string()
            } else {
                format!("/{p}")
            }
        }
        None => "/".into(),
    }
}

fn format_headers(v: &Value) -> String {
    match v {
        Value::Array(arr) => {
            let mut out = String::new();
            for item in arr {
                if let Some(pair) = item.as_array() {
                    if pair.len() >= 2 {
                        let k = pair[0].as_str().unwrap_or("");
                        let val = pair[1]
                            .as_str()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| pair[1].to_string());
                        if !k.is_empty() {
                            out.push_str(&format!("{k}: {val}\n"));
                        }
                        continue;
                    }
                }
                if let Some(obj) = item.as_object() {
                    let k = obj
                        .get("name")
                        .or_else(|| obj.get("key"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("");
                    let val = obj
                        .get("value")
                        .map(|x| {
                            x.as_str()
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| x.to_string())
                        })
                        .unwrap_or_default();
                    if !k.is_empty() {
                        out.push_str(&format!("{k}: {val}\n"));
                    }
                }
            }
            out
        }
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                format!(
                    "{k}: {}\n",
                    v.as_str()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| v.to_string())
                )
            })
            .collect(),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || t == "{}" {
                return String::new();
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(t) {
                return format_headers(&parsed);
            }
            format!("{t}\n")
        }
        _ => String::new(),
    }
}

fn parse_header_field(v: &Value) -> String {
    match v {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || t == "{}" {
                String::new()
            } else if let Ok(parsed) = serde_json::from_str::<Value>(t) {
                format_headers(&parsed)
            } else {
                format!("{t}\n")
            }
        }
        other => format_headers(other),
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_headers_html(headers: &str) -> String {
    let mut out = String::new();
    for line in headers.replace("\r\n", "\n").lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with("HTTP/") {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if !k.is_empty() && !k.contains(' ') {
                out.push_str(&format!(
                    "<span class=\"hdr-n\">{}</span>:{}",
                    escape_html(k),
                    escape_html(v)
                ));
                out.push('\n');
                continue;
            }
        }
        out.push_str(&escape_html(line));
        out.push('\n');
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn burp_light_html(
    title: &str,
    method: &str,
    raw_url: &str,
    status: i64,
    req_head: &str,
    req_body: &str,
    resp_head: &str,
    resp_body: &str,
) -> String {
    let (path, ver) = {
        let first = req_head.lines().next().unwrap_or("");
        let parts: Vec<&str> = first.split_whitespace().collect();
        (
            parts.get(1).copied().unwrap_or("/").to_string(),
            parts.get(2).copied().unwrap_or("HTTP/1.1").to_string(),
        )
    };
    let req_header_block = req_head
        .replace("\r\n", "\n")
        .lines()
        .skip(1)
        .collect::<Vec<_>>()
        .join("\n");
    let resp_header_block = resp_head.replace("\r\n", "\n");
    let status_cls = if status >= 400 {
        "status-err"
    } else {
        "status-ok"
    };
    let body_req_html = if req_body.trim().is_empty() {
        String::new()
    } else {
        format!(
            "\n<span class=\"body-h\">— 请求正文 —</span>\n{}",
            escape_html(req_body)
        )
    };
    let body_resp_html = if resp_body.trim().is_empty() {
        String::new()
    } else {
        format!(
            "\n<span class=\"body-h\">— 响应正文 —</span>\n{}",
            escape_html(resp_body)
        )
    };
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><style>
body{{margin:0;background:#dfe3ea;font:13px/1.5 "DejaVu Sans Mono","Consolas","Courier New",monospace;color:#1c2733}}
.win{{margin:14px;border:1px solid #9aa2b1;border-radius:8px;overflow:hidden;box-shadow:0 2px 6px rgba(30,40,60,.18)}}
.titlebar{{background:#414756;color:#f2f4f8;font-family:"Segoe UI",Arial,sans-serif;font-size:15px;font-weight:600;padding:9px 16px}}
.tabs{{background:#cdd2dd;padding:8px 14px 0;font-family:"Segoe UI",Arial,sans-serif}}
.tab{{display:inline-block;background:#f7f8fa;border:1px solid #9aa2b1;border-bottom:none;border-radius:6px 6px 0 0;padding:6px 22px;font-weight:700;color:#2d3540}}
.meta{{font-family:"Segoe UI",Arial,sans-serif;font-size:12px;color:#4a5568;padding:8px 14px;background:#eef0f4;border-bottom:1px solid #c3c9d4;word-break:break-all}}
.pane{{background:#fdfdfe;border-top:1px solid #c3c9d4;padding:12px 16px;white-space:pre-wrap;word-break:break-all;min-height:60px}}
.label{{font-family:"Segoe UI",Arial,sans-serif;font-weight:700;font-size:12px;color:#5b6472;background:#eef0f4;padding:6px 14px;border-top:1px solid #c3c9d4}}
.method{{color:#c0392b;font-weight:700}}.path{{color:#1a5276;font-weight:600}}.ver{{color:#7f8c8d}}
.hdr-n{{color:#1155cc;font-weight:600}}
.status-ok{{color:#1e8449;font-weight:700}}.status-err{{color:#c0392b;font-weight:700}}
.body-h{{color:#6e7686}}
</style></head><body>
<div class="win"><div class="titlebar">Burp Suite — Repeater</div>
<div class="tabs"><span class="tab">{title}</span></div>
<div class="meta">目标: {raw_url}</div>
<div class="label">请求 (Request)</div>
<div class="pane"><span class="method">{method}</span> <span class="path">{path}</span> <span class="ver">{ver}</span>
{req_headers}{body_req}</div>
<div class="label">响应 (Response)</div>
<div class="pane"><span class="{status_cls}">HTTP/1.1 {status}</span>
{resp_headers}{body_resp}</div>
</div></body></html>"#,
        title = escape_html(title),
        raw_url = escape_html(raw_url),
        method = escape_html(method),
        path = escape_html(&path),
        ver = escape_html(&ver),
        req_headers = render_headers_html(&req_header_block),
        body_req = body_req_html,
        status_cls = status_cls,
        status = status,
        resp_headers = render_headers_html(&resp_header_block),
        body_resp = body_resp_html,
    )
}

/// 查找可用的无头浏览器（chrome-headless-shell / Chromium / Chrome）。
pub fn find_chrome() -> Option<String> {
    if let Ok(p) = std::env::var("RUOYI_CHROME_BIN") {
        let p = p.trim();
        if !p.is_empty() && Path::new(p).is_file() {
            return Some(p.to_string());
        }
    }
    // 项目自带浏览器目录
    if let Ok(exe) = std::env::current_exe() {
        if let Some(base) = exe.parent() {
            for rel in [
                "browser/chrome-headless-shell",
                "browser/chrome-headless-shell-linux64/chrome-headless-shell",
                "browser/chrome-headless-shell.exe",
                "browser/chrome.exe",
            ] {
                let c = base.join(rel);
                if c.is_file() {
                    return Some(c.to_string_lossy().to_string());
                }
            }
        }
    }
    // Playwright / Puppeteer 缓存
    if let Ok(home) = std::env::var("HOME") {
        for root in [
            PathBuf::from(&home).join(".cache").join("ms-playwright"),
            PathBuf::from(&home).join(".cache").join("puppeteer"),
        ] {
            if let Ok(rd) = std::fs::read_dir(&root) {
                for e in rd.flatten() {
                    let p = e.path();
                    for sub in [
                        "chrome-linux/chrome",
                        "chrome-linux64/chrome",
                        "chrome-linux/headless_shell",
                        "chrome-headless-shell-linux64/chrome-headless-shell",
                        "chrome/linux-128.0.6613.137/chrome-linux64/chrome",
                    ] {
                        let c = p.join(sub);
                        if c.is_file() {
                            return Some(c.to_string_lossy().to_string());
                        }
                    }
                }
            }
        }
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(path) = std::env::var("PATH") {
        for d in std::env::split_paths(&path) {
            dirs.push(d);
        }
    }
    for d in [
        "/usr/bin",
        "/usr/local/bin",
        "/snap/bin",
        "/opt/google/chrome",
        "/usr/lib/chromium",
    ] {
        dirs.push(PathBuf::from(d));
    }
    if cfg!(windows) {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            dirs.push(PathBuf::from(&pf).join("Google/Chrome/Application"));
            dirs.push(PathBuf::from(&pf).join("Microsoft/Edge/Application"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            dirs.push(PathBuf::from(&pf86).join("Google/Chrome/Application"));
            dirs.push(PathBuf::from(&pf86).join("Microsoft/Edge/Application"));
        }
    }
    let exe_names = [
        "chrome-headless-shell",
        "chrome-headless-shell.exe",
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "chrome",
        "chrome.exe",
        "msedge",
        "msedge.exe",
    ];
    for d in &dirs {
        for name in exe_names {
            let c = d.join(name);
            if c.is_file() {
                return Some(c.to_string_lossy().to_string());
            }
        }
    }
    None
}

fn render_burp_png(chrome: &str, html: &str) -> Option<Vec<u8>> {
    let dir = std::env::temp_dir().join(format!("ruoyi-burp-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).ok()?;
    let html_path = dir.join("burp.html");
    let png_path = dir.join("shot.png");
    let profile_dir = dir.join("profile");
    std::fs::write(&html_path, html.as_bytes()).ok()?;
    let url = {
        let p = html_path.to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("file://{p}")
        } else {
            format!("file:///{p}")
        }
    };
    // 注意：Chromium 命令行只识别 `--switch=value` 形式；`--screenshot <path>` 这种
    // 分开写法会把路径当成普通参数，导致截图写到默认位置而取不到 PNG。
    let shot_arg = format!("--screenshot={}", png_path.to_string_lossy());
    let profile_arg = format!("--user-data-dir={}", profile_dir.to_string_lossy());
    let mut child = Command::new(chrome)
        .args([
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--disable-extensions",
            "--no-first-run",
            "--hide-scrollbars",
            &profile_arg,
            &shot_arg,
            "--window-size=1200,900",
            &url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if started.elapsed() > Duration::from_secs(25) {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            Err(_) => break,
        }
    }
    let png = std::fs::read(&png_path).ok();
    let _ = std::fs::remove_dir_all(&dir);
    png.filter(|b| b.len() > 8 && &b[..4] == b"\x89PNG")
}

fn collect_steps(
    state: &AppState,
    findings: &[Finding],
    shot_cap: usize,
) -> (HashMap<i64, Vec<TrafficStep>>, bool) {
    let chrome = find_chrome();
    let mut out: HashMap<i64, Vec<TrafficStep>> = HashMap::new();
    let mut shots = 0usize;
    for f in findings {
        let rows = state
            .db
            .query_json(
                "SELECT t.method AS method, t.url AS url, t.status_code AS status, t.req_headers AS reqHeaders, t.req_body AS reqBody, t.resp_headers AS respHeaders, t.resp_body AS respBody, b.note AS note FROM biz_finding_traffic b JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? ORDER BY b.binding_id",
                &[json!(f.finding_id)],
            )
            .unwrap_or_default();
        if rows.is_empty() {
            continue;
        }
        let mut list: Vec<TrafficStep> = Vec::new();
        for (i, r) in rows.iter().enumerate() {
            let method = r["method"].as_str().unwrap_or("GET").to_uppercase();
            let url = r["url"].as_str().unwrap_or("").to_string();
            let status = r["status"].as_i64().unwrap_or(0);
            let req_h = parse_header_field(&r["reqHeaders"]);
            let resp_h = parse_header_field(&r["respHeaders"]);
            let req_body = trunc(r["reqBody"].as_str().unwrap_or(""), 2048);
            let resp_body = trunc(r["respBody"].as_str().unwrap_or(""), 4096);
            let req_head = format!("{method} {} HTTP/1.1\n{}", url_path(&url), req_h);
            let resp_head = format!("HTTP/1.1 {status}\n{resp_h}");
            let req_text = if req_body.trim().is_empty() {
                req_head.trim_end().to_string()
            } else {
                format!("{}\n\n{}", req_head.trim_end(), req_body)
            };
            let resp_text = if resp_body.trim().is_empty() {
                resp_head.trim_end().to_string()
            } else {
                format!("{}\n\n{}", resp_head.trim_end(), resp_body)
            };
            let mut st = TrafficStep {
                index: i + 1,
                method: method.clone(),
                url: url.clone(),
                status,
                req_text,
                resp_text,
                note: r["note"].as_str().unwrap_or("").to_string(),
                png: None,
                err: String::new(),
            };
            if shots < shot_cap {
                if let Some(ch) = chrome.as_deref() {
                    let html = burp_light_html(
                        &format!("Repeater · 步骤 {}", i + 1),
                        &method,
                        &url,
                        status,
                        &req_head,
                        &req_body,
                        &resp_head,
                        &resp_body,
                    );
                    match render_burp_png(ch, &html) {
                        Some(png) => {
                            st.png = Some(png);
                            shots += 1;
                        }
                        None => st.err = "Burp 风格截图渲染失败（已保留数据包文本）".into(),
                    }
                }
            }
            list.push(st);
        }
        out.insert(f.finding_id, list);
    }
    (out, chrome.is_some())
}

/// 组装任务/报告 Word 报告（每步含 HTTP 数据包 + Burp 风格截图）。
pub fn build_report_docx(
    state: &AppState,
    task: &Task,
    findings: &[Finding],
    title: &str,
    shot_cap: usize,
) -> Vec<u8> {
    let mut fs = findings.to_vec();
    fs.sort_by_key(|f| (severity_order(&f.severity), f.finding_id));
    let (steps, has_chrome) = collect_steps(state, &fs, shot_cap);
    let assets = state
        .db
        .list_assets_by_task(task.task_id)
        .unwrap_or_default();
    let mut blocks: Vec<DocxBlock> = Vec::new();
    blocks.push(DocxBlock::H1(title.to_string()));
    blocks.push(DocxBlock::P(format!(
        "任务：#{} {}",
        task.task_id, task.task_name
    )));
    if !task.target.trim().is_empty() {
        blocks.push(DocxBlock::P(format!("授权目标：{}", task.target)));
    }
    if !task.goal.trim().is_empty() {
        blocks.push(DocxBlock::P(format!(
            "任务目标：{}",
            trunc(task.goal.trim(), 300)
        )));
    }
    blocks.push(DocxBlock::P(format!("报告生成时间：{}", now_string())));
    if !has_chrome && fs.iter().any(|f| steps.contains_key(&f.finding_id)) {
        blocks.push(DocxBlock::P(
            "说明：服务端未检测到 chrome-headless-shell / Chromium，本报告仅输出 HTTP 数据包文本；安装浏览器后将自动嵌入 Burp 风格截图。"
                .to_string(),
        ));
    }

    // 一、发现统计
    blocks.push(DocxBlock::H2("一、发现统计".into()));
    blocks.push(DocxBlock::P(format!("共 {} 个发现。", fs.len())));
    for sev in ["critical", "high", "medium", "low", "info"] {
        let n = fs
            .iter()
            .filter(|f| f.severity.eq_ignore_ascii_case(sev))
            .count();
        if n > 0 {
            blocks.push(DocxBlock::P(format!("· {}：{} 个", sev_cn(sev), n)));
        }
    }

    // 二、资产清单
    blocks.push(DocxBlock::H2("二、资产清单".into()));
    if assets.is_empty() {
        blocks.push(DocxBlock::P("（暂无资产）".into()));
    }
    for a in assets.iter().take(80) {
        let host = if a.host.is_empty() { &a.ip } else { &a.host };
        let mut line = format!("· [{}:{}] {}", a.protocol, a.port, host);
        if !a.ip.is_empty() && !a.host.is_empty() {
            line.push_str(&format!(" ({})", a.ip));
        }
        if !a.service.is_empty() {
            line.push_str(&format!(" — {}", a.service));
        }
        if !a.fingerprint.is_empty() {
            line.push_str(&format!(" · {}", trunc(&a.fingerprint, 80)));
        }
        blocks.push(DocxBlock::P(line));
    }

    // 三、漏洞详情与验证过程
    blocks.push(DocxBlock::H2("三、漏洞详情与验证过程".into()));
    if fs.is_empty() {
        blocks.push(DocxBlock::P("（无发现）".into()));
    }
    let mut num = 0usize;
    for f in &fs {
        num += 1;
        blocks.push(DocxBlock::H2(format!(
            "3.{} {} — {}",
            num,
            sev_cn(&f.severity),
            f.title
        )));
        let mut meta = format!(
            "严重程度：{} · 状态：{} · 证据等级：{} · CVSS：{}",
            sev_cn(&f.severity),
            f.status,
            f.evidence_level,
            f.cvss
        );
        if !f.cwe.trim().is_empty() {
            meta.push_str(&format!(" · CWE：{}", f.cwe));
        }
        if !f.fingerprint.trim().is_empty() {
            meta.push_str(&format!(" · 指纹：{}", trunc(&f.fingerprint, 80)));
        }
        blocks.push(DocxBlock::P(meta));
        if !f.summary.trim().is_empty() {
            blocks.push(DocxBlock::P(format!("概述：{}", f.summary.trim())));
        }
        if !f.detail.trim().is_empty() {
            blocks.push(DocxBlock::P("详情：".into()));
            blocks.push(DocxBlock::Code(trunc(f.detail.trim(), 2400)));
        }
        match steps.get(&f.finding_id) {
            Some(list) if !list.is_empty() => {
                blocks.push(DocxBlock::H3(
                    "验证步骤（每步含 HTTP 数据包与 Burp 风格截图）".into(),
                ));
                for st in list {
                    blocks.push(DocxBlock::H3(format!(
                        "步骤 {}：{} {}",
                        st.index, st.method, st.url
                    )));
                    if st.status > 0 {
                        blocks.push(DocxBlock::P(format!("响应状态：{}", st.status)));
                    }
                    if !st.note.trim().is_empty() {
                        blocks.push(DocxBlock::P(format!("备注：{}", st.note.trim())));
                    }
                    if !st.err.is_empty() {
                        blocks.push(DocxBlock::P(format!("（备注：{}）", st.err)));
                    }
                    if let Some(png) = &st.png {
                        blocks.push(DocxBlock::Image(png.clone()));
                    }
                    if !st.req_text.trim().is_empty() {
                        blocks.push(DocxBlock::P("HTTP 请求：".into()));
                        blocks.push(DocxBlock::Code(st.req_text.clone()));
                    }
                    if !st.resp_text.trim().is_empty() {
                        blocks.push(DocxBlock::P("HTTP 响应：".into()));
                        blocks.push(DocxBlock::Code(st.resp_text.clone()));
                    }
                }
            }
            _ => {
                blocks.push(DocxBlock::H3("验证过程".into()));
                if !f.detail.trim().is_empty() {
                    blocks.push(DocxBlock::Code(trunc(f.detail.trim(), 2400)));
                } else if !f.summary.trim().is_empty() {
                    blocks.push(DocxBlock::Code(trunc(f.summary.trim(), 2000)));
                } else {
                    blocks.push(DocxBlock::P("（该发现未绑定 HTTP 交互步骤）".into()));
                }
            }
        }
    }

    // 四、修复建议汇总
    blocks.push(DocxBlock::H2("四、修复建议汇总".into()));
    let mut n = 0usize;
    for f in &fs {
        n += 1;
        blocks.push(DocxBlock::P(format!(
            "{}. {} — {}",
            n,
            f.title,
            sev_cn(&f.severity)
        )));
        if !f.remediation.trim().is_empty() {
            blocks.push(DocxBlock::Code(trunc(f.remediation.trim(), 600)));
        }
    }
    if fs.is_empty() {
        blocks.push(DocxBlock::P("（无发现）".into()));
    }
    blocks_to_docx(title, &blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_support_json_pairs_and_objects() {
        let v = json!([["Host", "example.com"], ["X-Test", "1"]]);
        let out = format_headers(&v);
        assert!(out.contains("Host: example.com"));
        assert!(out.contains("X-Test: 1"));
        let v2 = json!({"Content-Type": "text/html"});
        assert!(format_headers(&v2).contains("Content-Type: text/html"));
    }

    #[test]
    fn burp_html_contains_packets_and_escapes() {
        let html = burp_light_html(
            "Repeater · 步骤 1",
            "POST",
            "https://example.com/login",
            200,
            "POST /login HTTP/1.1\nHost: example.com\n",
            "user=<script>",
            "HTTP/1.1 200\nContent-Type: text/html\n",
            "ok",
        );
        assert!(html.contains("Burp Suite — Repeater"));
        assert!(html.contains("POST"));
        assert!(html.contains("/login"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("— 请求正文 —"));
        assert!(html.contains("— 响应正文 —"));
    }

    #[test]
    fn url_path_extracts_path_and_query() {
        assert_eq!(url_path("https://example.com/a/b?x=1"), "/a/b?x=1");
        assert_eq!(url_path("https://example.com"), "/");
        assert_eq!(url_path("https://example.com?x=1"), "/?x=1");
    }
}
