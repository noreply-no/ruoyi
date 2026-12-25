//! MCP 客户端（对齐 `mcphttp` / `mcp-servers`）：支持 HTTP JSON-RPC 与 stdio 子进程两种传输的
//! `tools/list` 刷新与 `tools/call` 调用；供 `routes::p1` 的刷新/调用接口与 Agent 的 `mcp_call` 工具复用。

use crate::state::AppState;
use crate::util::db_err;
use ruoyi_core::response::ApiError;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;

pub struct McpServerRow {
    pub id: i64,
    pub name: String,
    pub transport: String,
    pub url: String,
    pub command: String,
    pub args: String,
    pub headers: String,
}

pub fn load_server(state: &AppState, server_id: i64) -> Result<McpServerRow, ApiError> {
    let Some(row) = state
        .db
        .query_one(
            "SELECT server_id AS id, name, transport, url, command, args, headers FROM biz_mcp_server WHERE server_id = ?",
            &[json!(server_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("MCP 服务不存在"));
    };
    Ok(McpServerRow {
        id: server_id,
        name: row["name"].as_str().unwrap_or("").to_string(),
        transport: row["transport"].as_str().unwrap_or("stdio").to_string(),
        url: row["url"].as_str().unwrap_or("").to_string(),
        command: row["command"].as_str().unwrap_or("").to_string(),
        args: row["args"].as_str().unwrap_or("").to_string(),
        headers: row["headers"].as_str().unwrap_or("{}").to_string(),
    })
}

fn header_pairs(headers: &str) -> Vec<(String, String)> {
    match serde_json::from_str::<Value>(headers) {
        Ok(Value::Object(map)) => map
            .into_iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_args(args: &str) -> Vec<String> {
    let t = args.trim();
    if t.is_empty() {
        return Vec::new();
    }
    if t.starts_with('[') {
        if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(t) {
            return arr
                .into_iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
        }
    }
    t.split_whitespace().map(|s| s.to_string()).collect()
}

async fn http_rpc(row: &McpServerRow, method: &str, params: Value) -> Result<Value, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client
        .post(&row.url)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
    for (k, v) in header_pairs(&row.headers) {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("HTTP MCP 请求失败：{e}"))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let parsed: Value = serde_json::from_str(&text)
        .unwrap_or_else(|_| json!({ "raw": crate::context::truncate_bytes(&text, 2000) }));
    if status >= 400 {
        return Err(format!(
            "HTTP MCP 返回 {status}：{}",
            crate::context::truncate_bytes(&text, 300)
        ));
    }
    if let Some(err) = parsed.get("error").filter(|e| !e.is_null()) {
        return Err(format!("MCP 错误：{err}"));
    }
    Ok(parsed)
}

async fn write_line(stdin: &mut tokio::process::ChildStdin, v: &Value) -> Result<(), String> {
    let line = format!("{v}\n");
    stdin
        .write_all(line.as_bytes())
        .await
        .map_err(|e| format!("stdio MCP stdin 写入失败：{e}"))?;
    stdin
        .flush()
        .await
        .map_err(|e| format!("stdio MCP flush 失败：{e}"))
}

/// 长连接 stdio MCP 会话：单进程复用、按 JSON-RPC id 多路复用并发请求、后台持续读取 stdout/stderr。
pub struct McpStdioSession {
    fingerprint: String,
    child: Arc<tokio::sync::Mutex<tokio::process::Child>>,
    stdin: Arc<tokio::sync::Mutex<tokio::process::ChildStdin>>,
    next_id: AtomicI64,
    pending: Arc<Mutex<HashMap<i64, oneshot::Sender<Value>>>>,
    alive: Arc<AtomicBool>,
    stderr_tail: Arc<Mutex<VecDeque<String>>>,
}

impl McpStdioSession {
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn stderr_summary(&self) -> String {
        let tail = self.stderr_tail.lock().unwrap_or_else(|e| e.into_inner());
        tail.iter().cloned().collect::<Vec<_>>().join(" | ")
    }

    async fn connect(row: &McpServerRow, fingerprint: String) -> Result<Arc<Self>, String> {
        if row.command.trim().is_empty() {
            return Err("stdio MCP 缺少 command".into());
        }
        let args = parse_args(&row.args);
        let mut cmd = if cfg!(windows) {
            let mut c = tokio::process::Command::new("cmd.exe");
            c.arg("/C").arg(&row.command).args(&args);
            c
        } else {
            let mut c = tokio::process::Command::new(&row.command);
            c.args(&args);
            c
        };
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动 stdio MCP 失败：{e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "无法写入 MCP stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "无法读取 MCP stdout".to_string())?;
        let stderr = child.stderr.take();

        let pending: Arc<Mutex<HashMap<i64, oneshot::Sender<Value>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let stderr_tail: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));

        // 后台 stdout 读取循环：持续消费子进程输出，按 id 路由给对应请求，避免管道缓冲写满卡死。
        {
            let pending = pending.clone();
            let alive = alive.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                loop {
                    match lines.next_line().await {
                        Ok(Some(line)) => {
                            let t = line.trim();
                            if t.is_empty() {
                                continue;
                            }
                            if let Ok(v) = serde_json::from_str::<Value>(t) {
                                if let Some(id) = v.get("id").and_then(|x| x.as_i64()) {
                                    let sender = pending
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(&id);
                                    if let Some(tx) = sender {
                                        let _ = tx.send(v);
                                    }
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
                alive.store(false, Ordering::SeqCst);
                pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
            });
        }

        // 后台 stderr 排空 + 保留尾部诊断信息。
        if let Some(err_out) = stderr {
            let tail = stderr_tail.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(err_out).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut guard = tail.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.len() >= 40 {
                        guard.pop_front();
                    }
                    guard.push_back(line);
                }
            });
        }

        let session = Arc::new(Self {
            fingerprint,
            child: Arc::new(tokio::sync::Mutex::new(child)),
            stdin: Arc::new(tokio::sync::Mutex::new(stdin)),
            next_id: AtomicI64::new(10),
            pending,
            alive,
            stderr_tail,
        });

        let init = session
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "ruoyi", "version": "1.0"}
                }),
                mcp_timeout(),
            )
            .await?;
        if let Some(err) = init.get("error").filter(|e| !e.is_null()) {
            session.kill_now().await;
            return Err(format!("MCP initialize 错误：{err}"));
        }
        {
            let mut w = session.stdin.lock().await;
            write_line(
                &mut w,
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            )
            .await?;
        }
        Ok(session)
    }

    async fn request(
        &self,
        method: &str,
        params: Value,
        timeout_dur: Duration,
    ) -> Result<Value, String> {
        if !self.is_alive() {
            return Err("stdio MCP 进程已退出".into());
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel::<Value>();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        {
            let mut w = self.stdin.lock().await;
            if let Err(e) = write_line(
                &mut w,
                &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
            )
            .await
            {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                self.alive.store(false, Ordering::SeqCst);
                return Err(format!("{e}；stderr={}", self.stderr_summary()));
            }
        }
        match tokio::time::timeout(timeout_dur, rx).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(_)) => {
                self.alive.store(false, Ordering::SeqCst);
                Err(format!(
                    "stdio MCP 连接已断开（等待 {method} 响应时）；stderr={}",
                    self.stderr_summary()
                ))
            }
            Err(_) => {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                Err(format!(
                    "stdio MCP {method} 请求超时（{}s）；stderr={}",
                    timeout_dur.as_secs(),
                    self.stderr_summary()
                ))
            }
        }
    }

    pub async fn kill_now(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let mut child = self.child.lock().await;
        let _ = child.start_kill();
    }
}

fn config_fingerprint(row: &McpServerRow) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        row.transport, row.command, row.args, row.url, row.headers
    )
}

/// stdio MCP 连接池：按 server_id 缓存长连接会话，配置变更或进程退出后自动重建。
#[derive(Default)]
pub struct McpPool {
    sessions: tokio::sync::Mutex<HashMap<i64, Arc<McpStdioSession>>>,
}

impl McpPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn invalidate(&self, server_id: i64) {
        let old = self.sessions.lock().await.remove(&server_id);
        if let Some(sess) = old {
            sess.kill_now().await;
        }
    }

    pub async fn invalidate_all(&self) {
        let all: Vec<Arc<McpStdioSession>> = {
            let mut map = self.sessions.lock().await;
            map.drain().map(|(_, v)| v).collect()
        };
        for sess in all {
            sess.kill_now().await;
        }
    }

    pub async fn rpc(
        &self,
        row: &McpServerRow,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let fp = config_fingerprint(row);
        // 仅在获取/创建会话时持有池锁；实际 JSON-RPC 请求在锁外执行，允许跨服务/同服务并发复用长连接。
        let sess = {
            let mut map = self.sessions.lock().await;
            match map.get(&row.id) {
                Some(s) if s.fingerprint == fp && s.is_alive() => s.clone(),
                _ => {
                    if let Some(old) = map.remove(&row.id) {
                        old.kill_now().await;
                    }
                    let fresh = McpStdioSession::connect(row, fp).await?;
                    map.insert(row.id, fresh.clone());
                    fresh
                }
            }
        };
        match sess.request(method, params, mcp_timeout()).await {
            Ok(v) => Ok(v),
            Err(e) => {
                // 传输层失败：淘汰当前会话，下次调用自动重连。
                {
                    let mut map = self.sessions.lock().await;
                    if map
                        .get(&row.id)
                        .map(|s| Arc::ptr_eq(s, &sess))
                        .unwrap_or(false)
                    {
                        map.remove(&row.id);
                    }
                }
                sess.alive.store(false, Ordering::SeqCst);
                Err(e)
            }
        }
    }
}

fn mcp_timeout() -> Duration {
    let secs = std::env::var("RUOYI_MCP_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(20)
        .clamp(1, 120);
    Duration::from_secs(secs)
}

fn resolve_endpoint(base: &str, endpoint: &str) -> String {
    if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        return endpoint.to_string();
    }
    if let Ok(u) = reqwest::Url::parse(base) {
        if let Ok(joined) = u.join(endpoint) {
            return joined.to_string();
        }
    }
    endpoint.to_string()
}

/// SSE 传输（MCP 2024-11-05）：GET 建立事件流 → 等待 `event: endpoint` 给出 POST 地址 → POST JSON-RPC → 从流中读取同 id 响应。
async fn sse_rpc(row: &McpServerRow, method: &str, params: Value) -> Result<Value, String> {
    use futures_util::StreamExt;
    if row.url.trim().is_empty() {
        return Err("SSE MCP 缺少 url".into());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(mcp_timeout().as_secs() + 5))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client.get(&row.url).header("Accept", "text/event-stream");
    for (k, v) in header_pairs(&row.headers) {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("SSE MCP 连接失败：{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("SSE MCP 返回 HTTP {}", resp.status().as_u16()));
    }
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut ev_name = String::new();
    let mut data_lines: Vec<String> = Vec::new();
    let mut posted = false;
    let mut endpoint: Option<String> = None;
    let deadline = tokio::time::Instant::now() + mcp_timeout();
    let result = tokio::time::timeout_at(deadline, async {
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| format!("SSE MCP 流读取失败：{e}"))?;
            buf.push_str(&String::from_utf8_lossy(&bytes));
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim_end_matches('\r').to_string();
                buf.drain(..pos + 1);
                if let Some(rest) = line.strip_prefix("event:") {
                    ev_name = rest.trim().to_string();
                    continue;
                }
                if let Some(rest) = line.strip_prefix("data:") {
                    data_lines.push(rest.trim().to_string());
                    continue;
                }
                if line.is_empty() && !data_lines.is_empty() {
                    let data = data_lines.join("\n");
                    let ev = std::mem::take(&mut ev_name);
                    data_lines.clear();
                    if ev == "endpoint" {
                        let ep = resolve_endpoint(&row.url, data.trim());
                        endpoint = Some(ep.clone());
                        let mut preq = client.post(&ep).json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
                        for (k, v) in header_pairs(&row.headers) {
                            preq = preq.header(k, v);
                        }
                        let presp = preq.send().await.map_err(|e| format!("SSE MCP POST 失败：{e}"))?;
                        let pstatus = presp.status();
                        let ctype = presp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        let ptext = presp.text().await.unwrap_or_default();
                        posted = true;
                        if pstatus.is_success() && ctype.contains("application/json") {
                            if let Ok(v) = serde_json::from_str::<Value>(&ptext) {
                                if v.get("id").and_then(|x| x.as_i64()) == Some(1) {
                                    return Ok(v);
                                }
                            }
                        } else if !pstatus.is_success() {
                            return Err(format!("SSE MCP POST 返回 HTTP {}", pstatus.as_u16()));
                        }
                    } else if posted {
                        if let Ok(v) = serde_json::from_str::<Value>(&data) {
                            if v.get("id").and_then(|x| x.as_i64()) == Some(1) {
                                return Ok(v);
                            }
                        }
                    }
                }
            }
        }
        Err::<Value, String>("SSE MCP 流已关闭且未收到响应".into())
    })
    .await;
    match result {
        Ok(v) => {
            let resp = v?;
            if let Some(err) = resp.get("error").filter(|e| !e.is_null()) {
                return Err(format!("MCP 错误：{err}"));
            }
            Ok(resp)
        }
        Err(_) => Err(format!(
            "SSE MCP 超时（{}s）{}",
            mcp_timeout().as_secs(),
            if endpoint.is_some() {
                "，已取消等待"
            } else {
                ""
            }
        )),
    }
}

/// Streamable HTTP 传输（MCP 2025-03-26）：POST 同时声明接受 JSON 或 SSE 流；支持响应头 `Mcp-Session-Id`。
async fn streamable_rpc(row: &McpServerRow, method: &str, params: Value) -> Result<Value, String> {
    use futures_util::StreamExt;
    if row.url.trim().is_empty() {
        return Err("Streamable HTTP MCP 缺少 url".into());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(mcp_timeout().as_secs() + 5))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client
        .post(&row.url)
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
    for (k, v) in header_pairs(&row.headers) {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Streamable HTTP MCP 请求失败：{e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let t = resp.text().await.unwrap_or_default();
        return Err(format!(
            "Streamable HTTP MCP 返回 HTTP {}：{}",
            status.as_u16(),
            crate::context::truncate_bytes(&t, 300)
        ));
    }
    let ctype = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parsed: Value = if ctype.contains("text/event-stream") {
        let mut stream = resp.bytes_stream();
        let mut buf = String::new();
        let mut found: Option<Value> = None;
        let deadline = tokio::time::Instant::now() + mcp_timeout();
        let _ = tokio::time::timeout_at(deadline, async {
            while let Some(chunk) = stream.next().await {
                let Ok(bytes) = chunk else { break };
                buf.push_str(&String::from_utf8_lossy(&bytes));
                while let Some(pos) = buf.find('\n') {
                    let line = buf[..pos].trim().to_string();
                    buf.drain(..pos + 1);
                    if let Some(rest) = line.strip_prefix("data:") {
                        if let Ok(v) = serde_json::from_str::<Value>(rest.trim()) {
                            if v.get("id").and_then(|x| x.as_i64()) == Some(1) {
                                found = Some(v);
                                return;
                            }
                        }
                    }
                }
            }
        })
        .await;
        found.ok_or_else(|| "Streamable HTTP MCP 流式响应超时或为空".to_string())?
    } else {
        let text = resp
            .text()
            .await
            .map_err(|e| format!("Streamable HTTP MCP 读取失败：{e}"))?;
        serde_json::from_str::<Value>(&text)
            .unwrap_or_else(|_| json!({ "raw": crate::context::truncate_bytes(&text, 2000) }))
    };
    if let Some(err) = parsed.get("error").filter(|e| !e.is_null()) {
        return Err(format!("MCP 错误：{err}"));
    }
    Ok(parsed)
}

async fn rpc(
    state: &AppState,
    row: &McpServerRow,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let transport = row.transport.trim().to_lowercase();
    match transport.as_str() {
        "http" | "jsonrpc" => {
            if row.url.trim().is_empty() {
                return Err("HTTP MCP 缺少 url".into());
            }
            http_rpc(row, method, params).await
        }
        "sse" => sse_rpc(row, method, params).await,
        "streamable-http" | "streamable_http" | "http-stream" => {
            streamable_rpc(row, method, params).await
        }
        _ => {
            let resp = state.mcp_pool.rpc(row, method, params).await?;
            if let Some(err) = resp.get("error").filter(|e| !e.is_null()) {
                return Err(format!("MCP 错误：{err}"));
            }
            Ok(resp)
        }
    }
}

/// 刷新 MCP 工具列表（tools/list）并更新 `biz_mcp_server` 的状态/工具数/延迟/冷却。
pub async fn refresh(state: &AppState, server_id: i64) -> Result<Value, ApiError> {
    let row = load_server(state, server_id)?;
    let started = std::time::Instant::now();
    let result = rpc(state, &row, "tools/list", json!({})).await;
    let now = ruoyi_core::time::now_ts();
    match result {
        Ok(v) => {
            let tools = v
                .pointer("/result/tools")
                .and_then(|t| t.as_array())
                .cloned()
                .unwrap_or_default();
            let tool_count = tools.len() as i64;
            let _ = state.db.execute(
                "UPDATE biz_mcp_server SET status = 'ok', tools = ?, tool_count = ?, last_ok = ?, last_error = '', last_latency_ms = ?, cooldown_until = 0, update_time = ? WHERE server_id = ?",
                &[json!(tools), json!(tool_count), json!(now), json!(started.elapsed().as_millis() as i64), json!(ruoyi_core::time::now_string()), json!(server_id)],
            );
            Ok(json!({
                "serverId": server_id,
                "name": row.name,
                "transport": row.transport,
                "ok": true,
                "status": "ok",
                "toolCount": tool_count,
                "tools": tools,
                "latencyMs": started.elapsed().as_millis() as i64
            }))
        }
        Err(e) => {
            let _ = state.db.execute(
                "UPDATE biz_mcp_server SET status = 'failed', last_error = ?, last_latency_ms = ?, cooldown_until = ?, update_time = ? WHERE server_id = ?",
                &[json!(crate::context::truncate_bytes(&e, 500)), json!(started.elapsed().as_millis() as i64), json!(now + 30), json!(ruoyi_core::time::now_string()), json!(server_id)],
            );
            Ok(json!({
                "serverId": server_id,
                "name": row.name,
                "transport": row.transport,
                "ok": false,
                "status": "failed",
                "toolCount": 0,
                "error": e,
                "latencyMs": started.elapsed().as_millis() as i64
            }))
        }
    }
}

/// 调用 MCP 工具（tools/call），返回统一结构（含 ok/result/error/latencyMs）。
pub async fn call_tool(
    state: &AppState,
    server_id: i64,
    tool: &str,
    arguments: Value,
) -> Result<Value, ApiError> {
    let row = load_server(state, server_id)?;
    let started = std::time::Instant::now();
    let res = rpc(
        state,
        &row,
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
    .await;
    match res {
        Ok(v) => {
            let result = v.get("result").cloned().unwrap_or(v);
            let is_err = result
                .get("isError")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let content_text = mcp_content_text(&result);
            if is_err {
                return Ok(json!({
                    "ok": false,
                    "serverId": server_id,
                    "serverName": row.name,
                    "transport": row.transport,
                    "tool": tool,
                    "latencyMs": started.elapsed().as_millis() as i64,
                    "error": if content_text.is_empty() { "MCP 工具返回 isError=true".to_string() } else { content_text },
                    "result": result
                }));
            }
            Ok(json!({
                "ok": true,
                "serverId": server_id,
                "serverName": row.name,
                "transport": row.transport,
                "tool": tool,
                "latencyMs": started.elapsed().as_millis() as i64,
                "text": content_text,
                "result": result
            }))
        }
        Err(e) => Ok(json!({
            "ok": false,
            "serverId": server_id,
            "serverName": row.name,
            "transport": row.transport,
            "tool": tool,
            "latencyMs": started.elapsed().as_millis() as i64,
            "error": e
        })),
    }
}

fn mcp_content_text(result: &Value) -> String {
    result
        .get("content")
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// 按服务名调用（供 Agent `mcp_call` 工具使用）：失败或 MCP `isError=true` 时返回 `Err`，
/// 使 `execute_raw` 生成 `return_code=1` 的失败回执（而非把失败伪装成成功的工具输出）。
pub async fn call_by_name(
    state: &AppState,
    server_name: &str,
    tool: &str,
    arguments: Value,
) -> Result<String, String> {
    let Some(row) = state
        .db
        .query_one(
            "SELECT server_id AS id FROM biz_mcp_server WHERE name = ? AND enabled = 1",
            &[json!(server_name)],
        )
        .map_err(|e| e.to_string())?
    else {
        return Err(format!("MCP 服务「{server_name}」不存在或未启用"));
    };
    let id = row["id"].as_i64().unwrap_or(0);
    let v = call_tool(state, id, tool, arguments)
        .await
        .map_err(|e| e.msg)?;
    if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        let err = v
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("MCP 工具调用失败");
        return Err(format!(
            "MCP 服务「{server_name}」工具 {tool} 调用失败：{err}"
        ));
    }
    Ok(v.to_string())
}
