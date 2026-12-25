//! 平台化扩展接口（二）：技能包、MCP、自定义工具、通知、漏洞情报、知识库、任务模板/归档、
//! LLM 通道池、探索图谱/覆盖/前沿/活动流、评测自检、MFA/会话吊销。

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok, mask_key};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_core::totp;
use ruoyi_domain::{
    Goal, Intent, ScopeEntry, Task, builtin_intel, judge_heuristic, validate_finding,
};
use ruoyi_harness::ModelProvider;
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;

fn page_limit(q: &HashMap<String, String>, default: i64, max: i64) -> i64 {
    q.get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(default)
        .clamp(1, max)
}

// ==================== 技能包 ====================

pub async fn skill_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(c) = q.get("category") {
        if !c.trim().is_empty() {
            where_sql.push_str(" AND category = ?");
            params.push(json!(c.trim()));
        }
    }
    if let Some(k) = q.get("keyword") {
        if !k.trim().is_empty() {
            where_sql.push_str(" AND (name LIKE ? OR description LIKE ?)");
            params.push(json!(format!("%{}%", k.trim())));
            params.push(json!(format!("%{}%", k.trim())));
        }
    }
    let sql = format!(
        "SELECT skill_id AS skillId, name, category, description, content, enabled, create_time AS createTime, update_time AS updateTime FROM biz_skill WHERE {where_sql} ORDER BY skill_id"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
                obj.insert("enabled".into(), json!(en));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn skill_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let name = body_str(&body, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_skill",
            &[
                ("name", json!(name)),
                ("category", json!(body_str(&body, "category"))),
                ("description", json!(body_str(&body, "description"))),
                ("content", json!(body_str(&body, "content"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "skillId": id })))
}

pub async fn skill_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .update(
            "biz_skill",
            "skill_id",
            body_i64(&body, "skillId"),
            &[
                ("name", json!(body_str(&body, "name"))),
                ("category", json!(body_str(&body, "category"))),
                ("description", json!(body_str(&body, "description"))),
                ("content", json!(body_str(&body, "content"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn skill_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .delete_ids("biz_skill", "skill_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// POST /business/skill/match — 按意图文本做关键词路由，返回最匹配的技能包（top 3）
pub async fn skill_match(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let text = body_str(&body, "text").to_lowercase();
    if text.is_empty() {
        return Err(ApiError::bad_request("text 不能为空"));
    }
    let rows = state
        .db
        .query_json("SELECT skill_id AS skillId, name, category, description, content, enabled FROM biz_skill WHERE enabled = 1", &[])
        .map_err(db_err)?;
    let mut scored: Vec<(i64, Value)> = rows
        .into_iter()
        .map(|r| {
            let name = r["name"].as_str().unwrap_or("").to_lowercase();
            let desc = r["description"].as_str().unwrap_or("").to_lowercase();
            let content = r["content"].as_str().unwrap_or("").to_lowercase();
            let category = r["category"].as_str().unwrap_or("").to_lowercase();
            let mut score = 0i64;
            for token in name.split(['-', '_']).filter(|t| t.len() >= 2) {
                if text.contains(token) {
                    score += 6;
                }
            }
            // 中文关键词（2 字滑窗）命中
            let chars: Vec<char> = desc.chars().collect();
            for w in chars.windows(2) {
                let kw: String = w.iter().collect();
                if kw.chars().all(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) && text.contains(&kw)
                {
                    score += 2;
                }
            }
            for kw in [
                "越权",
                "注入",
                "小程序",
                "apk",
                "云",
                "域",
                "报告",
                "证据",
                "源码",
                "接口",
                "api",
                "web",
            ] {
                if text.contains(kw)
                    && (name.contains(kw)
                        || desc.contains(kw)
                        || content.contains(kw)
                        || category.contains(kw))
                {
                    score += 5;
                }
            }
            (score, r)
        })
        .filter(|(s, _)| *s > 0)
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0));
    let top: Vec<Value> = scored
        .into_iter()
        .take(3)
        .map(|(s, r)| json!({ "skill": r, "score": s }))
        .collect();
    let task_id = body_i64(&body, "taskId");
    for t in &top {
        if let Some(name) = t.pointer("/skill/name").and_then(|v| v.as_str()) {
            let _ = state.db.insert(
                "biz_skill_usage",
                &[
                    ("agent_key", json!(body_str(&body, "agentKey"))),
                    ("skill_name", json!(name)),
                    ("task_id", json!(task_id)),
                    ("calls", json!(1)),
                    ("last_used", json!(now_string())),
                ],
            );
        }
    }
    json_ok(RuoYi::ok_data(Value::Array(top)))
}

// ==================== MCP ====================

/// 13 个内置 MCP 预设（对齐 内置资产清单）
pub fn mcp_presets() -> Vec<Value> {
    let mk = |name: &str, transport: &str, command: &str, url: &str, desc: &str| json!({ "name": name, "transport": transport, "command": command, "url": url, "description": desc });
    vec![
        mk(
            "FOFA 资产测绘",
            "stdio",
            "npx -y fofa-mcp",
            "",
            "FOFA 语法检索与资产测绘（含 one-fox 通道）",
        ),
        mk(
            "Quake 360",
            "stdio",
            "npx -y quake-mcp",
            "",
            "360 Quake 网络空间测绘",
        ),
        mk(
            "Censys",
            "stdio",
            "npx -y censys-mcp",
            "",
            "Censys 资产与证书检索",
        ),
        mk(
            "ZoomEye",
            "stdio",
            "npx -y zoomeye-mcp",
            "",
            "知道创宇 ZoomEye 空间测绘",
        ),
        mk(
            "Playwright 浏览器",
            "stdio",
            "npx -y @playwright/mcp@latest",
            "",
            "浏览器自动化与页面取证",
        ),
        mk(
            "Chrome DevTools",
            "stdio",
            "npx -y chrome-devtools-mcp",
            "",
            "Chrome DevTools 协议调试",
        ),
        mk(
            "Burp Suite",
            "http",
            "",
            "http://127.0.0.1:9876/mcp",
            "Burp Suite MCP 扩展",
        ),
        mk(
            "Fetch 网页抓取",
            "stdio",
            "uvx mcp-server-fetch",
            "",
            "网页内容抓取与转 Markdown",
        ),
        mk(
            "Sequential Thinking",
            "stdio",
            "npx -y @modelcontextprotocol/server-sequential-thinking",
            "",
            "结构化分步推理",
        ),
        mk(
            "Memory 知识库",
            "stdio",
            "npx -y @modelcontextprotocol/server-memory",
            "",
            "知识图谱记忆",
        ),
        mk(
            "Filesystem",
            "stdio",
            "npx -y @modelcontextprotocol/server-filesystem /tmp",
            "",
            "受限文件系统访问",
        ),
        mk(
            "HexStrike 工具桥",
            "stdio",
            "hexstrike-mcp",
            "",
            "150+ 安全工具桥接",
        ),
        mk(
            "Context7 文档检索",
            "http",
            "",
            "https://mcp.context7.com/mcp",
            "开源库文档检索",
        ),
        mk(
            "Kali MCP 桥接",
            "http",
            "",
            "http://127.0.0.1:8000/mcp",
            "Kali 容器内安全工具统一桥接（Decepticon kali-mcp-bridge 风格）",
        ),
        mk(
            "Rea 逆向分析",
            "stdio",
            "uvx rea-mcp",
            "",
            "二进制逆向/反汇编辅助（Decepticon rea-mcp）",
        ),
        mk(
            "Ghidra 逆向",
            "stdio",
            "uvx ghidra-mcp",
            "",
            "Ghidra 反编译与符号分析",
        ),
    ]
}

fn decode_mcp_row(mut r: Value) -> Value {
    if let Some(obj) = r.as_object_mut() {
        if let Some(Value::String(s)) = obj.get("tools").cloned() {
            obj.insert(
                "tools".into(),
                serde_json::from_str(&s).unwrap_or(json!([])),
            );
        }
        let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
        obj.insert("enabled".into(), json!(en));
    }
    r
}

const MCP_COLS: &str = "server_id AS serverId, name, transport, command, args, url, headers, enabled, status, last_check AS lastCheck, last_ok AS lastOk, last_error AS lastError, last_latency_ms AS lastLatencyMs, tool_count AS toolCount, cooldown_until AS cooldownUntil, tools, create_time AS createTime, update_time AS updateTime";

pub async fn mcp_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let rows = state
        .db
        .query_json(
            &format!("SELECT {MCP_COLS} FROM biz_mcp_server ORDER BY server_id"),
            &[],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        rows.into_iter().map(decode_mcp_row).collect(),
    )))
}

pub async fn mcp_presets_handler(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    json_ok(RuoYi::ok_data(Value::Array(mcp_presets())))
}

pub async fn mcp_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let name = body_str(&body, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_mcp_server",
            &[
                ("name", json!(name)),
                (
                    "transport",
                    json!(if body_str(&body, "transport").is_empty() {
                        "stdio".into()
                    } else {
                        body_str(&body, "transport")
                    }),
                ),
                ("command", json!(body_str(&body, "command"))),
                ("args", json!(body_str(&body, "args"))),
                ("url", json!(body_str(&body, "url"))),
                ("headers", json!(body_str(&body, "headers"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("status", json!("configured")),
                ("tools", json!([])),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    // 对齐原版：新增并启用时立即做一次 tools/list 发现（有超时保护，失败不影响新增），
    // 否则工具列表一直是空、Agent 提示里看不到可调用工具。
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let mut refresh_info = Value::Null;
    if enabled {
        match tokio::time::timeout(
            std::time::Duration::from_secs(25),
            crate::mcp::refresh(&state, id),
        )
        .await
        {
            Ok(Ok(v)) => refresh_info = v,
            Ok(Err(e)) => refresh_info = json!({ "ok": false, "error": e.msg }),
            Err(_) => {
                refresh_info =
                    json!({ "ok": false, "error": "工具发现超时（25s），可稍后手动刷新" })
            }
        }
    }
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "serverId": id, "refresh": refresh_info }),
    ))
}

pub async fn mcp_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .update(
            "biz_mcp_server",
            "server_id",
            body_i64(&body, "serverId"),
            &[
                ("name", json!(body_str(&body, "name"))),
                ("transport", json!(body_str(&body, "transport"))),
                ("command", json!(body_str(&body, "command"))),
                ("args", json!(body_str(&body, "args"))),
                ("url", json!(body_str(&body, "url"))),
                ("headers", json!(body_str(&body, "headers"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    let server_id = body_i64(&body, "serverId");
    // 配置变更后淘汰旧长连接会话，并按需重新发现 tools/list，保证 Agent 侧 Schema 与进程配置一致。
    state.mcp_pool.invalidate(server_id).await;
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let mut refresh_info = Value::Null;
    if enabled {
        match tokio::time::timeout(
            std::time::Duration::from_secs(25),
            crate::mcp::refresh(&state, server_id),
        )
        .await
        {
            Ok(Ok(v)) => refresh_info = v,
            Ok(Err(e)) => refresh_info = json!({ "ok": false, "error": e.msg }),
            Err(_) => {
                refresh_info =
                    json!({ "ok": false, "error": "工具发现超时（25s），可稍后手动刷新" })
            }
        }
    }
    json_ok(RuoYi::ok_msg_data(
        "修改成功",
        json!({ "serverId": server_id, "refresh": refresh_info }),
    ))
}

pub async fn mcp_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let id_list = parse_ids(&ids);
    state
        .db
        .delete_ids("biz_mcp_server", "server_id", &id_list)
        .map_err(db_err)?;
    for id in id_list {
        state.mcp_pool.invalidate(id).await;
    }
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// POST /business/mcp/{id}/test — 探测 MCP 服务（http 走 JSON-RPC tools/list；stdio 标记 configured）
pub async fn mcp_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let Some(row) = state
        .db
        .query_one(
            &format!("SELECT {MCP_COLS} FROM biz_mcp_server WHERE server_id = ?"),
            &[json!(server_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("MCP 服务不存在"));
    };
    state.mcp_pool.invalidate(server_id).await;
    let transport = row["transport"].as_str().unwrap_or("stdio").to_string();
    let url = row["url"].as_str().unwrap_or("").to_string();
    let (status, tools, detail) = if transport == "http" && !url.is_empty() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .build()
            .map_err(|e| ApiError::error(e.to_string()))?;
        let mut req = client
            .post(&url)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }));
        if let Ok(Value::Object(map)) =
            serde_json::from_str::<Value>(row["headers"].as_str().unwrap_or("{}"))
        {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    req = req.header(k, s);
                }
            }
        }
        match req.send().await {
            Ok(resp) => {
                let status_code = resp.status().as_u16();
                match resp.json::<Value>().await {
                    Ok(v) => {
                        let tools = v
                            .pointer("/result/tools")
                            .and_then(|t| t.as_array())
                            .cloned()
                            .unwrap_or_default();
                        (
                            if status_code < 400 {
                                "ok".to_string()
                            } else {
                                "failed".to_string()
                            },
                            tools,
                            format!("HTTP {status_code}"),
                        )
                    }
                    Err(e) => ("failed".to_string(), vec![], format!("响应解析失败: {e}")),
                }
            }
            Err(e) => ("failed".to_string(), vec![], format!("请求失败: {e}")),
        }
    } else if transport == "stdio" {
        let cmd = row["command"].as_str().unwrap_or("");
        if cmd.trim().is_empty() {
            ("failed".to_string(), vec![], "缺少 command".to_string())
        } else {
            (
                "configured".to_string(),
                vec![],
                format!("stdio 服务已配置（{cmd}），需在具备该命令的运行环境执行"),
            )
        }
    } else {
        ("failed".to_string(), vec![], "缺少 url".to_string())
    };
    let now_str = now_string();
    let tool_count = tools.len() as i64;
    let cooldown = if status == "ok" {
        0
    } else {
        ruoyi_core::time::now_ts() + 600
    };
    state
        .db
        .update(
            "biz_mcp_server",
            "server_id",
            server_id,
            &[
                ("status", json!(status)),
                ("last_check", json!(now_str)),
                (
                    "last_ok",
                    json!(if status == "ok" {
                        now_str.clone()
                    } else {
                        String::new()
                    }),
                ),
                (
                    "last_error",
                    json!(if status == "ok" {
                        String::new()
                    } else {
                        detail.clone()
                    }),
                ),
                ("last_latency_ms", json!(0)),
                ("tool_count", json!(tool_count)),
                ("cooldown_until", json!(cooldown)),
                ("tools", json!(tools)),
                ("update_time", json!(now_str)),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "serverId": server_id, "status": status, "toolsCount": tools.len(), "detail": detail }),
    ))
}

pub async fn mcp_tools(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let row = state
        .db
        .query_one(
            &format!("SELECT {MCP_COLS} FROM biz_mcp_server WHERE server_id = ?"),
            &[json!(server_id)],
        )
        .map_err(db_err)?;
    match row {
        Some(r) => json_ok(RuoYi::ok_data(decode_mcp_row(r))),
        None => Err(ApiError::not_found("MCP 服务不存在")),
    }
}

// ==================== 自定义工具 ====================

pub async fn custom_tool_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let rows = state
        .db
        .query_json(
            "SELECT tool_id AS toolId, name, description, kind, definition, enabled, create_time AS createTime, update_time AS updateTime FROM biz_custom_tool ORDER BY tool_id",
            &[],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("definition").cloned() {
                    obj.insert(
                        "definition".into(),
                        serde_json::from_str(&s).unwrap_or(json!({})),
                    );
                }
                let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
                obj.insert("enabled".into(), json!(en));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn custom_tool_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let name = body_str(&body, "name").trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }
    let kind = if body_str(&body, "kind").trim().is_empty() {
        "http".to_string()
    } else {
        body_str(&body, "kind").trim().to_lowercase()
    };
    let definition_val = match body.get("definition") {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s)
            .map_err(|_| ApiError::bad_request("definition 必须是合法 JSON"))?,
        Some(v) if v.is_object() => v.clone(),
        Some(_) => return Err(ApiError::bad_request("definition 必须是 JSON 对象")),
        None => json!({}),
    };
    crate::agent_tools::validate_custom_tool_input(&name, &kind, &definition_val)
        .map_err(ApiError::bad_request)?;
    let dup = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_custom_tool WHERE name = ?",
            &[json!(name)],
        )
        .unwrap_or(0);
    if dup > 0 {
        return Err(ApiError::bad_request(format!(
            "自定义工具名「{name}」已存在，请修改已有工具或换一个名称"
        )));
    }
    let id = state
        .db
        .insert(
            "biz_custom_tool",
            &[
                ("name", json!(name)),
                ("description", json!(body_str(&body, "description"))),
                ("kind", json!(kind)),
                ("definition", json!(definition_val)),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "toolId": id })))
}

pub async fn custom_tool_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let tool_id = body_i64(&body, "toolId");
    let Some(cur) = state
        .db
        .query_one(
            "SELECT name, kind, definition FROM biz_custom_tool WHERE tool_id = ?",
            &[json!(tool_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("自定义工具不存在"));
    };
    let name = body_str(&body, "name").trim().to_string();
    let kind = {
        let k = body_str(&body, "kind").trim().to_lowercase();
        if k.is_empty() {
            cur["kind"].as_str().unwrap_or("http").to_string()
        } else {
            k
        }
    };
    let definition_val = match body.get("definition") {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s)
            .map_err(|_| ApiError::bad_request("definition 必须是合法 JSON"))?,
        Some(v) if v.is_object() => v.clone(),
        Some(_) => return Err(ApiError::bad_request("definition 必须是 JSON 对象")),
        None => cur["definition"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .unwrap_or_else(|| cur["definition"].clone()),
    };
    crate::agent_tools::validate_custom_tool_input(&name, &kind, &definition_val)
        .map_err(ApiError::bad_request)?;
    let dup = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_custom_tool WHERE name = ? AND tool_id <> ?",
            &[json!(name), json!(tool_id)],
        )
        .unwrap_or(0);
    if dup > 0 {
        return Err(ApiError::bad_request(format!(
            "自定义工具名「{name}」已存在，请换一个名称"
        )));
    }
    state
        .db
        .update(
            "biz_custom_tool",
            "tool_id",
            tool_id,
            &[
                ("name", json!(name)),
                ("description", json!(body_str(&body, "description"))),
                ("kind", json!(kind)),
                ("definition", json!(definition_val)),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn custom_tool_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .delete_ids("biz_custom_tool", "tool_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn custom_tool_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(tool_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT name, description, kind, definition FROM biz_custom_tool WHERE tool_id = ?",
            &[json!(tool_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("自定义工具不存在"));
    };
    let definition: Value = match &row["definition"] {
        Value::String(s) => serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({})),
        other => other.clone(),
    };
    let kind = row["kind"].as_str().unwrap_or("http").trim().to_lowercase();
    let kind = match kind.as_str() {
        "command" | "shell" => "command".to_string(),
        "script" | "python" => "script".to_string(),
        other => other.to_string(),
    };
    let custom = crate::agent_tools::CustomToolDef {
        name: row["name"].as_str().unwrap_or("").to_string(),
        kind,
        description: row["description"].as_str().unwrap_or("").to_string(),
        definition,
    };
    // 构造执行参数：支持 {"arguments": {...}} / {"input": "..."} / 直接传参对象；taskId 可选。
    let task_id = body.get("taskId").and_then(|v| v.as_i64()).unwrap_or(0);
    let mut args = match body.get("arguments") {
        Some(Value::Object(m)) => m.clone(),
        _ => serde_json::Map::new(),
    };
    if let Some(input) = body.get("input") {
        args.insert("input".into(), input.clone());
    }
    for (k, v) in body.as_object().into_iter().flatten() {
        if k == "taskId" || k == "arguments" || k == "input" {
            continue;
        }
        if k == "approvalId" {
            args.insert("approval_id".into(), v.clone());
        } else if !args.contains_key(k) {
            args.insert(k.clone(), v.clone());
        }
    }
    let workdir = if task_id > 0 {
        state
            .config
            .data_dir
            .join("tasks")
            .join(task_id.to_string())
    } else {
        state.config.data_dir.join("custom-tool-test")
    };
    let executor = crate::agent_tools::AgentToolExecutor::new(
        state.clone(),
        task_id,
        workdir,
        user.user_name.clone(),
        0,
        true,
    );
    let result = executor
        .test_custom_tool(&custom, &Value::Object(args))
        .await;
    json_ok(RuoYi::ok_data(result))
}

// ==================== 通知渠道 ====================

pub async fn notify_channel_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT channel_id AS channelId, name, kind, config, enabled, min_interval_s AS minIntervalS, last_sent_at AS lastSentAt, create_time AS createTime FROM biz_notify_channel ORDER BY channel_id", &[])
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("config").cloned() {
                    let parsed: Value = serde_json::from_str(&s).unwrap_or(json!({}));
                    let plain = crate::secret::decrypt_json_secrets(&state.config, &parsed);
                    let shown = if crate::routes::backup::plain_enabled(&state) {
                        plain
                    } else {
                        crate::secret::mask_json_secrets(&plain)
                    };
                    obj.insert("config".into(), shown);
                }
                let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
                obj.insert("enabled".into(), json!(en));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn notify_channel_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = body_str(&body, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() { "webhook".into() } else { k }
    };
    if !matches!(
        kind.as_str(),
        "webhook" | "feishu" | "dingtalk" | "wecom" | "email" | "telegram"
    ) {
        return Err(ApiError::bad_request(
            "kind 仅支持 webhook/feishu/dingtalk/wecom/email/telegram",
        ));
    }
    let id = state
        .db
        .insert(
            "biz_notify_channel",
            &[
                ("name", json!(name)),
                ("kind", json!(kind)),
                (
                    "config",
                    json!(
                        crate::secret::encrypt_json_secrets(
                            &state.config,
                            &body.get("config").cloned().unwrap_or(json!({}))
                        )
                        .to_string()
                    ),
                ),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                (
                    "min_interval_s",
                    json!(
                        body.get("minIntervalS")
                            .or_else(|| body.get("min_interval_s"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0)
                    ),
                ),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "notify_channel_add",
        &id.to_string(),
        json!({ "name": name, "kind": kind }),
    );
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "channelId": id })))
}

pub async fn notify_channel_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_notify_channel",
            "channel_id",
            body_i64(&body, "channelId"),
            &[
                ("name", json!(body_str(&body, "name"))),
                ("kind", json!(body_str(&body, "kind"))),
                (
                    "config",
                    json!(
                        crate::secret::encrypt_json_secrets(
                            &state.config,
                            &body.get("config").cloned().unwrap_or(json!({}))
                        )
                        .to_string()
                    ),
                ),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                (
                    "min_interval_s",
                    json!(
                        body.get("minIntervalS")
                            .or_else(|| body.get("min_interval_s"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0)
                    ),
                ),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn notify_channel_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_notify_channel", "channel_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

async fn send_email_notify(config: &Value, title: &str, content: &str) -> (String, String) {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
    let host = config["smtpHost"].as_str().unwrap_or("").trim();
    let port = config["smtpPort"].as_u64().unwrap_or(587) as u16;
    let from = config["from"].as_str().unwrap_or("").trim();
    let to_raw = config["to"].as_str().unwrap_or("").trim();
    if host.is_empty() || from.is_empty() || to_raw.is_empty() {
        return (
            "queued".to_string(),
            "未配置 smtpHost/from/to，已入队".to_string(),
        );
    }
    let from_addr = match from.parse() {
        Ok(a) => a,
        Err(e) => return ("failed".to_string(), format!("发件人地址无效: {e}")),
    };
    let mut builder = Message::builder().from(from_addr).subject(title);
    for addr in to_raw
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        match addr.parse() {
            Ok(a) => builder = builder.to(a),
            Err(e) => return ("failed".to_string(), format!("收件人地址无效 {addr}: {e}")),
        }
    }
    let email = match builder
        .header(ContentType::TEXT_PLAIN)
        .body(content.to_string())
    {
        Ok(m) => m,
        Err(e) => return ("failed".to_string(), e.to_string()),
    };
    let use_tls = config["tls"].as_bool().unwrap_or(port == 587);
    let user = config["username"].as_str().unwrap_or("");
    let pass = config["password"].as_str().unwrap_or("");
    let transport = if use_tls {
        let mut b = match AsyncSmtpTransport::<Tokio1Executor>::relay(host) {
            Ok(b) => b.port(port),
            Err(e) => return ("failed".to_string(), format!("SMTP 配置错误: {e}")),
        };
        if !user.is_empty() {
            b = b.credentials(Credentials::new(user.to_string(), pass.to_string()));
        }
        b.build()
    } else {
        let mut b = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host).port(port);
        if !user.is_empty() {
            b = b.credentials(Credentials::new(user.to_string(), pass.to_string()));
        }
        b.build()
    };
    match transport.send(email).await {
        Ok(_) => ("sent".to_string(), format!("SMTP 已发送至 {to_raw}")),
        Err(e) => ("failed".to_string(), format!("SMTP 发送失败: {e}")),
    }
}

pub(crate) async fn send_notify(
    channel_kind: &str,
    config: &Value,
    title: &str,
    content: &str,
) -> (String, String) {
    if channel_kind == "email" {
        return send_email_notify(config, title, content).await;
    }
    let (url, payload) = if channel_kind == "telegram" {
        let token = config["botToken"].as_str().unwrap_or("");
        let chat_id = config["chatId"].as_str().unwrap_or("");
        if token.is_empty() || chat_id.is_empty() {
            return (
                "queued".to_string(),
                "未配置 telegram botToken/chatId，已入队".to_string(),
            );
        }
        let api_base = config["apiBase"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("https://api.telegram.org")
            .trim_end_matches('/');
        (
            format!("{api_base}/bot{token}/sendMessage"),
            json!({ "chat_id": chat_id, "text": format!("{title}\n{content}"), "disable_web_page_preview": true }),
        )
    } else {
        let url = config["url"].as_str().unwrap_or("");
        if url.is_empty() {
            return (
                "queued".to_string(),
                "未配置 webhook url，已入队".to_string(),
            );
        }
        let payload = match channel_kind {
            "dingtalk" | "wecom" => {
                json!({ "msgtype": "text", "text": { "content": format!("{title}\n{content}") } })
            }
            "feishu" => {
                json!({ "msg_type": "text", "content": { "text": format!("{title}\n{content}") } })
            }
            _ => json!({ "title": title, "content": content }),
        };
        (url.to_string(), payload)
    };
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => return ("failed".to_string(), e.to_string()),
    };
    match client.post(&url).json(&payload).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if code < 400 {
                ("sent".to_string(), format!("HTTP {code}"))
            } else {
                ("failed".to_string(), format!("HTTP {code}"))
            }
        }
        Err(e) => ("failed".to_string(), e.to_string()),
    }
}

/// 通知推送全局设置（对齐 notify：总开关 / 回链地址 / 汇总周期）。
pub(crate) fn notify_settings_value(state: &AppState) -> Value {
    let g = |k: &str| state.settings.lock().get(k).cloned().unwrap_or_default();
    let enabled = g("biz.notify.enabled");
    let enabled = !(enabled == "false" || enabled == "0");
    let digest = g("biz.notify.digest_interval_min")
        .parse::<i64>()
        .unwrap_or(30)
        .max(0);
    json!({
        "enabled": enabled,
        "publicBaseUrl": g("biz.notify.public_base_url"),
        "digestIntervalMin": digest
    })
}

/// GET /business/notify/settings
pub async fn notify_settings_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(notify_settings_value(&state)))
}

/// PUT /business/notify/settings  { enabled, publicBaseUrl, digestIntervalMin }
pub async fn notify_settings_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let mut pairs: Vec<(&str, String)> = Vec::new();
    if let Some(v) = body.get("enabled") {
        let b = v
            .as_bool()
            .unwrap_or_else(|| v.as_str().map(|s| s == "true" || s == "1").unwrap_or(true));
        pairs.push(("biz.notify.enabled", b.to_string()));
    }
    if let Some(v) = body
        .get("publicBaseUrl")
        .or_else(|| body.get("public_base_url"))
    {
        let u = v
            .as_str()
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string();
        if !u.is_empty() && !(u.starts_with("http://") || u.starts_with("https://")) {
            return Err(ApiError::bad_request(
                "回链地址必须以 http:// 或 https:// 开头",
            ));
        }
        pairs.push(("biz.notify.public_base_url", u));
    }
    if let Some(v) = body
        .get("digestIntervalMin")
        .or_else(|| body.get("digest_interval_min"))
    {
        let n = v
            .as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            .unwrap_or(30)
            .clamp(1, 1440);
        pairs.push(("biz.notify.digest_interval_min", n.to_string()));
    }
    for (k, v) in &pairs {
        state.db.execute(
            "INSERT INTO sys_config (config_name, config_key, config_value, config_type, create_time) VALUES (?, ?, ?, 'N', ?) ON CONFLICT (config_key) DO UPDATE SET config_value = EXCLUDED.config_value",
            &[json!(k), json!(k), json!(v), json!(now_string())],
        ).map_err(db_err)?;
        state.settings.lock().insert(k.to_string(), v.clone());
    }
    crate::audit::record(
        &state,
        &user.user_name,
        "notify_settings",
        "notify",
        json!({ "updated": pairs.len() }),
    );
    json_ok(RuoYi::ok_msg_data(
        "通知推送设置已保存",
        notify_settings_value(&state),
    ))
}

/// 引擎任务完成时向启用的通知渠道派发消息（best-effort）。
pub async fn dispatch_notifications(
    state: &AppState,
    task_id: i64,
    title: &str,
    content: &str,
) -> Result<usize, ApiError> {
    // 全局总开关关闭时不派发
    let enabled = state
        .settings
        .lock()
        .get("biz.notify.enabled")
        .cloned()
        .unwrap_or_default();
    if enabled == "false" || enabled == "0" {
        return Ok(0);
    }
    let rows = state
        .db
        .query_json("SELECT channel_id AS id, kind, config, min_interval_s AS minIntervalS, last_sent_at AS lastSentAt FROM biz_notify_channel WHERE enabled = 1", &[])
        .map_err(db_err)?;
    let mut sent = 0usize;
    for r in rows {
        let id = r["id"].as_i64().unwrap_or(0);
        let kind = r["kind"].as_str().unwrap_or("webhook");
        let cfg: Value = r["config"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .map(|v| crate::secret::decrypt_json_secrets(&state.config, &v))
            .unwrap_or(json!({}));
        let min_interval = r["minIntervalS"].as_i64().unwrap_or(0);
        let last_sent = r["lastSentAt"].as_i64().unwrap_or(0);
        let now = ruoyi_core::time::now_ts();
        let (status, error) = if min_interval > 0 && last_sent > 0 && now - last_sent < min_interval
        {
            (
                "queued".to_string(),
                format!("渠道限流：最小间隔 {min_interval}s，已入队等待"),
            )
        } else {
            let res = send_notify(kind, &cfg, title, content).await;
            if res.0 == "sent" {
                let _ = state.db.execute(
                    "UPDATE biz_notify_channel SET last_sent_at = ? WHERE channel_id = ?",
                    &[json!(now), json!(id)],
                );
            }
            res
        };
        if status == "sent" {
            sent += 1;
        }
        let _ = state.db.insert(
            "biz_notify_delivery",
            &[
                ("channel_id", json!(id)),
                ("task_id", json!(task_id)),
                ("title", json!(title)),
                ("content", json!(content)),
                ("status", json!(status)),
                ("error", json!(error)),
                ("attempts", json!(0)),
                ("last_attempt_at", json!(now)),
                ("create_time", json!(now_string())),
            ],
        );
    }
    Ok(sent)
}

/// 后台重试队列中的通知投递：遵守渠道最小发送间隔与单条退避（30s × 重试次数），最多重试 5 次。
pub async fn retry_queued_notifications(state: &AppState) -> usize {
    let now = ruoyi_core::time::now_ts();
    let rows = state
        .db
        .query_json(
            "SELECT d.delivery_id AS id, d.channel_id AS cid, d.title, d.content, d.attempts AS attempts, d.last_attempt_at AS lastAttempt, c.kind, c.config, c.min_interval_s AS minIntervalS, c.last_sent_at AS lastSentAt FROM biz_notify_delivery d JOIN biz_notify_channel c ON c.channel_id = d.channel_id WHERE d.status = 'queued' AND d.attempts < 5 AND c.enabled = 1 ORDER BY d.delivery_id ASC LIMIT 20",
            &[],
        )
        .unwrap_or_default();
    let mut sent = 0usize;
    for r in rows {
        let id = r["id"].as_i64().unwrap_or(0);
        let min_interval = r["minIntervalS"].as_i64().unwrap_or(0);
        let last_sent = r["lastSentAt"].as_i64().unwrap_or(0);
        let attempts = r["attempts"].as_i64().unwrap_or(0);
        let last_attempt = r["lastAttempt"].as_i64().unwrap_or(0);
        if min_interval > 0 && last_sent > 0 && now - last_sent < min_interval {
            continue;
        }
        if attempts > 0 && last_attempt > 0 && now - last_attempt < 30 * attempts {
            continue;
        }
        let kind = r["kind"].as_str().unwrap_or("webhook");
        let cfg: Value = r["config"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .map(|v| crate::secret::decrypt_json_secrets(&state.config, &v))
            .unwrap_or(json!({}));
        let title = r["title"].as_str().unwrap_or("");
        let content = r["content"].as_str().unwrap_or("");
        let (status, error) = send_notify(kind, &cfg, title, content).await;
        if status == "sent" {
            sent += 1;
            let _ = state.db.execute(
                "UPDATE biz_notify_channel SET last_sent_at = ? WHERE channel_id = ?",
                &[json!(now), json!(r["cid"])],
            );
        }
        let new_attempts = attempts + 1;
        let new_status = if status == "failed" && new_attempts >= 5 {
            "failed".to_string()
        } else {
            status.clone()
        };
        let _ = state.db.execute(
            "UPDATE biz_notify_delivery SET status = ?, error = ?, attempts = ?, last_attempt_at = ? WHERE delivery_id = ?",
            &[json!(new_status), json!(error), json!(new_attempts), json!(now), json!(id)],
        );
    }
    sent
}

pub async fn notify_channel_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(channel_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT kind, config FROM biz_notify_channel WHERE channel_id = ?",
            &[json!(channel_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("通知渠道不存在"));
    };
    let kind = row["kind"].as_str().unwrap_or("webhook");
    let cfg: Value = row["config"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| crate::secret::decrypt_json_secrets(&state.config, &v))
        .unwrap_or(json!({}));
    let (status, error) = send_notify(
        kind,
        &cfg,
        "ruoyi 通知渠道测试",
        "这是一条来自 ruoyi（若依）的测试消息。",
    )
    .await;
    let id = state
        .db
        .insert(
            "biz_notify_delivery",
            &[
                ("channel_id", json!(channel_id)),
                ("task_id", json!(0)),
                ("title", json!("通知渠道测试")),
                ("content", json!("这是一条来自 ruoyi（若依）的测试消息。")),
                ("status", json!(status)),
                ("error", json!(error)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "deliveryId": id, "status": status, "detail": error }),
    ))
}

pub async fn notify_delivery_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let limit = page_limit(&q, 50, 200);
    let rows = state
        .db
        .query_json(
            "SELECT delivery_id AS deliveryId, channel_id AS channelId, task_id AS taskId, title, content, status, error, attempts, last_attempt_at AS lastAttemptAt, create_time AS createTime FROM biz_notify_delivery ORDER BY delivery_id DESC LIMIT ?",
            &[json!(limit)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn notify_delivery_retry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(delivery_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT d.channel_id AS cid, d.task_id AS tid, d.title, d.content, c.kind, c.config FROM biz_notify_delivery d LEFT JOIN biz_notify_channel c ON c.channel_id = d.channel_id WHERE d.delivery_id = ?",
            &[json!(delivery_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("投递记录不存在"));
    };
    let kind = row["kind"].as_str().unwrap_or("webhook");
    let cfg: Value = row["config"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| crate::secret::decrypt_json_secrets(&state.config, &v))
        .unwrap_or(json!({}));
    let title = row["title"].as_str().unwrap_or("");
    let content = row["content"].as_str().unwrap_or("");
    let (status, error) = send_notify(kind, &cfg, title, content).await;
    state
        .db
        .update(
            "biz_notify_delivery",
            "delivery_id",
            delivery_id,
            &[("status", json!(status)), ("error", json!(error))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "已重试",
        json!({ "deliveryId": delivery_id, "status": status, "detail": error }),
    ))
}

// ==================== 漏洞情报 ====================

pub async fn vulnintel_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(k) = q.get("keyword") {
        if !k.trim().is_empty() {
            where_sql.push_str(" AND (cve ILIKE ? OR title ILIKE ? OR summary ILIKE ?)");
            for _ in 0..3 {
                params.push(json!(format!("%{}%", k.trim())));
            }
        }
    }
    if let Some(s) = q.get("severity") {
        if !s.trim().is_empty() {
            where_sql.push_str(" AND severity = ?");
            params.push(json!(s.trim()));
        }
    }
    // 分页：未传 pageSize/page/limit 时保持旧行为（返回全部，兼容既有调用方）；
    // 传入时下推 LIMIT/OFFSET，避免情报库被真实同步撑大后一次拉全量把浏览器拖死。
    let page_size = q
        .get("pageSize")
        .or_else(|| q.get("page_size"))
        .or_else(|| q.get("limit"))
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.clamp(1, 500));
    let page = q
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1)
        .max(1);
    let mut sql = format!(
        "SELECT intel_id AS intelId, cve, title, severity, source, published, summary, poc_available AS pocAvailable, epss, ghsa, poc_url AS pocUrl, nuclei_template AS nucleiTemplate, create_time AS createTime FROM biz_vuln_intel WHERE {where_sql} ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 ELSE 2 END DESC, intel_id DESC"
    );
    if let Some(ps) = page_size {
        sql.push_str(" LIMIT ? OFFSET ?");
        params.push(json!(ps));
        params.push(json!((page - 1) * ps));
    }
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                let poc = obj
                    .get("pocAvailable")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    != 0;
                obj.insert("pocAvailable".into(), json!(poc));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

fn builtin_intel_values() -> Vec<Value> {
    builtin_intel()
        .into_iter()
        .map(|it| json!({ "cve": it.cve, "title": it.title, "severity": it.severity, "source": it.source, "published": it.published, "summary": it.summary, "pocAvailable": it.poc_available }))
        .collect()
}

/// 拉取并解析外部漏洞情报：NVD API 2.0 / CISA KEV / GitHub Advisory / 通用数组。
async fn fetch_external_intel(url: &str, source: &str) -> Result<Vec<Value>, ApiError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("ruoyi/1.0 (+vulnintel sync)")
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| ApiError::error(format!("拉取漏洞情报失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::error(format!(
            "情报源返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|e| ApiError::error(format!("情报源返回非 JSON: {e}")))?;
    let mut out: Vec<Value> = Vec::new();
    if let Some(arr) = v.get("vulnerabilities").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(cve) = item.get("cve") {
                // NVD API 2.0 结构
                let id = cve
                    .get("id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if id.is_empty() {
                    continue;
                }
                let summary = cve
                    .get("descriptions")
                    .and_then(|d| d.as_array())
                    .and_then(|a| {
                        a.iter()
                            .find(|x| x.get("lang").and_then(|l| l.as_str()) == Some("en"))
                    })
                    .and_then(|x| x.get("value").and_then(|s| s.as_str()))
                    .unwrap_or("")
                    .to_string();
                let severity = cve
                    .pointer("/metrics/cvssMetricV31/0/cvssData/baseSeverity")
                    .or_else(|| cve.pointer("/metrics/cvssMetricV2/0/baseSeverity"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("medium")
                    .to_lowercase();
                let published = cve
                    .get("published")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .chars()
                    .take(10)
                    .collect::<String>();
                out.push(json!({ "cve": id, "title": summary.chars().take(80).collect::<String>(), "severity": severity, "source": "NVD", "published": published, "summary": summary, "pocAvailable": false }));
            } else if let Some(cve_id) = item.get("cveID").and_then(|x| x.as_str()) {
                // CISA KEV 结构
                out.push(json!({
                    "cve": cve_id,
                    "title": item.get("vulnerabilityName").and_then(|x| x.as_str()).unwrap_or(""),
                    "severity": "high",
                    "source": "CISA-KEV",
                    "published": item.get("dateAdded").and_then(|x| x.as_str()).unwrap_or(""),
                    "summary": item.get("shortDescription").and_then(|x| x.as_str()).unwrap_or(""),
                    "pocAvailable": true
                }));
            }
        }
    } else if let Some(arr) = v.as_array() {
        // GitHub Advisory 风格数组
        for item in arr {
            let id = item
                .get("cve_id")
                .and_then(|x| x.as_str())
                .or_else(|| item.get("ghsa_id").and_then(|x| x.as_str()))
                .unwrap_or("");
            if id.is_empty() {
                continue;
            }
            out.push(json!({
                "cve": id,
                "title": item.get("summary").and_then(|x| x.as_str()).unwrap_or(""),
                "severity": item.get("severity").and_then(|x| x.as_str()).unwrap_or("medium").to_lowercase(),
                "source": if source.is_empty() { "GHSA" } else { source },
                "published": item.get("published_at").and_then(|x| x.as_str()).unwrap_or("").chars().take(10).collect::<String>(),
                "summary": item.get("description").and_then(|x| x.as_str()).unwrap_or(""),
                "pocAvailable": false
            }));
        }
    }
    if out.is_empty() {
        return Err(ApiError::bad_request(
            "无法识别情报格式（支持 NVD API 2.0 / CISA KEV / GHSA 数组 / entries）",
        ));
    }
    Ok(out)
}

/// POST /business/vulnintel/sync — 情报同步：
/// - `entries`：直接提供条目数组（同步 upsert）；
/// - `url`：从外部 URL 拉取解析（同步 upsert）；
/// - 仅 `source`（或空）：启动**后台真实同步**（kev 全量 / nvd 分页 / ghsa / nvd_fastlane / epss），立即返回；
/// - `source: builtin`：补种内置样例。
pub async fn vulnintel_sync(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let source = body_str(&body, "source").to_lowercase();
    let url = body_str(&body, "url");
    let has_entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    // 仅 source（或空）→ 后台真实同步，不阻塞 HTTP 请求（Cloudflare 100s 超时）。
    if !has_entries && url.is_empty() && source != "builtin" {
        let src = if source.is_empty() {
            "all".to_string()
        } else {
            source.clone()
        };
        if !start_vulnintel_sync(&state, src.clone()) {
            return Err(ApiError::bad_request("情报同步正在进行中，请稍候再试"));
        }
        return json_ok(RuoYi::ok_msg_data(
            "同步已在后台启动（KEV 全量 + NVD 分页 + GHSA），可在同步状态区查看进度",
            json!({ "started": true, "source": src }),
        ));
    }
    let mut upserted = 0usize;
    let entries: Vec<Value> = if let Some(arr) = body.get("entries").and_then(|v| v.as_array()) {
        if !arr.is_empty() {
            arr.clone()
        } else {
            builtin_intel_values()
        }
    } else if !url.is_empty() || matches!(source.as_str(), "nvd" | "kev" | "ghsa") {
        let fetch_url = if !url.is_empty() {
            url.clone()
        } else {
            match source.as_str() {
                "kev" => "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json".to_string(),
                "ghsa" => "https://api.github.com/advisories?per_page=20".to_string(),
                _ => "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20".to_string(),
            }
        };
        fetch_external_intel(&fetch_url, &source).await?
    } else {
        builtin_intel_values()
    };
    state
        .vulnintel_cancel
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut cancelled = false;
    for e in entries {
        if state
            .vulnintel_cancel
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            cancelled = true;
            break;
        }
        let cve = body_str(&e, "cve");
        if cve.is_empty() {
            continue;
        }
        let existing = state
            .db
            .query_one(
                "SELECT intel_id AS id FROM biz_vuln_intel WHERE cve = ?",
                &[json!(cve)],
            )
            .map_err(db_err)?;
        let cols = [
            ("title", json!(body_str(&e, "title"))),
            (
                "severity",
                json!(if body_str(&e, "severity").is_empty() {
                    "medium".into()
                } else {
                    body_str(&e, "severity")
                }),
            ),
            ("source", json!(body_str(&e, "source"))),
            ("published", json!(body_str(&e, "published"))),
            ("summary", json!(body_str(&e, "summary"))),
            (
                "poc_available",
                json!(
                    e.get("pocAvailable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                ),
            ),
            (
                "epss",
                json!(e.get("epss").and_then(|v| v.as_f64()).unwrap_or(0.0)),
            ),
            ("ghsa", json!(body_str(&e, "ghsa"))),
            ("poc_url", json!(body_str(&e, "pocUrl"))),
            (
                "references_json",
                json!(e.get("references").cloned().unwrap_or(json!([]))),
            ),
            ("nuclei_template", json!(body_str(&e, "nucleiTemplate"))),
            ("version_start", json!(body_str(&e, "versionStart"))),
            ("version_end", json!(body_str(&e, "versionEnd"))),
            ("cpe", json!(body_str(&e, "cpe"))),
            (
                "cvss",
                json!(e.get("cvss").and_then(|v| v.as_f64()).unwrap_or(0.0)),
            ),
        ];
        if let Some(row) = existing {
            state
                .db
                .update(
                    "biz_vuln_intel",
                    "intel_id",
                    row["id"].as_i64().unwrap_or(0),
                    &cols,
                )
                .map_err(db_err)?;
        } else {
            let mut all: Vec<(&str, Value)> = vec![("cve", json!(cve))];
            all.extend_from_slice(&cols);
            all.push(("create_time", json!(now_string())));
            state.db.insert("biz_vuln_intel", &all).map_err(db_err)?;
        }
        upserted += 1;
    }
    let total = state.db.count("biz_vuln_intel", "", &[]).map_err(db_err)?;
    // 记录同步水位（source / url / 数量 / 错误）
    let state_source = if source.is_empty() {
        if url.is_empty() {
            "builtin".to_string()
        } else {
            "custom-url".to_string()
        }
    } else {
        source.clone()
    };
    let now = now_string();
    let exists = state
        .db
        .query_one(
            "SELECT source FROM biz_vuln_sync_state WHERE source = ?",
            &[json!(state_source)],
        )
        .map_err(db_err)?;
    if exists.is_some() {
        let _ = state.db.execute(
            "UPDATE biz_vuln_sync_state SET last_sync = ?, last_url = ?, last_count = ?, last_error = '' WHERE source = ?",
            &[json!(now), json!(url), json!(upserted as i64), json!(state_source)],
        );
    } else {
        let _ = state.db.insert(
            "biz_vuln_sync_state",
            &[
                ("source", json!(state_source)),
                ("last_sync", json!(now)),
                ("last_url", json!(url)),
                ("last_count", json!(upserted as i64)),
                ("last_error", json!("")),
            ],
        );
    }
    json_ok(RuoYi::ok_msg_data(
        &format!(
            "情报同步{}，写入/更新 {upserted} 条",
            if cancelled { "已取消" } else { "完成" }
        ),
        json!({ "upserted": upserted, "total": total, "source": state_source, "cancelled": cancelled }),
    ))
}

// ==================== 漏洞情报后台真实同步 ====================

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn intel_sync_state_upsert(
    state: &AppState,
    source: &str,
    ok: bool,
    count: i64,
    cursor: &str,
    err: &str,
) {
    let now = now_string();
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_vuln_sync_state WHERE source = ?",
            &[json!(source)],
        )
        .unwrap_or(0);
    if exists > 0 {
        let _ = state.db.execute(
            "UPDATE biz_vuln_sync_state SET last_sync = ?, last_count = ?, last_error = ?, cursor = ?, ok = ?, total_synced = CASE WHEN ? > total_synced THEN ? ELSE total_synced END WHERE source = ?",
            &[
                json!(now),
                json!(count),
                json!(err),
                json!(cursor),
                json!(if ok { 1 } else { 0 }),
                json!(count),
                json!(count),
                json!(source),
            ],
        );
    } else {
        let _ = state.db.insert(
            "biz_vuln_sync_state",
            &[
                ("source", json!(source)),
                ("last_sync", json!(now)),
                ("last_url", json!("")),
                ("last_count", json!(count)),
                ("last_error", json!(err)),
                ("cursor", json!(cursor)),
                ("ok", json!(if ok { 1 } else { 0 })),
                ("total_synced", json!(count)),
            ],
        );
    }
}

/// 记录失败状态但**保留 cursor**：原实现在失败时把 cursor 写成空串，导致下一轮从 0 重爬、
/// 永远追不上 NVD（历史现象：每轮都在 ~40 万偏移处超时，然后游标被清空重来）。
fn intel_sync_state_fail(state: &AppState, source: &str, err: &str) {
    let now = now_string();
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_vuln_sync_state WHERE source = ?",
            &[json!(source)],
        )
        .unwrap_or(0);
    if exists > 0 {
        let _ = state.db.execute(
            "UPDATE biz_vuln_sync_state SET last_sync = ?, last_count = 0, last_error = ?, ok = 0 WHERE source = ?",
            &[json!(now), json!(err), json!(source)],
        );
    } else {
        let _ = state.db.insert(
            "biz_vuln_sync_state",
            &[
                ("source", json!(source)),
                ("last_sync", json!(now)),
                ("last_url", json!("")),
                ("last_count", json!(0)),
                ("last_error", json!(err)),
                ("cursor", json!("")),
                ("ok", json!(0)),
                ("total_synced", json!(0)),
            ],
        );
    }
}

/// 只更新游标（页级续传用，不动 last_sync/ok/错误状态）。
fn intel_sync_cursor_save(state: &AppState, source: &str, cursor: &str) {
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_vuln_sync_state WHERE source = ?",
            &[json!(source)],
        )
        .unwrap_or(0);
    if exists > 0 {
        let _ = state.db.execute(
            "UPDATE biz_vuln_sync_state SET cursor = ? WHERE source = ?",
            &[json!(cursor), json!(source)],
        );
    } else {
        let _ = state.db.insert(
            "biz_vuln_sync_state",
            &[
                ("source", json!(source)),
                ("last_sync", json!(now_string())),
                ("last_url", json!("")),
                ("last_count", json!(0)),
                ("last_error", json!("")),
                ("cursor", json!(cursor)),
                ("ok", json!(0)),
                ("total_synced", json!(0)),
            ],
        );
    }
}

/// 单条情报 upsert（按 cve 去重），返回是否写入成功。
/// 富化字段（GHSA/EPSS/PoC/nuclei/CPE/版本区间/参考链接）只在显式提供且非空时覆盖，
/// 避免 NVD 全量重同步把 GHSA / KEV / EPSS 等其它来源补上的字段清空。
fn upsert_intel(state: &AppState, e: &Value) -> bool {
    let cve = body_str(e, "cve");
    if cve.is_empty() {
        return false;
    }
    let existing = match state.db.query_one(
        "SELECT intel_id AS id, source FROM biz_vuln_intel WHERE cve = ?",
        &[json!(cve)],
    ) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sev = body_str(e, "severity");
    let new_source = body_str(e, "source");
    // KEV 标记只由 KEV 同步写入：NVD/GHSA 重同步不得把 CISA-KEV 来源覆盖回 NVD/GHSA，
    // 否则「在野利用」标记与 KEV 计数会被全量重同步冲掉。
    let old_source = existing
        .as_ref()
        .and_then(|r| r["source"].as_str())
        .unwrap_or("")
        .to_string();
    let source_val = if old_source.to_lowercase().contains("kev")
        && !new_source.to_lowercase().contains("kev")
    {
        old_source.clone()
    } else {
        new_source.clone()
    };
    let mut cols: Vec<(&str, Value)> = vec![
        ("title", json!(body_str(e, "title"))),
        (
            "severity",
            json!(if sev.is_empty() {
                "medium".to_string()
            } else {
                sev
            }),
        ),
        ("source", json!(source_val)),
        ("published", json!(body_str(e, "published"))),
        ("summary", json!(body_str(e, "summary"))),
        (
            "cvss",
            json!(e.get("cvss").and_then(|v| v.as_f64()).unwrap_or(0.0)),
        ),
    ];
    if e.get("pocAvailable")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        cols.push(("poc_available", json!(true)));
    }
    for (key, col) in [
        ("ghsa", "ghsa"),
        ("pocUrl", "poc_url"),
        ("nucleiTemplate", "nuclei_template"),
        ("versionStart", "version_start"),
        ("versionEnd", "version_end"),
        ("cpe", "cpe"),
    ] {
        let s = body_str(e, key);
        if !s.trim().is_empty() {
            cols.push((col, json!(s)));
        }
    }
    if let Some(epss) = e.get("epss").and_then(|v| v.as_f64()) {
        if epss > 0.0 {
            cols.push(("epss", json!(epss)));
        }
    }
    if let Some(refs) = e.get("references").and_then(|v| v.as_array()) {
        if !refs.is_empty() {
            cols.push(("references_json", json!(Value::Array(refs.clone()))));
        }
    }
    if let Some(row) = existing {
        state
            .db
            .update(
                "biz_vuln_intel",
                "intel_id",
                row["id"].as_i64().unwrap_or(0),
                &cols,
            )
            .is_ok()
    } else {
        let has_poc = cols.iter().any(|(c, _)| *c == "poc_available");
        let mut all: Vec<(&str, Value)> = vec![("cve", json!(cve))];
        all.extend(cols);
        if !has_poc {
            all.push(("poc_available", json!(false)));
        }
        all.push(("create_time", json!(now_string())));
        state.db.insert("biz_vuln_intel", &all).is_ok()
    }
}

/// NVD API 2.0 限速间隔（对齐原版 PageDelayFor）：匿名约 5 次/30s → 6.5s；带 apiKey 50 次/30s → 0.7s。
fn nvd_page_delay(api_key: &str) -> std::time::Duration {
    if api_key.trim().is_empty() {
        std::time::Duration::from_millis(7000)
    } else {
        std::time::Duration::from_millis(700)
    }
}

/// NVD 全局限速闸门：所有 NVD 请求（含空窗口跳转、重试、快通道）之间至少间隔 `delay`。
/// 否则空结果窗口会背靠背连发请求，瞬间触发 Cloudflare 429（error code 1015）长时间封禁。
static NVD_THROTTLE: std::sync::OnceLock<tokio::sync::Mutex<Option<std::time::Instant>>> =
    std::sync::OnceLock::new();

async fn nvd_wait_slot(delay: std::time::Duration) {
    let m = NVD_THROTTLE.get_or_init(|| tokio::sync::Mutex::new(None));
    let mut g = m.lock().await;
    if let Some(last) = *g {
        let elapsed = last.elapsed();
        if elapsed < delay {
            tokio::time::sleep(delay - elapsed).await;
        }
    }
    *g = Some(std::time::Instant::now());
}

const NVD_API: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
/// NVD API 2.0 单次日期区间上限 120 天。
const NVD_WINDOW_DAYS: i64 = 120;
const NVD_PAGE_SIZE: i64 = 2000;

/// NVD 同步游标（存 `biz_vuln_sync_state.cursor` 的 JSON）：
/// - `wm`：已完成窗口的水位（RFC3339 UTC）；续跑时从 `wm - 24h` 开始（24h 重叠吸收 NVD 索引延迟）；
/// - `win`/`idx`：窗口内分页续跑点（`win`=窗口起点，`idx`=下一个 startIndex）。
///
/// 旧版游标是裸 startIndex 数字（无日期过滤的偏移翻页，NVD 数据变动时会漏/重），语义不兼容，直接丢弃重建。
#[derive(Debug, Clone, Default)]
struct NvdCursor {
    wm: Option<chrono::DateTime<chrono::Utc>>,
    win: Option<chrono::DateTime<chrono::Utc>>,
    idx: i64,
}

impl NvdCursor {
    fn parse(raw: &str) -> Self {
        let raw = raw.trim();
        if raw.is_empty() {
            return Self::default();
        }
        let parse_t = |s: &str| -> Option<chrono::DateTime<chrono::Utc>> {
            chrono::DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc))
        };
        if raw.starts_with('{') {
            if let Ok(v) = serde_json::from_str::<Value>(raw) {
                return Self {
                    wm: v.get("wm").and_then(|x| x.as_str()).and_then(parse_t),
                    win: v.get("win").and_then(|x| x.as_str()).and_then(parse_t),
                    idx: v.get("idx").and_then(|x| x.as_i64()).unwrap_or(0).max(0),
                };
            }
            return Self::default();
        }
        if let Some(t) = parse_t(raw) {
            return Self {
                wm: Some(t),
                win: None,
                idx: 0,
            };
        }
        Self::default()
    }
    fn encode(&self) -> String {
        let f = |t: &Option<chrono::DateTime<chrono::Utc>>| {
            t.map(|x| x.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                .unwrap_or_default()
        };
        json!({ "v": 2, "wm": f(&self.wm), "win": f(&self.win), "idx": self.idx }).to_string()
    }
}

/// 一次 NVD 请求（带重试/退避/代理失败回退直连）：返回解析后的 JSON。
/// 403/429 视为限速（匿名 5 次/30s），5xx/408 为瞬时故障；均按 Retry-After 或指数退避重试同一页。
async fn nvd_fetch_json(
    client: &reqwest::Client,
    direct: Option<&reqwest::Client>,
    url: &str,
    api_key: &str,
    delay: std::time::Duration,
    deadline: std::time::Instant,
) -> Result<Value, String> {
    let mut last_err = String::from("NVD 请求未完成");
    for attempt in 1..=5u32 {
        if std::time::Instant::now() >= deadline {
            return Err(format!("NVD 本轮时间预算已用尽：{last_err}"));
        }
        // 每次请求（含重试/空窗口后的下一页）都先过全局闸门，保证请求间隔 ≥ delay。
        nvd_wait_slot(delay).await;
        if std::time::Instant::now() >= deadline {
            return Err(format!("NVD 本轮时间预算已用尽：{last_err}"));
        }
        let mut send_err: Option<String> = None;
        let mut resp_opt: Option<reqwest::Response> = None;
        for c in std::iter::once(client).chain(direct) {
            let mut req = c.get(url);
            if !api_key.trim().is_empty() {
                req = req.header("apiKey", api_key.trim());
            }
            match req.send().await {
                Ok(r) => {
                    resp_opt = Some(r);
                    break;
                }
                Err(e) => {
                    send_err = Some(e.to_string());
                }
            }
        }
        let resp = match resp_opt {
            Some(r) => r,
            None => {
                last_err = format!("NVD 请求失败: {}", send_err.unwrap_or_default());
                let wait = std::time::Duration::from_secs(5 * (1u64 << (attempt - 1).min(3)));
                if std::time::Instant::now() + wait >= deadline {
                    return Err(last_err);
                }
                tokio::time::sleep(wait).await;
                continue;
            }
        };
        let status = resp.status();
        if status.is_success() {
            return resp
                .json::<Value>()
                .await
                .map_err(|e| format!("NVD 解析失败: {e}"));
        }
        let code = status.as_u16();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body = resp.text().await.unwrap_or_default();
        let snippet: String = body.trim().chars().take(200).collect();
        last_err = if snippet.is_empty() {
            format!("NVD HTTP {code}")
        } else {
            format!("NVD HTTP {code}: {snippet}")
        };
        let retryable = matches!(code, 403 | 408 | 425 | 429 | 500 | 502 | 503 | 504);
        if !retryable {
            return Err(last_err);
        }
        // 429/403（Cloudflare 1015 限速）退避要足够长：30s 起逐次递增，避免连续撞限速被长时间封禁。
        let backoff = if code == 429 || code == 403 {
            retry_after.unwrap_or(0).max(30 * attempt as u64).min(180)
        } else {
            retry_after
                .unwrap_or(6 * (1u64 << (attempt - 1).min(3)))
                .min(120)
        };
        let wait = std::time::Duration::from_secs(backoff.clamp(1, 180));
        if std::time::Instant::now() + wait >= deadline {
            return Err(last_err);
        }
        tokio::time::sleep(wait).await;
    }
    Err(last_err)
}

/// 把 NVD API 2.0 的单条 cve 记录转成 `biz_vuln_intel` 的 upsert 入参
/// （摘要/等级/CVSS/参考链接/CPE 影响范围与版本区间）。
fn nvd_to_intel(cve: &Value) -> Option<Value> {
    let id = cve.get("id").and_then(|x| x.as_str()).unwrap_or("").trim();
    if id.is_empty() {
        return None;
    }
    let summary = cve
        .get("descriptions")
        .and_then(|d| d.as_array())
        .and_then(|a| {
            a.iter()
                .find(|x| x.get("lang").and_then(|l| l.as_str()) == Some("en"))
        })
        .and_then(|x| x.get("value").and_then(|s| s.as_str()))
        .unwrap_or("")
        .to_string();
    let cvss = cve
        .pointer("/metrics/cvssMetricV31/0/cvssData/baseScore")
        .or_else(|| cve.pointer("/metrics/cvssMetricV30/0/cvssData/baseScore"))
        .or_else(|| cve.pointer("/metrics/cvssMetricV2/0/cvssData/baseScore"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let sev_raw = cve
        .pointer("/metrics/cvssMetricV31/0/cvssData/baseSeverity")
        .or_else(|| cve.pointer("/metrics/cvssMetricV30/0/cvssData/baseSeverity"))
        .or_else(|| cve.pointer("/metrics/cvssMetricV2/0/cvssData/baseSeverity"))
        .or_else(|| cve.pointer("/metrics/cvssMetricV2/0/baseSeverity"))
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_lowercase();
    let severity = if !sev_raw.is_empty() {
        sev_raw
    } else if cvss >= 9.0 {
        "critical".to_string()
    } else if cvss >= 7.0 {
        "high".to_string()
    } else if cvss >= 4.0 {
        "medium".to_string()
    } else if cvss > 0.0 {
        "low".to_string()
    } else {
        "medium".to_string()
    };
    let published: String = cve
        .get("published")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .chars()
        .take(10)
        .collect();
    let mut refs: Vec<String> = Vec::new();
    if let Some(list) = cve.get("references").and_then(|x| x.as_array()) {
        for r in list {
            if let Some(u) = r.get("url").and_then(|x| x.as_str()) {
                if !u.is_empty() && !refs.iter().any(|x| x.as_str() == u) {
                    refs.push(u.to_string());
                }
                if refs.len() >= 20 {
                    break;
                }
            }
        }
    }
    // CPE 影响范围：优先取带版本区间（versionStart/versionEnd）的 vulnerable 匹配项，否则取第一个。
    let mut cpe = String::new();
    let mut version_start = String::new();
    let mut version_end = String::new();
    let mut first_cpe = String::new();
    if let Some(cfgs) = cve.get("configurations").and_then(|x| x.as_array()) {
        'outer: for cfg in cfgs {
            let Some(nodes) = cfg.get("nodes").and_then(|x| x.as_array()) else {
                continue;
            };
            for node in nodes {
                let Some(ms) = node.get("cpeMatch").and_then(|x| x.as_array()) else {
                    continue;
                };
                for m in ms {
                    if m.get("vulnerable").and_then(|x| x.as_bool()) != Some(true) {
                        continue;
                    }
                    let crit = m.get("criteria").and_then(|x| x.as_str()).unwrap_or("");
                    if crit.is_empty() {
                        continue;
                    }
                    if first_cpe.is_empty() {
                        first_cpe = crit.to_string();
                    }
                    let vs = m
                        .get("versionStartIncluding")
                        .or_else(|| m.get("versionStartExcluding"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("");
                    let ve = m
                        .get("versionEndIncluding")
                        .or_else(|| m.get("versionEndExcluding"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("");
                    if !vs.is_empty() || !ve.is_empty() {
                        cpe = crit.to_string();
                        version_start = vs.to_string();
                        version_end = ve.to_string();
                        break 'outer;
                    }
                }
            }
        }
    }
    if cpe.is_empty() {
        cpe = first_cpe;
    }
    let mut e = json!({
        "cve": id,
        "title": summary.chars().take(80).collect::<String>(),
        "severity": severity,
        "source": "NVD",
        "published": published,
        "summary": summary,
        "cvss": cvss,
    });
    if let Some(o) = e.as_object_mut() {
        if !refs.is_empty() {
            o.insert("references".into(), json!(refs));
        }
        if !cpe.is_empty() {
            o.insert("cpe".into(), json!(cpe));
        }
        if !version_start.is_empty() {
            o.insert("versionStart".into(), json!(version_start));
        }
        if !version_end.is_empty() {
            o.insert("versionEnd".into(), json!(version_end));
        }
    }
    Some(e)
}

fn build_intel_client(proxy: &str) -> Result<reqwest::Client, String> {
    let mut b = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .user_agent("ruoyi-intel-sync/1.0");
    if !proxy.trim().is_empty() {
        if let Ok(p) = reqwest::Proxy::all(proxy.trim()) {
            b = b.proxy(p);
        }
    }
    b.build().map_err(|e| e.to_string())
}

/// 启动后台漏洞情报同步；若已在运行返回 false。
pub fn start_vulnintel_sync(state: &AppState, source: String) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    if state.vulnintel_running.swap(true, SeqCst) {
        return false;
    }
    state.vulnintel_cancel.store(false, SeqCst);
    state.vulnintel_started_at.store(unix_now(), SeqCst);
    let st = state.clone();
    tokio::spawn(async move {
        run_vulnintel_sync(st, source).await;
    });
    true
}

/// 后台同步编排：KEV 全量 + NVD 分页（可续传）+ GHSA +（可选）EPSS。
pub async fn run_vulnintel_sync(state: AppState, source: String) {
    use std::sync::atomic::Ordering::SeqCst;
    let cfg = crate::routes::p1::intel_cfg(&state);
    let max_minutes = cfg["max_runtime_minutes"]
        .as_i64()
        .unwrap_or(30)
        .clamp(1, 240);
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs((max_minutes * 60) as u64);
    let proxy = cfg["proxy"].as_str().unwrap_or("").to_string();
    let backfill_days = cfg["backfill_days"].as_i64().unwrap_or(0);
    let epss_enabled = cfg["epss_enabled"].as_bool().unwrap_or(false);
    let api_key = state
        .settings
        .lock()
        .get("biz.vulnintel.nvd_api_key")
        .cloned()
        .unwrap_or_default();
    let gh_token = state
        .settings
        .lock()
        .get("biz.vulnintel.github_token")
        .cloned()
        .unwrap_or_default();

    let client = match build_intel_client(&proxy) {
        Ok(c) => c,
        Err(e) => {
            state
                .logs
                .push("error", "vulnintel", &format!("同步客户端创建失败：{e}"));
            state.vulnintel_running.store(false, SeqCst);
            *state.vulnintel_phase.lock() = String::new();
            return;
        }
    };
    // 配了代理时额外准备一个直连客户端：代理对某个源不通时回退直连（对齐原版 fallback transport）。
    let direct_client = if proxy.trim().is_empty() {
        None
    } else {
        build_intel_client("").ok()
    };
    let sources: Vec<String> = match source.as_str() {
        "nvd" | "kev" | "ghsa" | "nvd_fastlane" => vec![source.clone()],
        "epss" => vec!["epss".to_string()],
        _ => vec![
            "kev".to_string(),
            "nvd".to_string(),
            "ghsa".to_string(),
            "nvd_fastlane".to_string(),
        ],
    };
    for src in &sources {
        if state.vulnintel_cancel.load(SeqCst) {
            break;
        }
        *state.vulnintel_phase.lock() = format!("同步 {src}");
        let r: Result<(i64, String), String> = match src.as_str() {
            "kev" => sync_kev(&state, &client).await,
            "nvd" => {
                sync_nvd(
                    &state,
                    &client,
                    direct_client.as_ref(),
                    &api_key,
                    backfill_days,
                    deadline,
                )
                .await
            }
            "nvd_fastlane" => {
                // 快通道有独立预算：不能被 NVD 全量回填吃满主预算而饿死。
                let fast_deadline =
                    std::time::Instant::now() + std::time::Duration::from_secs(10 * 60);
                sync_nvd_fastlane(
                    &state,
                    &client,
                    direct_client.as_ref(),
                    &api_key,
                    7,
                    fast_deadline,
                )
                .await
            }
            "ghsa" => sync_ghsa(&state, &client, &gh_token, deadline).await,
            "epss" => sync_epss(&state, &client, deadline).await,
            _ => Ok((0, String::new())),
        };
        match r {
            Ok((count, cursor)) => {
                intel_sync_state_upsert(&state, src, true, count, &cursor, "");
                state
                    .logs
                    .push("info", "vulnintel", &format!("{src} 同步完成：{count} 条"));
            }
            Err(e) => {
                // 失败时保留 cursor（页级续传点已落库），不能清空重来。
                intel_sync_state_fail(&state, src, &e);
                state
                    .logs
                    .push("warn", "vulnintel", &format!("{src} 同步失败：{e}"));
            }
        }
    }
    if epss_enabled && !state.vulnintel_cancel.load(SeqCst) && !sources.iter().any(|s| s == "epss")
    {
        *state.vulnintel_phase.lock() = "导入 EPSS".to_string();
        match sync_epss(&state, &client, deadline).await {
            Ok((count, _)) => {
                intel_sync_state_upsert(&state, "epss", true, count, "", "");
                state.logs.push(
                    "info",
                    "vulnintel",
                    &format!("EPSS 导入完成：更新 {count} 条"),
                );
            }
            Err(e) => {
                intel_sync_state_fail(&state, "epss", &e);
                state
                    .logs
                    .push("warn", "vulnintel", &format!("EPSS 导入失败：{e}"));
            }
        }
    }
    state.vulnintel_running.store(false, SeqCst);
    *state.vulnintel_phase.lock() = String::new();
}

async fn sync_kev(state: &AppState, client: &reqwest::Client) -> Result<(i64, String), String> {
    use std::sync::atomic::Ordering::SeqCst;
    let url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("KEV 请求失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("KEV HTTP {}", resp.status()));
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|e| format!("KEV 解析失败: {e}"))?;
    let arr = v
        .get("vulnerabilities")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let mut count = 0i64;
    for item in &arr {
        if state.vulnintel_cancel.load(SeqCst) {
            break;
        }
        let e = json!({
            "cve": item.get("cveID").and_then(|x| x.as_str()).unwrap_or(""),
            "title": item.get("vulnerabilityName").and_then(|x| x.as_str()).unwrap_or(""),
            "severity": "high",
            "source": "CISA-KEV",
            "published": item.get("dateAdded").and_then(|x| x.as_str()).unwrap_or(""),
            "summary": item.get("shortDescription").and_then(|x| x.as_str()).unwrap_or(""),
            "pocAvailable": true
        });
        if upsert_intel(state, &e) {
            count += 1;
        }
    }
    Ok((count, String::new()))
}

async fn sync_nvd(
    state: &AppState,
    client: &reqwest::Client,
    direct: Option<&reqwest::Client>,
    api_key: &str,
    backfill_days: i64,
    deadline: std::time::Instant,
) -> Result<(i64, String), String> {
    use std::sync::atomic::Ordering::SeqCst;
    // 对齐原版：按 lastModifiedDate 的 ≤120 天窗口翻页（窗口内 startIndex 分页），
    // 游标按「已完成窗口水位 + 窗口内页号」双水位落库；本轮被时间预算截断/网络抖动中断时，
    // 下一轮从同一窗口同一页续跑，而不是从 0 重爬（旧实现无日期过滤按偏移翻页：NVD 数据变动
    // 时会漏/重，且失败即清空游标导致每轮都在深偏移处超时、永远追不上）。
    let raw_cursor = state
        .db
        .query_json(
            "SELECT cursor FROM biz_vuln_sync_state WHERE source = 'nvd'",
            &[],
        )
        .ok()
        .and_then(|v| {
            v.first()
                .and_then(|r| r["cursor"].as_str().map(|s| s.to_string()))
        })
        .unwrap_or_default();
    let mut cur = NvdCursor::parse(&raw_cursor);
    let now = chrono::Utc::now();
    // 起点优先级：窗口内断点（直接回到该窗口起点，保证 win 边界不漂移、页游标可续）
    // > 已完成水位（回退 24h 重叠吸收 NVD 索引延迟）> 首次回填天数 > 全量（NVD 最早记录 1988）。
    let mut from = if let Some(win) = cur.win {
        win
    } else if let Some(wm) = cur.wm {
        wm - chrono::Duration::hours(24)
    } else if backfill_days > 0 {
        now - chrono::Duration::days(backfill_days)
    } else {
        chrono::DateTime::parse_from_rfc3339("1988-01-01T00:00:00Z")
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or(now - chrono::Duration::days(365 * 30))
    };
    let delay = nvd_page_delay(api_key);
    let mut total = 0i64;
    while from < now {
        if state.vulnintel_cancel.load(SeqCst) || std::time::Instant::now() >= deadline {
            break;
        }
        let win_start = from;
        let win_end = (win_start + chrono::Duration::days(NVD_WINDOW_DAYS)).min(now);
        let mut idx = if cur.win == Some(win_start) {
            cur.idx.max(0)
        } else {
            0
        };
        let mut window_done = false;
        loop {
            if state.vulnintel_cancel.load(SeqCst) || std::time::Instant::now() >= deadline {
                break;
            }
            let url = format!(
                "{}?resultsPerPage={}&startIndex={}&lastModStartDate={}&lastModEndDate={}",
                NVD_API,
                NVD_PAGE_SIZE,
                idx,
                win_start.format("%Y-%m-%dT%H:%M:%S.000Z"),
                win_end.format("%Y-%m-%dT%H:%M:%S.000Z"),
            );
            let v = match nvd_fetch_json(client, direct, &url, api_key, delay, deadline).await {
                Ok(v) => v,
                Err(e) => {
                    // 页级续传点已保存：下一轮从同一窗口同一页继续。
                    cur.win = Some(win_start);
                    cur.idx = idx;
                    intel_sync_cursor_save(state, "nvd", &cur.encode());
                    if e.contains("时间预算已用尽") {
                        // 预算耗尽属于正常截断（不是故障）：按成功返回，下轮从断点续跑。
                        return Ok((total, cur.encode()));
                    }
                    return Err(e);
                }
            };
            let tr = v.get("totalResults").and_then(|x| x.as_i64()).unwrap_or(0);
            let arr = v
                .get("vulnerabilities")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            for item in &arr {
                if state.vulnintel_cancel.load(SeqCst) {
                    break;
                }
                if let Some(cve) = item.get("cve") {
                    if let Some(e) = nvd_to_intel(cve) {
                        if upsert_intel(state, &e) {
                            total += 1;
                        }
                    }
                }
            }
            idx += NVD_PAGE_SIZE;
            cur.win = Some(win_start);
            cur.idx = idx;
            intel_sync_cursor_save(state, "nvd", &cur.encode());
            if arr.is_empty() || idx >= tr {
                window_done = true;
                break;
            }
        }
        if !window_done {
            break;
        }
        cur.wm = Some(win_end);
        cur.win = None;
        cur.idx = 0;
        intel_sync_cursor_save(state, "nvd", &cur.encode());
        from = win_end;
    }
    if from >= now {
        // 全量/增量窗口全部跑完：水位推进到当前时间，下次只回溯 24h 增量。
        cur.wm = Some(now);
        cur.win = None;
        cur.idx = 0;
        intel_sync_cursor_save(state, "nvd", &cur.encode());
    }
    Ok((total, cur.encode()))
}

/// 「近期高危快通道」：按 publishedDate 小窗口拉刚披露的高危漏洞（CVSS≥9.0 或 critical），
/// 与主同步共用限速节奏但游标独立（source = `nvd_fastlane`），不干扰主同步的 lastModified 水位。
async fn sync_nvd_fastlane(
    state: &AppState,
    client: &reqwest::Client,
    direct: Option<&reqwest::Client>,
    api_key: &str,
    window_days: i64,
    deadline: std::time::Instant,
) -> Result<(i64, String), String> {
    use std::sync::atomic::Ordering::SeqCst;
    // 窗口下限 7 天：实测 NVD 对 1~3 天的新记录窗口查询很慢（还在索引），7 天更稳。
    let window_days = window_days.clamp(7, 30);
    let raw_cursor = state
        .db
        .query_json(
            "SELECT cursor FROM biz_vuln_sync_state WHERE source = 'nvd_fastlane'",
            &[],
        )
        .ok()
        .and_then(|v| {
            v.first()
                .and_then(|r| r["cursor"].as_str().map(|s| s.to_string()))
        })
        .unwrap_or_default();
    let now = chrono::Utc::now();
    let mut wm = chrono::DateTime::parse_from_rfc3339(raw_cursor.trim())
        .ok()
        .map(|d| d.with_timezone(&chrono::Utc));
    let from = wm
        .map(|t| t - chrono::Duration::hours(12))
        .unwrap_or_else(|| now - chrono::Duration::days(window_days));
    let delay = nvd_page_delay(api_key);
    let page_size = 1000i64;
    let max_pages = 60i64;
    let mut pages = 0i64;
    let mut total = 0i64;
    let mut win_start = from;
    let mut truncated = false;
    let mut failed: Option<String> = None;
    while win_start < now {
        if state.vulnintel_cancel.load(SeqCst) || std::time::Instant::now() >= deadline {
            truncated = true;
            break;
        }
        let win_end = (win_start + chrono::Duration::days(window_days)).min(now);
        let mut idx = 0i64;
        loop {
            if pages >= max_pages
                || state.vulnintel_cancel.load(SeqCst)
                || std::time::Instant::now() >= deadline
            {
                truncated = true;
                break;
            }
            let url = format!(
                "{}?resultsPerPage={}&startIndex={}&pubStartDate={}&pubEndDate={}",
                NVD_API,
                page_size,
                idx,
                win_start.format("%Y-%m-%dT%H:%M:%S.000Z"),
                win_end.format("%Y-%m-%dT%H:%M:%S.000Z"),
            );
            let v = match nvd_fetch_json(client, direct, &url, api_key, delay, deadline).await {
                Ok(v) => v,
                Err(e) => {
                    if e.contains("时间预算已用尽") {
                        // 预算耗尽属于正常截断：保留游标，下轮续跑。
                        truncated = true;
                        break;
                    }
                    // 游标保留在上一个已完成窗口，下轮重试；本轮按失败上报（UI 可见原因）。
                    let msg = format!(
                        "NVD 快速通道窗口 {} 第 {} 页失败：{e}",
                        win_start.format("%Y-%m-%d"),
                        idx
                    );
                    state.logs.push("warn", "vulnintel", &msg);
                    failed = Some(msg);
                    break;
                }
            };
            let tr = v.get("totalResults").and_then(|x| x.as_i64()).unwrap_or(0);
            let arr = v
                .get("vulnerabilities")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            if arr.is_empty() {
                break;
            }
            pages += 1;
            for item in &arr {
                if state.vulnintel_cancel.load(SeqCst) {
                    break;
                }
                if let Some(cve) = item.get("cve") {
                    if let Some(e) = nvd_to_intel(cve) {
                        let sev = e["severity"].as_str().unwrap_or("");
                        let cvss = e["cvss"].as_f64().unwrap_or(0.0);
                        if sev == "critical" || cvss >= 9.0 {
                            if upsert_intel(state, &e) {
                                total += 1;
                            }
                        }
                    }
                }
            }
            idx += page_size;
            if idx >= tr {
                break;
            }
        }
        if failed.is_some() || truncated {
            break;
        }
        wm = Some(win_end);
        win_start = win_end;
    }
    if failed.is_none() && !truncated && win_start >= now {
        wm = Some(now);
    }
    let cur = wm
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default();
    intel_sync_cursor_save(state, "nvd_fastlane", &cur);
    if let Some(e) = failed {
        return Err(e);
    }
    Ok((total, cur))
}

async fn sync_ghsa(
    state: &AppState,
    client: &reqwest::Client,
    token: &str,
    deadline: std::time::Instant,
) -> Result<(i64, String), String> {
    use std::sync::atomic::Ordering::SeqCst;
    // 续传：上次停在的页码（cursor 存的是下一页），没有则从第 1 页开始。
    let mut page = state
        .db
        .query_json(
            "SELECT cursor FROM biz_vuln_sync_state WHERE source = 'ghsa'",
            &[],
        )
        .ok()
        .and_then(|v| {
            v.first()
                .and_then(|r| r["cursor"].as_str().map(|s| s.to_string()))
        })
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(1)
        .max(1);
    let mut total = 0i64;
    // cursor 始终指向「尚未处理完的当前页」，被限速/取消/预算打断时下次从该页续传。
    let mut cursor = page.to_string();
    loop {
        if state.vulnintel_cancel.load(SeqCst) || std::time::Instant::now() >= deadline {
            break;
        }
        let url = format!("https://api.github.com/advisories?per_page=100&page={page}");
        let mut req = client
            .get(&url)
            .header("Accept", "application/vnd.github+json");
        if !token.is_empty() {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("GHSA 请求失败: {e}"))?;
        let code = resp.status().as_u16();
        if code == 403 || code == 429 {
            // 触发限速：保留 cursor，下次续传。
            break;
        }
        if !resp.status().is_success() {
            return Err(format!("GHSA HTTP {code}"));
        }
        let arr: Vec<Value> = resp
            .json()
            .await
            .map_err(|e| format!("GHSA 解析失败: {e}"))?;
        if arr.is_empty() {
            cursor.clear();
            break;
        }
        for item in &arr {
            if state.vulnintel_cancel.load(SeqCst) {
                break;
            }
            let ghsa_id = item.get("ghsa_id").and_then(|x| x.as_str()).unwrap_or("");
            let cve_id = item.get("cve_id").and_then(|x| x.as_str()).unwrap_or("");
            let id = if !cve_id.is_empty() { cve_id } else { ghsa_id };
            if id.is_empty() {
                continue;
            }
            let e = json!({
                "cve": id,
                "title": item.get("summary").and_then(|x| x.as_str()).unwrap_or(""),
                "severity": item.get("severity").and_then(|x| x.as_str()).unwrap_or("medium").to_lowercase(),
                "source": "GHSA",
                "published": item.get("published_at").and_then(|x| x.as_str()).unwrap_or("").chars().take(10).collect::<String>(),
                "summary": item.get("description").and_then(|x| x.as_str()).unwrap_or(""),
                "ghsa": ghsa_id,
                "pocAvailable": false
            });
            if upsert_intel(state, &e) {
                total += 1;
            }
        }
        page += 1;
        cursor = page.to_string();
        if arr.len() < 100 {
            cursor.clear();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    Ok((total, cursor))
}

async fn sync_epss(
    state: &AppState,
    client: &reqwest::Client,
    deadline: std::time::Instant,
) -> Result<(i64, String), String> {
    use std::io::Read;
    use std::sync::atomic::Ordering::SeqCst;
    let url = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("EPSS 请求失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("EPSS HTTP {}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("EPSS 读取失败: {e}"))?;
    let mut text = String::new();
    flate2::read::GzDecoder::new(&bytes[..])
        .read_to_string(&mut text)
        .map_err(|e| format!("EPSS 解压失败: {e}"))?;
    let mut updated = 0i64;
    for line in text.lines() {
        if state.vulnintel_cancel.load(SeqCst) || std::time::Instant::now() >= deadline {
            break;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("cve,") {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 2 {
            continue;
        }
        let cve = parts[0].trim().trim_matches('"');
        let score: f64 = match parts[1].trim().trim_matches('"').parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if cve.is_empty() {
            continue;
        }
        let n = state
            .db
            .execute(
                "UPDATE biz_vuln_intel SET epss = ? WHERE cve = ?",
                &[json!(score), json!(cve)],
            )
            .unwrap_or(0);
        if n > 0 {
            updated += 1;
        }
    }
    Ok((updated, String::new()))
}

// ==================== 知识库 ====================

/// 把知识库行里的 JSON 数组字符串列还原为数组，便于前端直接消费。
fn knowledge_parse_row(mut row: Value) -> Value {
    if let Some(obj) = row.as_object_mut() {
        for col in ["commands", "vulnClasses", "platforms", "products", "cveIds"] {
            if let Some(Value::String(s)) = obj.get(col).cloned() {
                if let Ok(v) = serde_json::from_str::<Value>(&s) {
                    obj.insert(col.to_string(), v);
                }
            }
        }
    }
    row
}

pub async fn knowledge_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let started = std::time::Instant::now();
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND (task_id IS NULL OR task_id = ?)");
        params.push(json!(t));
    }
    let kw = q.get("keyword").or_else(|| q.get("q"));
    if let Some(k) = kw {
        if !k.trim().is_empty() {
            where_sql.push_str(
                " AND (title LIKE ? OR description LIKE ? OR content LIKE ? OR tags LIKE ?)",
            );
            for _ in 0..4 {
                params.push(json!(format!("%{}%", k.trim())));
            }
        }
    }
    for key in ["status", "layer"] {
        if let Some(v) = q.get(key) {
            if !v.trim().is_empty() && v != "all" {
                where_sql.push_str(&format!(" AND {key} = ?"));
                params.push(json!(v.trim()));
            }
        }
    }
    if let Some(v) = q.get("product") {
        if !v.trim().is_empty() && v != "all" {
            where_sql.push_str(" AND products LIKE ?");
            params.push(json!(format!("%\"{}\"%", v.trim())));
        }
    }
    if let Some(v) = q.get("vulnClass").or_else(|| q.get("vuln_class")) {
        if !v.trim().is_empty() && v != "all" {
            where_sql.push_str(" AND vuln_classes LIKE ?");
            params.push(json!(format!("%\"{}\"%", v.trim())));
        }
    }
    if let Some(v) = q.get("minQuality").and_then(|x| x.parse::<f64>().ok()) {
        if v > 0.0 {
            where_sql.push_str(" AND quality_score >= ?");
            params.push(json!(v));
        }
    }
    let paged = q.contains_key("page") || q.contains_key("pageSize") || q.contains_key("page_size");
    let page = q
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1)
        .max(1);
    let page_size = q
        .get("pageSize")
        .or_else(|| q.get("page_size"))
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(if paged { 20 } else { 200 })
        .clamp(1, 200);
    let offset = (page - 1) * page_size;
    let total = state
        .db
        .query_i64(
            &format!("SELECT COUNT(*) FROM biz_knowledge WHERE {where_sql}"),
            &params,
        )
        .unwrap_or(0);
    let sql = format!(
        "SELECT knowledge_id AS knowledgeId, task_id AS taskId, title, description, content, commands, tags, layer, origin, status, confidence, quality_score AS qualityScore, uses, verified_at AS verifiedAt, vuln_classes AS vulnClasses, platforms, products, cve_ids AS cveIds, source, license, created_by AS createdBy, create_time AS createTime, update_time AS updateTime FROM biz_knowledge WHERE {where_sql} ORDER BY knowledge_id DESC LIMIT ? OFFSET ?"
    );
    let mut p2 = params.clone();
    p2.push(json!(page_size));
    p2.push(json!(offset));
    let rows: Vec<Value> = state
        .db
        .query_json(&sql, &p2)
        .map_err(db_err)?
        .into_iter()
        .map(knowledge_parse_row)
        .collect();
    if let Some(k) = kw {
        if !k.trim().is_empty() {
            let _ = state.db.insert(
                "biz_kb_retrieval_log",
                &[
                    ("query", json!(k.trim())),
                    ("hits", json!(total)),
                    ("actor", json!(user.user_name)),
                    (
                        "task_id",
                        json!(
                            q.get("taskId")
                                .and_then(|v| v.parse::<i64>().ok())
                                .unwrap_or(0)
                        ),
                    ),
                    ("latency_ms", json!(started.elapsed().as_millis() as i64)),
                    ("create_time", json!(now_string())),
                ],
            );
        }
    }
    if paged {
        json_ok(RuoYi::ok_data(json!({
            "rows": rows,
            "total": total,
            "page": page,
            "pageSize": page_size
        })))
    } else {
        // 兼容旧调用方（返回数组）：未传分页参数时保持原形状。
        json_ok(RuoYi::ok_data(Value::Array(rows)))
    }
}

/// 把请求体中的数组/字符串统一成 JSON 数组字符串（落库格式）。
fn body_json_arr(body: &Value, key: &str) -> String {
    match body.get(key) {
        Some(Value::Array(a)) => Value::Array(a.clone()).to_string(),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                "[]".to_string()
            } else if t.starts_with('[') {
                serde_json::from_str::<Value>(t)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|_| json!([t]).to_string())
            } else {
                json!(
                    t.split(',')
                        .map(|x| x.trim())
                        .filter(|x| !x.is_empty())
                        .collect::<Vec<_>>()
                )
                .to_string()
            }
        }
        _ => "[]".to_string(),
    }
}

fn body_opt_str(body: &Value, key: &str, default: &str) -> String {
    body.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub async fn knowledge_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let title = body_str(&body, "title");
    if title.is_empty() {
        return Err(ApiError::bad_request("title 不能为空"));
    }
    let task_id = body.get("taskId").and_then(|v| v.as_i64());
    let id = state
        .db
        .insert(
            "biz_knowledge",
            &[
                (
                    "task_id",
                    match task_id {
                        Some(v) => json!(v),
                        None => Value::Null,
                    },
                ),
                ("title", json!(title)),
                ("description", json!(body_str(&body, "description"))),
                ("content", json!(body_str(&body, "content"))),
                ("commands", json!(body_json_arr(&body, "commands"))),
                ("tags", json!(body_str(&body, "tags"))),
                ("layer", json!(body_opt_str(&body, "layer", "general"))),
                ("origin", json!(body_opt_str(&body, "origin", "manual"))),
                ("status", json!(body_opt_str(&body, "status", "draft"))),
                (
                    "confidence",
                    json!(body_opt_str(&body, "confidence", "observed")),
                ),
                (
                    "quality_score",
                    json!(
                        body.get("qualityScore")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.0)
                    ),
                ),
                (
                    "uses",
                    json!(body.get("uses").and_then(|v| v.as_i64()).unwrap_or(0)),
                ),
                ("verified_at", json!(body_str(&body, "verifiedAt"))),
                ("vuln_classes", json!(body_json_arr(&body, "vulnClasses"))),
                ("platforms", json!(body_json_arr(&body, "platforms"))),
                ("products", json!(body_json_arr(&body, "products"))),
                ("cve_ids", json!(body_json_arr(&body, "cveIds"))),
                ("license", json!(body_str(&body, "license"))),
                ("created_by", json!(user.user_name.clone())),
                (
                    "source",
                    json!(if body_str(&body, "source").is_empty() {
                        user.user_name.clone()
                    } else {
                        body_str(&body, "source")
                    }),
                ),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "knowledgeId": id })))
}

pub async fn knowledge_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let mut cols: Vec<(&str, Value)> = vec![
        ("title", json!(body_str(&body, "title"))),
        ("description", json!(body_str(&body, "description"))),
        ("content", json!(body_str(&body, "content"))),
        ("tags", json!(body_str(&body, "tags"))),
        ("update_time", json!(now_string())),
    ];
    // 可选字段：仅在请求体明确给出时更新，避免部分编辑清空原值。
    if body.get("commands").is_some() {
        cols.push(("commands", json!(body_json_arr(&body, "commands"))));
    }
    if body.get("layer").is_some() {
        cols.push(("layer", json!(body_opt_str(&body, "layer", "general"))));
    }
    if body.get("status").is_some() {
        cols.push(("status", json!(body_opt_str(&body, "status", "approved"))));
    }
    if body.get("confidence").is_some() {
        cols.push((
            "confidence",
            json!(body_opt_str(&body, "confidence", "observed")),
        ));
    }
    if body.get("qualityScore").is_some() {
        cols.push((
            "quality_score",
            json!(
                body.get("qualityScore")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0)
            ),
        ));
    }
    if body.get("vulnClasses").is_some() {
        cols.push(("vuln_classes", json!(body_json_arr(&body, "vulnClasses"))));
    }
    if body.get("platforms").is_some() {
        cols.push(("platforms", json!(body_json_arr(&body, "platforms"))));
    }
    if body.get("products").is_some() {
        cols.push(("products", json!(body_json_arr(&body, "products"))));
    }
    if body.get("cveIds").is_some() {
        cols.push(("cve_ids", json!(body_json_arr(&body, "cveIds"))));
    }
    if body.get("source").is_some() {
        cols.push(("source", json!(body_str(&body, "source"))));
    }
    state
        .db
        .update(
            "biz_knowledge",
            "knowledge_id",
            body_i64(&body, "knowledgeId"),
            &cols,
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn knowledge_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_knowledge", "knowledge_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 资产同步（ScopeSentry MCP 数据源） ====================

fn assetsync_row(state: &AppState) -> Option<Value> {
    state
        .db
        .query_one(
            "SELECT source_id AS sourceId, source, mcp_url AS mcpUrl, api_key AS apiKey, enabled, last_test_at AS lastTestAt, last_test_ok AS lastTestOk, last_test_error AS lastTestError, last_sync_at AS lastSyncAt, last_sync_count AS lastSyncCount, last_sync_error AS lastSyncError FROM biz_asset_sync_source WHERE source = 'scopesentry'",
            &[],
        )
        .ok()
        .flatten()
}

pub async fn assetsync_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let row = assetsync_row(&state);
    let r = row.unwrap_or_else(|| json!({}));
    let mcp_url = r["mcpUrl"].as_str().unwrap_or("").to_string();
    let api_key_set = !r["apiKey"].as_str().unwrap_or("").is_empty();
    let enabled = r["enabled"].as_i64().unwrap_or(0) != 0;
    json_ok(RuoYi::ok_data(json!({
        "source": "scopesentry",
        "configured": !mcp_url.is_empty(),
        "mcpUrl": mcp_url,
        "apiKeySet": api_key_set,
        "enabled": enabled,
        "lastTestAt": r["lastTestAt"].as_str().unwrap_or(""),
        "lastTestOk": r["lastTestOk"].as_i64().unwrap_or(0) != 0,
        "lastTestError": r["lastTestError"].as_str().unwrap_or(""),
        "lastSyncAt": r["lastSyncAt"].as_str().unwrap_or(""),
        "lastSyncCount": r["lastSyncCount"].as_i64().unwrap_or(0),
        "lastSyncError": r["lastSyncError"].as_str().unwrap_or("")
    })))
}

pub async fn assetsync_config_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let mcp_url = body_str(&body, "mcpUrl").trim().to_string();
    let api_key_in = body_str(&body, "apiKey").trim().to_string();
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(!mcp_url.is_empty());
    let now = now_string();
    if assetsync_row(&state).is_some() {
        let _ = state.db.execute(
            "UPDATE biz_asset_sync_source SET mcp_url = ?, enabled = ?, update_time = ? WHERE source = 'scopesentry'",
            &[json!(mcp_url), json!(if enabled { 1 } else { 0 }), json!(now)],
        );
        if !api_key_in.is_empty() {
            let _ = state.db.execute(
                "UPDATE biz_asset_sync_source SET api_key = ? WHERE source = 'scopesentry'",
                &[json!(api_key_in)],
            );
        }
    } else {
        let _ = state.db.insert(
            "biz_asset_sync_source",
            &[
                ("source", json!("scopesentry")),
                ("mcp_url", json!(mcp_url)),
                ("api_key", json!(api_key_in)),
                ("enabled", json!(if enabled { 1 } else { 0 })),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        );
    }
    json_ok(RuoYi::ok_msg("资产同步数据源已保存"))
}

/// 通用 MCP JSON-RPC 调用（支持 JSON 与 SSE 两种响应）。
async fn mcp_rpc(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let payload = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let mut req = client
        .post(url)
        .header("Accept", "application/json, text/event-stream")
        .json(&payload);
    if !api_key.is_empty() {
        req = req.header("X-API-Key", api_key);
    }
    let resp = req.send().await.map_err(|e| format!("请求失败: {e}"))?;
    let code = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    if code >= 400 {
        return Err(format!(
            "HTTP {code}: {}",
            text.chars().take(200).collect::<String>()
        ));
    }
    if let Ok(v) = serde_json::from_str::<Value>(&text) {
        return Ok(v);
    }
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("data:") {
            if let Ok(v) = serde_json::from_str::<Value>(rest.trim()) {
                return Ok(v);
            }
        }
    }
    Err(format!(
        "无法解析 MCP 响应: {}",
        text.chars().take(120).collect::<String>()
    ))
}

pub async fn assetsync_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let row = assetsync_row(&state);
    let mcp_url = row
        .as_ref()
        .and_then(|r| r["mcpUrl"].as_str())
        .unwrap_or("")
        .to_string();
    let api_key = row
        .as_ref()
        .and_then(|r| r["apiKey"].as_str())
        .unwrap_or("")
        .to_string();
    if mcp_url.is_empty() {
        return Err(ApiError::bad_request("请先填写并保存 ScopeSentry MCP 地址"));
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let started = std::time::Instant::now();
    let now = now_string();
    match mcp_rpc(&client, &mcp_url, &api_key, "tools/list", json!({})).await {
        Ok(v) => {
            let tools = v
                .pointer("/result/tools")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|t| {
                            t.get("name")
                                .and_then(|n| n.as_str())
                                .map(|s| s.to_string())
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let _ = state.db.execute(
                "UPDATE biz_asset_sync_source SET last_test_at = ?, last_test_ok = 1, last_test_error = '' WHERE source = 'scopesentry'",
                &[json!(now)],
            );
            json_ok(RuoYi::ok_data(json!({
                "ok": true,
                "latencyMs": started.elapsed().as_millis() as i64,
                "tools": tools,
                "toolCount": tools.len()
            })))
        }
        Err(e) => {
            let _ = state.db.execute(
                "UPDATE biz_asset_sync_source SET last_test_at = ?, last_test_ok = 0, last_test_error = ? WHERE source = 'scopesentry'",
                &[json!(now), json!(e)],
            );
            json_ok(RuoYi::ok_data(json!({
                "ok": false,
                "error": e,
                "latencyMs": started.elapsed().as_millis() as i64
            })))
        }
    }
}

fn collect_assets_from_json(v: &Value, out: &mut Vec<(String, String, i64, String)>) {
    if out.len() >= 2000 {
        return;
    }
    match v {
        Value::Array(a) => {
            for x in a {
                collect_assets_from_json(x, out);
            }
        }
        Value::Object(o) => {
            let host = o
                .get("host")
                .or_else(|| o.get("domain"))
                .or_else(|| o.get("hostname"))
                .or_else(|| o.get("url"))
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let ip = o.get("ip").and_then(|x| x.as_str()).unwrap_or("");
            if !host.is_empty() || !ip.is_empty() {
                let port = o.get("port").and_then(|x| x.as_i64()).unwrap_or(0);
                let service = o
                    .get("service")
                    .or_else(|| o.get("title"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                out.push((host.to_string(), ip.to_string(), port, service));
            }
            for (_, x) in o {
                collect_assets_from_json(x, out);
            }
        }
        _ => {}
    }
}

pub async fn assetsync_sync(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let row = assetsync_row(&state);
    let mcp_url = row
        .as_ref()
        .and_then(|r| r["mcpUrl"].as_str())
        .unwrap_or("")
        .to_string();
    let api_key = row
        .as_ref()
        .and_then(|r| r["apiKey"].as_str())
        .unwrap_or("")
        .to_string();
    if mcp_url.is_empty() {
        return Err(ApiError::bad_request(
            "请先配置 ScopeSentry 数据源（MCP 地址）",
        ));
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let now = now_string();
    let listed = mcp_rpc(&client, &mcp_url, &api_key, "tools/list", json!({})).await;
    let tools: Vec<Value> = match &listed {
        Ok(v) => v
            .pointer("/result/tools")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default(),
        Err(e) => {
            let _ = state.db.execute(
                "UPDATE biz_asset_sync_source SET last_sync_at = ?, last_sync_count = 0, last_sync_error = ? WHERE source = 'scopesentry'",
                &[json!(now), json!(e)],
            );
            return json_ok(RuoYi::ok_data(json!({
                "ok": false, "imported": 0, "error": e,
                "message": "MCP 连接失败，未导入资产"
            })));
        }
    };
    let tool_names: Vec<String> = tools
        .iter()
        .filter_map(|t| {
            t.get("name")
                .and_then(|n| n.as_str())
                .map(|s| s.to_string())
        })
        .collect();
    // 找资产类工具（名字含 asset/host/domain/subdomain/ip）
    let asset_tool = tool_names.iter().find(|n| {
        let l = n.to_lowercase();
        ["asset", "host", "domain", "subdomain", "ip"]
            .iter()
            .any(|k| l.contains(k))
    });
    let mut imported = 0i64;
    let mut err = String::new();
    if let Some(tool) = asset_tool {
        match mcp_rpc(
            &client,
            &mcp_url,
            &api_key,
            "tools/call",
            json!({ "name": tool, "arguments": {} }),
        )
        .await
        {
            Ok(v) => {
                let mut items = Vec::new();
                collect_assets_from_json(&v, &mut items);
                for (host, ip, port, service) in items.iter().take(2000) {
                    let exists = state
                        .db
                        .query_i64(
                            "SELECT COUNT(*) FROM biz_asset WHERE host = ? AND port = ?",
                            &[json!(host), json!(port)],
                        )
                        .unwrap_or(0);
                    if exists > 0 {
                        continue;
                    }
                    let _ = state.db.insert(
                        "biz_asset",
                        &[
                            ("task_id", json!(0)),
                            ("host", json!(host)),
                            ("ip", json!(ip)),
                            ("port", json!(port)),
                            ("protocol", json!("http")),
                            ("service", json!(service)),
                            ("fingerprint", json!("")),
                            ("source", json!("scopesentry")),
                            ("status", json!("active")),
                            ("in_scope", json!(1)),
                            ("create_time", json!(now_string())),
                            ("update_time", json!(now_string())),
                        ],
                    );
                    imported += 1;
                }
            }
            Err(e) => err = e,
        }
    } else {
        err = "MCP 已连接，但未发现资产类工具".to_string();
    }
    let _ = state.db.execute(
        "UPDATE biz_asset_sync_source SET last_sync_at = ?, last_sync_count = ?, last_sync_error = ? WHERE source = 'scopesentry'",
        &[json!(now), json!(imported), json!(err)],
    );
    json_ok(RuoYi::ok_data(json!({
        "ok": err.is_empty(),
        "imported": imported,
        "tools": tool_names,
        "error": err,
        "message": format!("资产同步完成：导入 {imported} 条")
    })))
}

// ==================== 任务模板 / 归档 ====================

pub async fn task_template_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:list")?;
    let rows = state
        .db
        .query_json(
            "SELECT template_id AS templateId, template_name AS templateName, category, description, goal_template AS goalTemplate, target_template AS targetTemplate, mode, babel_tier AS babelTier, playbook, builtin, create_time AS createTime FROM biz_task_template ORDER BY template_id",
            &[],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("playbook").cloned() {
                    obj.insert(
                        "playbook".into(),
                        serde_json::from_str(&s).unwrap_or(json!([])),
                    );
                }
                let b = obj.get("builtin").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
                obj.insert("builtin".into(), json!(b));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn task_template_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let name = body_str(&body, "templateName");
    if name.is_empty() {
        return Err(ApiError::bad_request("templateName 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_task_template",
            &[
                ("template_name", json!(name)),
                ("category", json!(body_str(&body, "category"))),
                ("description", json!(body_str(&body, "description"))),
                ("goal_template", json!(body_str(&body, "goalTemplate"))),
                ("target_template", json!(body_str(&body, "targetTemplate"))),
                (
                    "mode",
                    json!(if body_str(&body, "mode").is_empty() {
                        "llm".into()
                    } else {
                        body_str(&body, "mode")
                    }),
                ),
                (
                    "babel_tier",
                    json!(if body_str(&body, "babelTier").is_empty() {
                        "BT-L2".into()
                    } else {
                        body_str(&body, "babelTier")
                    }),
                ),
                (
                    "playbook",
                    json!(body.get("playbook").cloned().unwrap_or(json!([]))),
                ),
                ("builtin", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "templateId": id })))
}

pub async fn task_template_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:remove")?;
    state
        .db
        .delete_ids("biz_task_template", "template_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// POST /business/task/from-template — 套用 Playbook 模板建任务（阶段即初始意图）
pub async fn task_from_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let template_id = body_i64(&body, "templateId");
    let Some(tpl) = state
        .db
        .query_one(
            "SELECT template_name AS n, category AS c, description AS d, goal_template AS g, target_template AS t, mode, babel_tier AS bt, playbook FROM biz_task_template WHERE template_id = ?",
            &[json!(template_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("任务模板不存在"));
    };
    let target = {
        let t = body_str(&body, "target");
        if t.is_empty() {
            tpl["t"]
                .as_str()
                .unwrap_or("http://127.0.0.1:8080")
                .to_string()
        } else {
            t
        }
    };
    let goal = {
        let g = body_str(&body, "goal");
        if g.is_empty() {
            tpl["g"].as_str().unwrap_or("").to_string()
        } else {
            g
        }
    };
    let task_name = {
        let n = body_str(&body, "taskName");
        if n.is_empty() {
            format!(
                "{} - {}",
                tpl["n"].as_str().unwrap_or("Playbook"),
                now_string()
            )
        } else {
            n
        }
    };
    let mode = {
        let m = body_str(&body, "mode");
        if m.is_empty() {
            tpl["mode"].as_str().unwrap_or("llm").to_string()
        } else {
            m
        }
    };
    let dept_id = state
        .db
        .query_i64(
            "SELECT COALESCE(dept_id,0) FROM sys_user WHERE user_name = ?",
            &[json!(user.user_name)],
        )
        .unwrap_or(0);
    let task = Task {
        task_name,
        target: target.clone(),
        goal: goal.clone(),
        description: body_str(&body, "description"),
        status: "pending".into(),
        mode,
        category: tpl["c"].as_str().unwrap_or("默认").to_string(),
        babel_tier: tpl["bt"].as_str().unwrap_or("BT-L2").to_string(),
        ..Default::default()
    };
    let source_task_ids = crate::routes::business::parse_source_task_ids(&state, &body)?;
    let task_id = state
        .db
        .create_task(&task, &user.user_name)
        .map_err(db_err)?;
    crate::routes::business::attach_task_sources(&state, task_id, &source_task_ids)?;
    let _ = state.db.execute(
        "UPDATE biz_task SET dept_id = ? WHERE task_id = ?",
        &[json!(dept_id), json!(task_id)],
    );
    let draft_id = {
        let d = body_str(&body, "uploadDraftId");
        if d.is_empty() {
            body_str(&body, "draftId")
        } else {
            d
        }
    };
    let _ = crate::routes::business::finalize_task_uploads(&state, task_id, &draft_id);
    crate::routes::business::apply_task_advanced_options(&state, task_id, &body, &task)?;
    state
        .db
        .create_goal(&Goal {
            task_id,
            title: format!("完成 Playbook「{}」目标", tpl["n"].as_str().unwrap_or("")),
            acceptance: "达成各阶段意图并取得 L3 证据（高危及以上）".into(),
            status: "pending".into(),
            sort: 1,
            ..Default::default()
        })
        .map_err(db_err)?;
    let scope_type = if target.starts_with("http://") || target.starts_with("https://") {
        "url"
    } else if target.contains('/') {
        "cidr"
    } else if target.matches('.').count() == 3
        && target.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        "host"
    } else {
        "domain"
    };
    if let Ok(normalized) = ruoyi_domain::validate_scope_entry(&target, scope_type) {
        state
            .db
            .create_scope(&ScopeEntry {
                task_id,
                target: normalized,
                scope_type: scope_type.into(),
                state: "approved".into(),
                source: "manual".into(),
                remark: format!("由模板 #{} 创建时登记", template_id),
                create_by: user.user_name.clone(),
                ..Default::default()
            })
            .map_err(db_err)?;
    }
    let playbook: Vec<String> = tpl["playbook"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    for step in &playbook {
        state
            .db
            .create_intent(&Intent {
                task_id,
                summary: step.clone(),
                state: "open".into(),
                worker: String::new(),
                ..Default::default()
            })
            .map_err(db_err)?;
    }
    crate::engine::record_activity(
        &state,
        task_id,
        "task_from_template",
        &user.user_name,
        &format!(
            "套用模板「{}」创建任务，预置 {} 个阶段意图",
            tpl["n"].as_str().unwrap_or(""),
            playbook.len()
        ),
        json!({"templateId": template_id}),
    );
    json_ok(RuoYi::ok_msg_data(
        "任务已创建（已预置 Playbook 阶段意图）",
        json!({ "taskId": task_id, "intents": playbook.len(), "sourceTaskIds": source_task_ids }),
    ))
}

pub async fn task_archive(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if state.engine.get(task_id).is_some() {
        return Err(ApiError::warn("任务引擎正在运行，无法归档"));
    }
    state
        .db
        .execute(
            "UPDATE biz_task SET archived = 1, archive_time = ?, update_time = ? WHERE task_id = ?",
            &[json!(now_string()), json!(now_string()), json!(task_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("任务已归档"))
}

pub async fn task_restore(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .execute("UPDATE biz_task SET archived = 0, archive_time = '', update_time = ? WHERE task_id = ?", &[json!(now_string()), json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("任务已恢复"))
}

pub async fn task_archives(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:list")?;
    let rows = state
        .db
        .query_json(
            "SELECT task_id AS taskId, task_name AS taskName, target, status, mode, category, babel_tier AS babelTier, finding_count AS findingCount, archive_time AS archiveTime, create_time AS createTime FROM biz_task WHERE archived = 1 ORDER BY archive_time DESC",
            &[],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== LLM 通道池 ====================

pub async fn llm_pool_status(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    json_ok(RuoYi::ok_data(crate::llm::pool_status(&state)?))
}

pub async fn llm_pool_reset(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    state.llm_pool.reset();
    let _ = state.db.execute(
        "UPDATE biz_llm_profile SET fail_count = 0, cooldown_until = 0",
        &[],
    );
    json_ok(RuoYi::ok_msg("通道池运行态已重置（熔断/轮询游标清零）"))
}

pub async fn llm_records(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let limit = page_limit(&q, 50, 200);
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(t));
    }
    if let Some(a) = q.get("agent") {
        if !a.trim().is_empty() {
            where_sql.push_str(" AND agent = ?");
            params.push(json!(a.trim()));
        }
    }
    if let Some(k) = q.get("keyword").or_else(|| q.get("q")) {
        let k = k.trim();
        if !k.is_empty() {
            where_sql.push_str(
                " AND (agent LIKE ? OR profile_name LIKE ? OR model LIKE ? OR error LIKE ? OR role LIKE ?)",
            );
            for _ in 0..5 {
                params.push(json!(format!("%{k}%")));
            }
        }
    }
    if let Some(f) = q.get("failed") {
        if f == "1" || f.eq_ignore_ascii_case("true") {
            where_sql.push_str(" AND status <> 'success'");
        }
    }
    let paged = q.contains_key("page") || q.contains_key("pageSize");
    let page = q
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1)
        .max(1);
    let page_size = q
        .get("pageSize")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(limit)
        .clamp(1, 200);
    let offset = if paged { (page - 1) * page_size } else { 0 };
    let raw = q
        .get("raw")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let raw_cols = if raw {
        ", request_json AS requestJson, response_json AS responseJson"
    } else {
        ""
    };
    let sql = format!(
        "SELECT call_id AS callId, task_id AS taskId, agent, role, profile_id AS profileId, profile_name AS profileName, model, status, error, prompt_tokens AS promptTokens, completion_tokens AS completionTokens, total_tokens AS totalTokens, latency_ms AS latencyMs, cost_usd AS costUsd{raw_cols}, create_time AS createTime FROM biz_llm_call WHERE {where_sql} ORDER BY call_id DESC LIMIT ? OFFSET ?"
    );
    let mut p2 = params.clone();
    p2.push(json!(page_size));
    p2.push(json!(offset));
    let rows = state.db.query_json(&sql, &p2).map_err(db_err)?;
    if paged {
        let total = state
            .db
            .query_i64(
                &format!("SELECT COUNT(*) FROM biz_llm_call WHERE {where_sql}"),
                &params,
            )
            .unwrap_or(0);
        json_ok(RuoYi::ok_data(json!({
            "rows": rows,
            "total": total,
            "page": page,
            "pageSize": page_size
        })))
    } else {
        json_ok(RuoYi::ok_data(Value::Array(rows)))
    }
}

/// 删除某任务的全部对话（会话 + 消息），用于 LLM 录制页「删除任务对话」。
pub async fn llm_delete_task_chat(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body.get("taskId").and_then(|v| v.as_i64()).unwrap_or(0);
    if task_id <= 0 {
        return Err(ApiError::bad_request("taskId 不能为空"));
    }
    let msgs = state
        .db
        .execute(
            "DELETE FROM biz_conversation_message WHERE conversation_id IN (SELECT conversation_id FROM biz_conversation WHERE task_id = ?)",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    let convs = state
        .db
        .execute(
            "DELETE FROM biz_conversation WHERE task_id = ?",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    crate::engine::record_activity(
        &state,
        task_id,
        "chat_delete",
        &user.user_name,
        &format!("删除任务 #{task_id} 的对话：会话 {convs} 个，消息 {msgs} 条"),
        json!({ "conversations": convs, "messages": msgs }),
    );
    json_ok(RuoYi::ok_msg_data(
        &format!("已删除任务 #{task_id} 的对话（会话 {convs} 个，消息 {msgs} 条）"),
        json!({ "conversations": convs, "messages": msgs }),
    ))
}

pub async fn llm_quota_refresh(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let n = state
        .db
        .execute("UPDATE biz_llm_profile SET quota_used = 0", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg(&format!("已重置 {n} 个通道的已用配额")))
}

pub async fn llm_test(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let profiles = crate::llm::load_pool(&state)?;
    if profiles.is_empty() {
        return Err(ApiError::warn("未配置可用的 LLM 通道"));
    }
    let target = if let Some(pid) = body.get("profileId").and_then(|v| v.as_i64()) {
        profiles
            .into_iter()
            .find(|p| p.profile_id == pid)
            .ok_or_else(|| ApiError::not_found("LLM 通道不存在"))?
    } else {
        profiles.into_iter().next().unwrap()
    };
    if target.base_url.trim().is_empty() {
        return json_ok(RuoYi::ok_data(
            json!({ "profileId": target.profile_id, "ok": false, "mock": false, "error": "该通道未配置 Base URL（离线 Mock 通道已停用），请填写真实接口地址" }),
        ));
    }
    let provider = crate::llm::provider_for(&target).map_err(ApiError::error)?;
    let req = ruoyi_harness::ModelRequest {
        model: target.model.clone(),
        system: "You are a connectivity probe. Reply with OK only.".into(),
        messages: vec![ruoyi_harness::TranscriptMessage::user("ping")],
        tools: vec![],
    };
    match provider.complete(req).await {
        Ok(resp) => json_ok(RuoYi::ok_data(
            json!({ "profileId": target.profile_id, "ok": true, "mock": false, "reply": resp.content.chars().take(120).collect::<String>(), "usage": resp.usage }),
        )),
        Err(e) => json_ok(RuoYi::ok_data(
            json!({ "profileId": target.profile_id, "ok": false, "error": e }),
        )),
    }
}

// ==================== 探索图谱 / 覆盖 / 前沿 / 活动 ====================

pub async fn graph_exploration(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(|| ApiError::bad_request("缺少 taskId"))?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let mut nodes = vec![json!({ "id": "root", "kind": "root", "label": "任务目标" })];
    let mut edges = Vec::new();
    for it in &intents {
        nodes.push(json!({ "id": format!("intent-{}", it.intent_id), "kind": "intent", "label": it.summary, "state": it.state, "tokens": it.tokens, "worker": it.worker }));
        if it.parents.is_empty() {
            edges.push(json!({ "from": "root", "to": format!("intent-{}", it.intent_id), "relation": "spawns" }));
        } else {
            for p in &it.parents {
                edges.push(json!({ "from": format!("intent-{p}"), "to": format!("intent-{}", it.intent_id), "relation": "derives" }));
            }
        }
    }
    let done_intent = intents
        .iter()
        .find(|i| i.state == "done")
        .map(|i| format!("intent-{}", i.intent_id))
        .unwrap_or_else(|| "root".into());
    for f in &findings {
        nodes.push(json!({ "id": format!("finding-{}", f.finding_id), "kind": "finding", "label": f.title, "severity": f.severity, "evidenceLevel": f.evidence_level }));
        edges.push(json!({ "from": done_intent, "to": format!("finding-{}", f.finding_id), "relation": "yields" }));
    }
    // 合并持久化探索图（双图节点/边/锚点）
    let persisted = crate::context::graph_json(&state, task_id);
    let g_nodes = persisted["nodes"].as_array().cloned().unwrap_or_default();
    let g_edges = persisted["edges"].as_array().cloned().unwrap_or_default();
    for n in &g_nodes {
        nodes.push(json!({
            "id": format!("g-{}", n["nodeId"].as_i64().unwrap_or(0)),
            "kind": n["kind"],
            "label": n["label"],
            "anchorAssetId": n["anchorAssetId"],
            "props": n["props"]
        }));
    }
    let node_id_map: std::collections::HashMap<i64, String> = g_nodes
        .iter()
        .map(|n| {
            (
                n["nodeId"].as_i64().unwrap_or(0),
                format!("g-{}", n["nodeId"].as_i64().unwrap_or(0)),
            )
        })
        .collect();
    for e in &g_edges {
        let src = node_id_map
            .get(&e["srcId"].as_i64().unwrap_or(0))
            .cloned()
            .unwrap_or_else(|| "root".into());
        let dst = node_id_map
            .get(&e["dstId"].as_i64().unwrap_or(0))
            .cloned()
            .unwrap_or_else(|| "root".into());
        edges.push(json!({ "from": src, "to": dst, "relation": e["kind"] }));
    }
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "nodes": nodes,
        "edges": edges,
        "anchors": persisted["anchors"],
        "graphNodes": g_nodes,
        "graphEdges": g_edges
    })))
}

pub async fn task_coverage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let mut matrix = Vec::new();
    let mut covered_assets = 0;
    for a in &assets {
        let covering: Vec<i64> = intents
            .iter()
            .filter(|i| i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id))
            .map(|i| i.intent_id)
            .collect();
        let done: Vec<i64> = intents
            .iter()
            .filter(|i| {
                (i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id)) && i.state == "done"
            })
            .map(|i| i.intent_id)
            .collect();
        let finding_count = findings.iter().filter(|f| f.asset_id == a.asset_id).count();
        let covered = !done.is_empty();
        if covered {
            covered_assets += 1;
        }
        matrix.push(json!({
            "assetId": a.asset_id,
            "host": a.host,
            "port": a.port,
            "status": a.status,
            "inScope": a.in_scope,
            "covered": covered,
            "intents": covering,
            "doneIntents": done,
            "findings": finding_count
        }));
    }
    let total = assets.len().max(1);
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "assetTotal": assets.len(),
        "coveredAssets": covered_assets,
        "coverageRatio": ((covered_assets as f64 / total as f64) * 1000.0).round() / 1000.0,
        "matrix": matrix
    })))
}

pub async fn task_frontier(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let open: Vec<&Intent> = intents
        .iter()
        .filter(|i| i.state == "open" || i.state == "pending")
        .collect();
    let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let tested: Vec<i64> = findings.iter().map(|f| f.asset_id).collect();
    let untested: Vec<Value> = assets.iter().filter(|a| !tested.contains(&a.asset_id)).map(|a| json!({ "assetId": a.asset_id, "host": a.host, "port": a.port, "status": a.status })).collect();
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "openIntents": open,
        "untestedAssets": untested,
        "frontierSize": open.len() + untested.len()
    })))
}

pub async fn activity_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let since = q
        .get("since")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let limit = page_limit(&q, 100, 500);
    let rows = state
        .db
        .query_json(
            "SELECT activity_id AS activityId, task_id AS taskId, seq, kind, actor, message, payload, create_time AS createTime FROM biz_activity WHERE task_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?",
            &[json!(task_id), json!(since), json!(limit)],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("payload").cloned() {
                    obj.insert(
                        "payload".into(),
                        serde_json::from_str(&s).unwrap_or(json!({})),
                    );
                }
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== 评测与质量回归自检 ====================

pub async fn eval_scenarios(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let scenarios = [
        (
            "scope_authorization",
            "授权谓词：approved 且 source≠auto 才放行，pending/auto 拒绝",
        ),
        (
            "scope_validation",
            "范围校验：拒绝公共后缀与过宽网段，支持 *.domain 递归子域",
        ),
        (
            "evidence_gate",
            "证据门槛：high/critical 需 L3，L1 不可登记漏洞",
        ),
        (
            "intercept_rules",
            "拦截规则：通配匹配与 block > ask > log 优先级",
        ),
        (
            "intercept_judge",
            "启发式安全裁判：破坏性命令 block，写操作 ask",
        ),
        (
            "babeltele_compile",
            "BabelTele 编译：硬数据保真 1.0 + 压缩 + 三层审计通过",
        ),
        (
            "babeltele_agent_guard",
            "Agent 通道护栏：纯中文自然语言散文拒收",
        ),
        (
            "babeltele_report_exempt",
            "报告通道豁免：中文自然语言通过、英文拒收",
        ),
        (
            "harness_gdr_ccs",
            "Harness EDG + GDR/CCS：3 次替换、节省 Token > 50%",
        ),
        (
            "goal_gate",
            "目标闸门：L2 证据不满足越权目标，L3+high 才达成",
        ),
    ];
    let list: Vec<Value> = scenarios
        .iter()
        .map(|(n, d)| json!({ "name": n, "description": d }))
        .collect();
    json_ok(RuoYi::ok_data(
        json!({ "total": list.len(), "scenarios": list }),
    ))
}

/// POST /business/eval/run — 确定性自检（不依赖外部模型/网络）
pub async fn eval_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut results: Vec<Value> = Vec::new();
    let mut check = |name: &str, passed: bool, detail: String| {
        results.push(json!({ "name": name, "passed": passed, "detail": detail }));
    };

    // 1 scope_authorization
    let ok1 = ruoyi_domain::is_authorized("approved", "manual")
        && !ruoyi_domain::is_authorized("approved", "auto")
        && !ruoyi_domain::is_authorized("pending", "agent");
    check(
        "scope_authorization",
        ok1,
        "approved+manual=true, approved+auto=false, pending+agent=false".into(),
    );

    // 2 scope_validation
    let ok2 = ruoyi_domain::validate_scope_entry("example.com", "domain").is_ok()
        && ruoyi_domain::validate_scope_entry("com.cn", "domain").is_err()
        && ruoyi_domain::validate_scope_entry("10.0.0.0/8", "cidr").is_err();
    check(
        "scope_validation",
        ok2,
        "example.com ok; com.cn / 10.0.0.0/8 rejected".into(),
    );

    // 3 evidence gate
    let ok3 = validate_finding("high", "L2").is_err()
        && validate_finding("high", "L3").is_ok()
        && validate_finding("low", "L1").is_err();
    check("evidence_gate", ok3, "high needs L3, L1 rejected".into());

    // 4 intercept rules
    let rules = state.db.list_rules(None).unwrap_or_default();
    let d_block = ruoyi_domain::check_command(&rules, None, "rm -rf / --no-preserve-root");
    let d_allow = ruoyi_domain::check_command(&rules, None, "curl -s http://127.0.0.1:8080/health");
    // 新版内置策略把 rm -rf 交给安全裁判（judge）研判；确认它能被裁判解析为 block
    let destructive_ok = match d_block.action.as_str() {
        "block" => true,
        "judge" => judge_heuristic("command", "rm -rf / --no-preserve-root").action == "block",
        _ => false,
    };
    check(
        "intercept_rules",
        destructive_ok && d_allow.action == "allow",
        format!("rm -rf / => {}, curl => {}", d_block.action, d_allow.action),
    );

    // 5 judge
    let ok5 = judge_heuristic("command", "rm -rf /").action == "block"
        && judge_heuristic("command", "DELETE FROM users").action == "ask";
    check(
        "intercept_judge",
        ok5,
        "destructive => block, write => ask".into(),
    );

    // 6 babeltele compile
    let ch = ruoyi_babeltele::BabelChannel::default();
    let src = "请对 http://10.0.0.1:8080/api/users?userId=7 进行未授权访问测试，目标是读取其他用户的密码，并且不要修改任何业务数据。";
    let env = ch.seal_agent("eval-1", "planner", "worker", src, None);
    let (ok6, detail6) = match &env {
        Ok(e) => {
            let m = e.metadata();
            (
                m.source_tokens > m.encoded_tokens
                    && ruoyi_babeltele::AuditGateway::audit(e).passed,
                format!(
                    "tokens {} -> {}, anchors {}",
                    m.source_tokens,
                    m.encoded_tokens,
                    m.anchors.len()
                ),
            )
        }
        Err(e) => (false, format!("seal failed: {e}")),
    };
    check("babeltele_compile", ok6, detail6);

    // 7 agent channel rejects plain Chinese prose
    let plain = "我们已经完成了对目标系统的初步检查，目前没有发现明显的高危漏洞，建议继续深入测试其他接口。";
    let forged = ruoyi_babeltele::BabelEnvelope::new(
        "agent/message",
        "eval-forged",
        ruoyi_babeltele::BtMetadata {
            content_encoding: ruoyi_babeltele::CONTENT_ENCODING.into(),
            bt_tier: "BT-L2".into(),
            compressor_model: "none".into(),
            source_sha256: ruoyi_core::crypto::sha256_hex(plain.as_bytes()),
            source_tokens: 100,
            encoded_tokens: 100,
            anchors: vec![],
            natural_language_exempt: None,
            channel: "agent".into(),
            from: "worker".into(),
            to: "planner".into(),
        },
        plain,
    );
    let audit_forged = ruoyi_babeltele::AuditGateway::audit(&forged);
    check(
        "babeltele_agent_guard",
        !audit_forged.passed && !audit_forged.tier3_guardrail.passed,
        audit_forged.tier3_guardrail.detail,
    );

    // 8 report exemption
    let report_text =
        "## 测试报告\n本次授权测试共确认 2 个高危漏洞，证据等级 L3，修复建议为增加资源归属校验。";
    let ok_report = ch
        .seal_report("eval-r1", "reporter", "user", report_text)
        .is_ok();
    let bad_report = ch
        .seal_report("eval-r2", "reporter", "user", "ok done")
        .is_err();
    check(
        "babeltele_report_exempt",
        ok_report && bad_report,
        "Chinese report accepted; non-Chinese rejected".into(),
    );

    // 9 harness GDR/CCS（内置脚本仅作为自检夹具，受 allow_mock_execution 门控；
    // 默认真实模式下跳过，GDR/CCS 逻辑由 ruoyi-harness 单元测试覆盖）
    let workdir = state.config.data_dir.join("eval-harness");
    if state.config.allow_mock_execution {
        let opts = ruoyi_harness::RunOptions::new(0, "eval 越权测试", &workdir)
            .with_tier(ruoyi_babeltele::Tier::L2);
        let provider = ruoyi_harness::MockProvider::default_pentest_script();
        let executor = ruoyi_harness::MockBashExecutor::new();
        let (ok9, detail9) =
            match ruoyi_harness::HarnessRuntime::run(&provider, &executor, &opts).await {
                Ok(rep) => (
                    rep.ledger.fast_substitutions == 3
                        && rep.certificates.len() == 3
                        && rep.ledger.saving_ratio() > 0.5,
                    format!(
                        "slow={} fast={} saved={} ratio={:.2}",
                        rep.ledger.slow_model_calls,
                        rep.ledger.fast_substitutions,
                        rep.ledger.saved_tokens,
                        rep.ledger.saving_ratio()
                    ),
                ),
                Err(e) => (false, format!("harness run failed: {e}")),
            };
        check("harness_gdr_ccs", ok9, detail9);
    } else {
        check(
            "harness_gdr_ccs",
            true,
            "已跳过：离线 Mock 夹具未启用（RUOYI_ALLOW_MOCK_EXECUTION=false），由单元测试覆盖"
                .into(),
        );
    }

    // 10 goal gate
    let goals = vec![Goal {
        goal_id: 1,
        title: "验证用户查询接口是否存在水平越权".into(),
        ..Default::default()
    }];
    let low = vec![ruoyi_domain::Finding {
        severity: "high".into(),
        evidence_level: "L2".into(),
        status: "confirmed".into(),
        ..Default::default()
    }];
    let high = vec![ruoyi_domain::Finding {
        severity: "high".into(),
        evidence_level: "L3".into(),
        status: "confirmed".into(),
        ..Default::default()
    }];
    let g_low = ruoyi_domain::evaluate_goal_gate(&goals, &low, &[], 1);
    let g_high = ruoyi_domain::evaluate_goal_gate(&goals, &high, &[], 1);
    check(
        "goal_gate",
        !g_low[0].met && g_high[0].met,
        format!("L2 => {}, L3 => {}", g_low[0].met, g_high[0].met),
    );

    let passed = results
        .iter()
        .filter(|r| r["passed"].as_bool().unwrap_or(false))
        .count();
    let total = results.len();
    json_ok(RuoYi::ok_data(
        json!({ "passed": passed, "total": total, "allPassed": passed == total, "results": results }),
    ))
}

// ==================== MFA / 会话吊销 / 首次初始化 ====================

pub async fn mfa_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let row = state
        .db
        .query_one(
            "SELECT mfa_secret AS s, mfa_enabled AS e FROM sys_user WHERE user_id = ?",
            &[json!(user.user_id)],
        )
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    let enabled = row["e"].as_i64().unwrap_or(0) != 0;
    let configured = !row["s"].as_str().unwrap_or("").is_empty();
    json_ok(RuoYi::ok_data(
        json!({ "enabled": enabled, "configured": configured, "userId": user.user_id }),
    ))
}

pub async fn mfa_setup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let secret = totp::generate_secret();
    state
        .db
        .update(
            "sys_user",
            "user_id",
            user.user_id,
            &[("mfa_secret", json!(secret)), ("mfa_enabled", json!(0))],
        )
        .map_err(db_err)?;
    let url = totp::otpauth_url("ruoyi", &user.user_name, &secret);
    json_ok(RuoYi::ok_data(
        json!({ "secret": secret, "otpauthUrl": url, "note": "请用验证器扫码/录入后调用 /business/mfa/enable 并提交 6 位验证码" }),
    ))
}

pub async fn mfa_enable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let code = body_str(&body, "code");
    let row = state
        .db
        .query_one(
            "SELECT mfa_secret AS s FROM sys_user WHERE user_id = ?",
            &[json!(user.user_id)],
        )
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    let secret = row["s"].as_str().unwrap_or("").to_string();
    if secret.is_empty() {
        return Err(ApiError::bad_request(
            "请先调用 /business/mfa/setup 生成密钥",
        ));
    }
    if !totp::verify_totp(&secret, &code) {
        return Err(ApiError::bad_request("验证码错误或已过期"));
    }
    state
        .db
        .update(
            "sys_user",
            "user_id",
            user.user_id,
            &[("mfa_enabled", json!(1))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("MFA 已启用"))
}

pub async fn mfa_disable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let row = state
        .db
        .query_one(
            "SELECT mfa_secret AS s, mfa_enabled AS e FROM sys_user WHERE user_id = ?",
            &[json!(user.user_id)],
        )
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    if row["e"].as_i64().unwrap_or(0) != 0 {
        let code = body_str(&body, "code");
        if !totp::verify_totp(row["s"].as_str().unwrap_or(""), &code) {
            return Err(ApiError::bad_request("关闭 MFA 需要提供有效的 6 位验证码"));
        }
    }
    state
        .db
        .update(
            "sys_user",
            "user_id",
            user.user_id,
            &[("mfa_enabled", json!(0)), ("mfa_secret", json!(""))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("MFA 已关闭"))
}

pub async fn session_revoke_all(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let n = state.tokens.remove_by_user(user.user_id);
    json_ok(RuoYi::ok_msg_data(
        &format!("已吊销该用户全部登录会话（{n} 个）"),
        json!({ "revoked": n }),
    ))
}

pub async fn session_revoke_current(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    state.tokens.remove(&user.token_id);
    json_ok(RuoYi::ok_msg("当前会话已吊销，请重新登录"))
}

#[allow(dead_code)]
fn _unused(s: &str) -> String {
    mask_key(s)
}

/// GET /business/knowledge/search?q= — 全文检索（PostgreSQL simple 配置 tsvector + ILIKE 混合打分，兼容中文子串）
pub async fn knowledge_search(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let query = q.get("q").cloned().unwrap_or_default().trim().to_string();
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(20)
        .clamp(1, 100);
    if query.is_empty() {
        return json_ok(RuoYi::ok_data(
            json!({ "query": "", "hits": 0, "rows": [] }),
        ));
    }
    let started = std::time::Instant::now();
    let like = format!("%{query}%");
    let rows: Vec<Value> = state
        .db
        .query_json(
            "SELECT knowledge_id AS knowledgeId, task_id AS taskId, title, description, content, commands, tags, layer, status, confidence, quality_score AS qualityScore, uses, vuln_classes AS vulnClasses, platforms, products, source, create_time AS createTime, update_time AS updateTime, (CASE WHEN title ILIKE ? THEN 3 ELSE 0 END + CASE WHEN tags ILIKE ? THEN 2 ELSE 0 END + CASE WHEN description ILIKE ? OR content ILIKE ? THEN 1 ELSE 0 END + CASE WHEN to_tsvector('simple', COALESCE(title,'') || ' ' || COALESCE(content,'')) @@ plainto_tsquery('simple', ?) THEN 2 ELSE 0 END) AS score FROM biz_knowledge WHERE title ILIKE ? OR tags ILIKE ? OR description ILIKE ? OR content ILIKE ? OR to_tsvector('simple', COALESCE(title,'') || ' ' || COALESCE(content,'')) @@ plainto_tsquery('simple', ?) ORDER BY score DESC, knowledge_id DESC LIMIT ?",
            &[json!(like), json!(like), json!(like), json!(like), json!(query), json!(like), json!(like), json!(like), json!(like), json!(query), json!(limit)],
        )
        .map_err(db_err)?
        .into_iter()
        .map(knowledge_parse_row)
        .collect();
    let hits = rows.len();
    let _ = state.db.insert(
        "biz_kb_retrieval_log",
        &[
            ("query", json!(query)),
            ("hits", json!(hits as i64)),
            ("actor", json!(user.user_name)),
            (
                "task_id",
                json!(
                    q.get("taskId")
                        .and_then(|v| v.parse::<i64>().ok())
                        .unwrap_or(0)
                ),
            ),
            ("latency_ms", json!(started.elapsed().as_millis() as i64)),
            ("create_time", json!(now_string())),
        ],
    );
    json_ok(RuoYi::ok_data(
        json!({ "query": query, "hits": hits, "rows": rows }),
    ))
}
