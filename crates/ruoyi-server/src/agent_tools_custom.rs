//! 自定义工具（`biz_custom_tool`）的 Schema 生成与真实执行实现（作为 `agent_tools` 的子模块）。
//!
//! 支持三种类型（kind）：
//! - `http`：模板渲染 URL/method/headers/body 后走与 `http_request` 完全一致的 scope / 拦截 /
//!   审批 / Program Profile / 并发 / 代理 / Cookie / 流量落库管线；
//! - `command`（或 `shell`）：模板渲染命令后走与 `bash` 一致的拦截、蜜罐防线、OPSEC、横向守卫、
//!   沙箱/真实子进程执行与审计管线（保留真实 return_code）；
//! - `script`（或 `python`）：写入任务工作目录脚本文件，通过真实解释器执行；自动提供
//!   `RUOYI_INPUT`（脚本内容若为 Python）与 `{{input}}` / `{{key}}` 模板替换。

use super::*;

#[derive(Clone, Debug)]
pub struct CustomToolDef {
    pub name: String,
    pub kind: String,
    pub description: String,
    pub definition: Value,
}

fn custom_name_ok(name: &str) -> bool {
    let n = name.trim();
    let all_chars_ok = n
        .chars()
        .all(crate::agent_contract::custom_tool_name_char_ok);
    crate::agent_contract::custom_tool_name_ok_flags(n.len(), all_chars_ok)
}

/// 内建工具名缓存（用于防止自定义工具覆盖平台内建工具）。
pub fn builtin_tool_names() -> &'static std::collections::BTreeSet<String> {
    static SET: std::sync::OnceLock<std::collections::BTreeSet<String>> =
        std::sync::OnceLock::new();
    SET.get_or_init(|| {
        let mut s: std::collections::BTreeSet<String> = domain_tool_specs()
            .iter()
            .filter_map(|t| t.pointer("/function/name").and_then(|v| v.as_str()))
            .map(|x| x.to_string())
            .collect();
        for extra in ["bash", "mcp_call", "mcp_describe", "refresh_mcp"] {
            s.insert(extra.to_string());
        }
        s
    })
}

fn parse_definition(raw: &Value) -> Value {
    match raw {
        Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| json!({})),
        other if other.is_object() => other.clone(),
        _ => json!({}),
    }
}

/// 生成启用中的自定义工具 OpenAI function specs（与内建工具同名时跳过内建冲突项）。
pub fn custom_tool_specs(state: &AppState) -> Vec<Value> {
    let rows = state
        .db
        .query_json(
            "SELECT name, description, kind, definition FROM biz_custom_tool WHERE enabled = 1 ORDER BY tool_id",
            &[],
        )
        .unwrap_or_default();
    let mut seen: std::collections::BTreeSet<String> = builtin_tool_names().clone();
    let mut out = Vec::new();
    for r in rows {
        let name = r["name"].as_str().unwrap_or("").trim().to_string();
        if !custom_name_ok(&name) || !seen.insert(name.clone()) {
            continue;
        }
        let kind = r["kind"].as_str().unwrap_or("http").trim().to_lowercase();
        let description = r["description"].as_str().unwrap_or("").trim().to_string();
        let def = parse_definition(&r["definition"]);
        let parameters = custom_parameters(&kind, &def);
        out.push(json!({
            "type": "function",
            "function": {
                "name": name,
                "description": if description.is_empty() {
                    format!("自定义工具（{kind}）")
                } else {
                    description
                },
                "parameters": parameters,
            }
        }));
    }
    out
}

fn custom_parameters(kind: &str, def: &Value) -> Value {
    for key in ["parameters", "inputSchema", "input_schema"] {
        if let Some(p) = def.get(key).filter(|p| p.is_object()) {
            let mut p = p.clone();
            if p.get("type").is_none() {
                p["type"] = json!("object");
            }
            return p;
        }
    }
    let mut props = json!({
        "input": {"type": "string", "description": "自定义工具输入（可填充模板 {{input}}，脚本内也可读 RUOYI_INPUT）"},
        "timeout_s": {"type": "integer", "description": "超时秒数（默认 30，最大 120）"},
        "approval_id": {"type": "integer", "description": "审批票据 ID（审批动作批准后重试使用）"}
    });
    let mut required: Vec<&str> = Vec::new();
    match kind {
        "http" => {
            props["method"] = json!({"type": "string", "description": "覆盖默认 HTTP 方法"});
            props["url"] = json!({"type": "string", "description": "覆盖或提供目标 URL（支持 {{input}} 等模板）"});
            props["headers"] = json!({"type": "object", "description": "附加请求头"});
            props["body"] = json!({"type": "string", "description": "请求体（支持模板）"});
            if def
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                required.push("url");
            }
        }
        "command" | "shell" => {
            props["command"] =
                json!({"type": "string", "description": "命令（未在 definition 固定时必填）"});
            if def
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                required.push("command");
            }
        }
        _ => {}
    }
    json!({"type": "object", "properties": props, "required": required})
}

pub fn all_custom_tool_names(state: &AppState) -> Vec<String> {
    state
        .db
        .query_json("SELECT DISTINCT name FROM biz_custom_tool", &[])
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r["name"].as_str().map(|s| s.trim().to_string()))
        .filter(|s| custom_name_ok(s))
        .collect()
}

pub fn validate_custom_tool_input(
    name: &str,
    kind: &str,
    definition: &Value,
) -> Result<(), String> {
    if !custom_name_ok(name) {
        return Err("工具名仅允许 1-64 位字母/数字/下划线/中划线".into());
    }
    if builtin_tool_names().contains(name.trim()) {
        return Err(format!("自定义工具名「{name}」与内建工具冲突"));
    }
    if !matches!(
        kind.trim().to_lowercase().as_str(),
        "http" | "command" | "shell" | "script" | "python"
    ) {
        return Err("kind 仅支持 http / command / script".into());
    }
    if !definition.is_object() {
        return Err("definition 必须是 JSON 对象".into());
    }
    let k = kind.trim().to_lowercase();
    if k == "http" {
        let url = definition.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if url.trim().is_empty() {
            return Err(
                "http 类型 definition.url 不能为空（可在工具参数中提供 url 或模板）".into(),
            );
        }
    }
    if matches!(k.as_str(), "command" | "shell") {
        let cmd = definition
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if cmd.trim().is_empty() {
            return Err("command 类型 definition.command 不能为空".into());
        }
    }
    Ok(())
}

pub(crate) fn lookup_custom_tool(state: &AppState, name: &str) -> Option<CustomToolDef> {
    let name = name.trim();
    if !custom_name_ok(name) || builtin_tool_names().contains(name) {
        return None;
    }
    let row = state
        .db
        .query_one(
            "SELECT description, kind, definition FROM biz_custom_tool WHERE name = ? AND enabled = 1 ORDER BY tool_id LIMIT 1",
            &[json!(name)],
        )
        .ok()
        .flatten()?;
    let kind = row["kind"].as_str().unwrap_or("http").trim().to_lowercase();
    let kind = match kind.as_str() {
        "command" | "shell" => "command".to_string(),
        "script" | "python" => "script".to_string(),
        _ => kind,
    };
    Some(CustomToolDef {
        name: name.to_string(),
        kind,
        description: row["description"].as_str().unwrap_or("").to_string(),
        definition: parse_definition(&row["definition"]),
    })
}

fn render_template(tpl: &str, args: &Value) -> String {
    let mut out = tpl.to_string();
    let input_str = match args.get("input") {
        Some(Value::String(s)) => s.clone(),
        Some(v) if !v.is_null() => v.to_string(),
        _ => String::new(),
    };
    out = out
        .replace("{{input}}", &input_str)
        .replace("{{ input }}", &input_str);
    if let Some(map) = args.as_object() {
        for (k, v) in map {
            let s = match v {
                Value::String(s) => s.clone(),
                other if !other.is_null() => other.to_string(),
                _ => String::new(),
            };
            out = out.replace(&format!("{{{{{k}}}}}"), &s);
            out = out.replace(&format!("{{{{ {k} }}}}"), &s);
        }
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

impl AgentToolExecutor {
    /// 供管理端 `custom_tool_test` 直接真实执行自定义工具（跳过 Agent 白名单门禁，但仍完整执行
    /// scope / 拦截 / 审批 / 蜜罐防线 / OPSEC / 审计）。返回带 `returnCode` 的结果 Value。
    pub async fn test_custom_tool(&self, custom: &CustomToolDef, args: &Value) -> Value {
        let call_id = format!("custom-test-{}", now_millis());
        let started = Instant::now();
        let receipt = self
            .run_custom_tool_inner(&call_id, &custom.name, custom, args)
            .await;
        if !matches!(custom.kind.as_str(), "command" | "script") {
            self.audit(
                &custom.name,
                args,
                &receipt.stdout,
                if receipt.return_code == 0 {
                    "ok"
                } else {
                    "error"
                },
                started.elapsed().as_millis() as u64,
            );
        }
        json!({
            "ok": receipt.return_code == 0,
            "returnCode": receipt.return_code,
            "stdout": crate::context::truncate_bytes(&receipt.stdout, 6000),
            "stderr": crate::context::truncate_bytes(&receipt.stderr, 4000),
            "kind": custom.kind,
            "tool": custom.name
        })
    }

    pub(super) async fn run_custom_tool(
        &self,
        call_id: &str,
        tool: &str,
        custom: &CustomToolDef,
        args: &Value,
        started: Instant,
    ) -> Receipt {
        let receipt = self
            .run_custom_tool_inner(call_id, tool, custom, args)
            .await;
        if !matches!(custom.kind.as_str(), "command" | "script") {
            self.audit(
                tool,
                args,
                &format!(
                    "rc={} stdout={} stderr={}",
                    receipt.return_code, receipt.stdout, receipt.stderr
                ),
                if receipt.return_code == 0 {
                    "ok"
                } else {
                    "error"
                },
                started.elapsed().as_millis() as u64,
            );
        }
        receipt
    }

    async fn run_custom_tool_inner(
        &self,
        call_id: &str,
        tool: &str,
        custom: &CustomToolDef,
        args: &Value,
    ) -> Receipt {
        let start = Instant::now();
        let def = &custom.definition;
        match custom.kind.as_str() {
            "http" => {
                let url = {
                    let u = render_template(def["url"].as_str().unwrap_or(""), args);
                    let u = u.trim();
                    if u.is_empty() {
                        a_str(args, "url").trim().to_string()
                    } else {
                        u.to_string()
                    }
                };
                let url = if url.trim().is_empty() {
                    render_template(&a_str(args, "url"), args)
                } else {
                    url
                };
                if url.trim().is_empty() {
                    return Receipt::new(
                        call_id,
                        tool,
                        args,
                        1,
                        "",
                        "自定义 HTTP 工具缺少 url",
                        start.elapsed().as_millis() as u64,
                    );
                }
                let method = {
                    let m = a_str(args, "method");
                    if m.trim().is_empty() {
                        render_template(def["method"].as_str().unwrap_or("GET"), args)
                            .to_uppercase()
                    } else {
                        render_template(&m, args).to_uppercase()
                    }
                };
                let mut headers = serde_json::Map::new();
                if let Some(hm) = def.get("headers").and_then(|h| h.as_object()) {
                    for (k, v) in hm {
                        if let Some(vs) = v.as_str() {
                            headers.insert(k.clone(), json!(render_template(vs, args)));
                        }
                    }
                }
                let timeout_arg = a_i64(args, "timeout_s");
                let timeout_s = if timeout_arg > 0 {
                    timeout_arg
                } else {
                    a_i64(def, "timeout_s")
                };
                let mut req_args = json!({
                    "method": method,
                    "url": url,
                    "headers": Value::Object(headers),
                    "timeout_s": timeout_s,
                });
                if let Some(ha) = args.get("headers").and_then(|h| h.as_object()) {
                    let obj = req_args["headers"].as_object_mut().unwrap();
                    for (k, v) in ha {
                        if let Some(s) = v.as_str() {
                            obj.insert(k.clone(), json!(s));
                        } else {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                }
                let body = if args.get("body").map(|v| !v.is_null()).unwrap_or(false) {
                    render_template(&a_str(args, "body"), args)
                } else {
                    match def.get("body") {
                        Some(Value::String(s)) => render_template(s, args),
                        Some(other) if !other.is_null() => other.to_string(),
                        _ => String::new(),
                    }
                };
                let body = if body.is_empty()
                    && !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
                    && args.get("input").map(|v| v.is_string()).unwrap_or(false)
                {
                    a_str(args, "input")
                } else {
                    body
                };
                if !body.is_empty() {
                    req_args["body"] = json!(body);
                }
                for k in ["session", "approval_id", "evidence_role"] {
                    if let Some(v) = args.get(k) {
                        req_args[k] = v.clone();
                    }
                }
                match self.tool_http_request(&req_args).await {
                    Ok(out) => Receipt::new(
                        call_id,
                        tool,
                        args,
                        0,
                        &out,
                        "",
                        start.elapsed().as_millis() as u64,
                    ),
                    Err(e) => Receipt::new(
                        call_id,
                        tool,
                        args,
                        1,
                        "",
                        &e,
                        start.elapsed().as_millis() as u64,
                    ),
                }
            }
            "command" => {
                let raw = def["command"].as_str().unwrap_or("");
                let base = if raw.trim().is_empty() {
                    a_str(args, "command")
                } else {
                    raw.to_string()
                };
                let cmd = render_template(&base, args);
                if cmd.trim().is_empty() {
                    return Receipt::new(
                        call_id,
                        tool,
                        args,
                        1,
                        "",
                        "自定义 command 工具缺少命令模板",
                        start.elapsed().as_millis() as u64,
                    );
                }
                let t_arg = a_i64(args, "timeout_s");
                let timeout_s = (if t_arg > 0 {
                    t_arg
                } else {
                    a_i64(def, "timeout_s").max(30)
                })
                .clamp(1, 120) as u64;
                let shell_args = json!({
                    "command": cmd,
                    "timeout_s": timeout_s,
                    "approval_id": args.get("approval_id").cloned().unwrap_or(Value::Null)
                });
                // 复用完整 bash 防护链（拦截 / 蜜罐防线 / OPSEC / 横向守卫 / 沙箱或真实子进程），
                // 但不在这里审计（由外层 run_custom_tool 统一以自定义工具名审计一次）。
                // run_shell_core 内部已完成审计（tool 名为自定义工具名）
                self.run_shell_core(call_id, tool, &shell_args, &cmd, timeout_s)
                    .await
            }
            "script" => {
                let raw_script = def["script"]
                    .as_str()
                    .or_else(|| def["code"].as_str())
                    .unwrap_or("");
                if raw_script.trim().is_empty() {
                    return Receipt::new(
                        call_id,
                        tool,
                        args,
                        1,
                        "",
                        "自定义 script 工具 definition.script 不能为空",
                        start.elapsed().as_millis() as u64,
                    );
                }
                let script_text = render_template(raw_script, args);
                let interp = {
                    let s = a_str(def, "interpreter");
                    if s.is_empty() {
                        if cfg!(windows) {
                            "python".to_string()
                        } else {
                            "python3".to_string()
                        }
                    } else {
                        s.to_lowercase()
                    }
                };
                let dir = self.workdir.join("custom-tools");
                if let Err(e) = std::fs::create_dir_all(&dir) {
                    return Receipt::new(
                        call_id,
                        tool,
                        args,
                        1,
                        "",
                        &format!("创建工作目录失败：{e}"),
                        start.elapsed().as_millis() as u64,
                    );
                }
                let (ext, run_cmd) = match interp.as_str() {
                    "bash" | "sh" => {
                        let b = if interp == "bash" { "bash" } else { "sh" };
                        ("sh", format!("{b} \"{{SCRIPT_PATH}}\""))
                    }
                    "powershell" | "pwsh" => (
                        "ps1",
                        "powershell -NoProfile -ExecutionPolicy Bypass -File \"{SCRIPT_PATH}\""
                            .to_string(),
                    ),
                    "python3" => ("py", "python3 \"{SCRIPT_PATH}\"".to_string()),
                    _ => {
                        let py = if cfg!(windows) { "python" } else { "python3" };
                        ("py", format!("{py} \"{{SCRIPT_PATH}}\""))
                    }
                };
                let final_path = dir.join(format!(
                    "{}-{}-{}.{}",
                    custom.name.replace('-', "_"),
                    self.task_id,
                    now_millis(),
                    ext
                ));
                let content = if ext == "py" {
                    let input_bytes = match args.get("input") {
                        Some(Value::String(s)) => serde_json::to_string(s)
                            .unwrap_or_else(|_| "\"\"".to_string())
                            .into_bytes(),
                        Some(v) if !v.is_null() => v.to_string().into_bytes(),
                        _ => b"null".to_vec(),
                    };
                    format!(
                        "import json as _ruoyi_json, base64 as _ruoyi_b64\nRUOYI_INPUT = _ruoyi_json.loads(_ruoyi_b64.b64decode(\"{}\").decode(\"utf-8\"))\n\n{}",
                        base64_encode(&input_bytes),
                        script_text
                    )
                } else {
                    script_text
                };
                if let Err(e) = std::fs::write(&final_path, content) {
                    return Receipt::new(
                        call_id,
                        tool,
                        args,
                        1,
                        "",
                        &format!("写入脚本文件失败：{e}"),
                        start.elapsed().as_millis() as u64,
                    );
                }
                let script_path_str = final_path.display().to_string();
                let cmd = run_cmd.replace("{SCRIPT_PATH}", &script_path_str);
                let t_arg = a_i64(args, "timeout_s");
                let timeout_s = (if t_arg > 0 {
                    t_arg
                } else {
                    a_i64(def, "timeout_s").max(30)
                })
                .clamp(1, 120) as u64;
                let shell_args = json!({
                    "command": cmd,
                    "timeout_s": timeout_s,
                    "approval_id": args.get("approval_id").cloned().unwrap_or(Value::Null)
                });
                let mut receipt = self
                    .run_shell_core(call_id, tool, &shell_args, &cmd, timeout_s)
                    .await;
                let _ = std::fs::remove_file(&final_path);
                receipt.stdout.push_str(&format!(
                    "\n[custom_script] 退出码={} 脚本={}",
                    receipt.return_code, script_path_str
                ));
                receipt
            }
            other => Receipt::new(
                call_id,
                tool,
                args,
                1,
                "",
                &format!("不支持的自定义工具类型：{other}"),
                start.elapsed().as_millis() as u64,
            ),
        }
    }
}
