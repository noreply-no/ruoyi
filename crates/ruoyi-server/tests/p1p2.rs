//! P1/P2 扩展接口测试：Agent 配置/提示词版本/重置/预览/链路/触发器/可见性/LLM 覆盖、
//! 技能文件树/上传/使用统计/缺失/删除、MCP 刷新与实际调用、SSE 日志/活动流、
//! 漏洞情报 status/config/cancel/probe/EPSS/PoC/nuclei、知识库 stats/facets、
//! 通知元数据/Telegram/限流、报告在线编辑与版本、资源/retune/GC、
//! C2 listener 启停/Payload/会话与任务审批、WebShell 探测/批量/交互/登记资产/审计、出口状态总览。

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_server::build_router;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use tower::ServiceExt;

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn lock_tests() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn test_state() -> (AppState, std::path::PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("ruoyi-p1p2-test-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    db.execute("UPDATE sys_config SET config_value = 'false' WHERE config_key = 'sys.account.captchaEnabled'", &[]).unwrap();
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(v) => b
            .header("Content-Type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, json)
}

async fn login(app: &Router, username: &str, password: &str) -> String {
    let (_, v) = call(
        app,
        Method::POST,
        "/login",
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    assert_eq!(v["code"], 200, "login failed: {v}");
    v["token"].as_str().expect("token").to_string()
}

async fn spawn_mock() -> String {
    let app = Router::new()
        .route("/profile", get(|| async { Json(json!({"code":200,"data":{"user":"alice"}})) }))
        .route("/mcp", post(|Json(body): Json<Value>| async move {
            let method = body["method"].as_str().unwrap_or("");
            match method {
                "tools/list" => Json(json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": { "tools": [
                        { "name": "echo", "description": "回显参数", "inputSchema": { "type": "object" } },
                        { "name": "add", "description": "加法", "inputSchema": { "type": "object" } }
                    ] }
                })),
                "tools/call" => {
                    let name = body["params"]["name"].as_str().unwrap_or("");
                    let args = body["params"]["arguments"].clone();
                    Json(json!({
                        "jsonrpc": "2.0", "id": 1,
                        "result": { "content": [ { "type": "text", "text": format!("{name}:{args}") } ] }
                    }))
                }
                _ => Json(json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32601, "message": "method not found" } })),
            }
        }))
        .route(
            "/sh",
            get(|axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>| async move {
                format!("probe-ok:{}", q.get("cmd").cloned().unwrap_or_default())
            })
            .post(|body: String| async move {
                // 解析 form 编码 cmd=xxx
                let cmd = body
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("cmd="))
                    .map(|v| v.replace("%20", " ").replace('+', " "))
                    .unwrap_or_default();
                format!("exec-ok:{cmd}")
            }),
        )
        .route("/feed.epss.csv", get(|| async { "cve,epss,percentile\nCVE-TEST-0001,0.91,0.99\n" }))
        .route("/pocs.json", get(|| async { Json(json!([{ "cve": "CVE-TEST-0001", "pocUrl": "https://github.com/demo/poc" }])) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{}", addr.port())
}

#[tokio::test]
async fn agents_skills_mcp_and_sse_streams() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let mock = spawn_mock().await;

    // ===== Agent 总览与配置 =====
    let (_, ov) = call(&app, Method::GET, "/business/agents", Some(&token), None).await;
    assert_eq!(ov["code"], 200, "{ov}");
    let keys: Vec<String> = ov["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["agentKey"].as_str().map(|s| s.to_string()))
        .collect();
    for k in ["planner", "worker", "mainagent"] {
        assert!(keys.iter().any(|x| x == k), "missing agent {k}: {ov}");
    }
    let planner = ov["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["agentKey"] == "planner")
        .cloned()
        .unwrap();
    assert!(planner["enabledTools"].is_array(), "{planner}");
    assert!(planner["promptVariables"].is_object(), "{planner}");

    let (_, cfg_put) = call(
        &app,
        Method::PUT,
        "/business/agents/planner/config",
        Some(&token),
        Some(json!({
            "maxTurns": 6, "runSeconds": 180, "webSearch": true, "interactiveShell": true,
            "enabledTools": ["http_request", "search_tools"], "enabledSkills": ["src-acceptance"],
            "enabledMcp": ["mcp-demo"], "promptVariables": {"team": "红队"},
            "wrapup": "结束时输出摘要", "description": "规划者配置测试"
        })),
    )
    .await;
    assert_eq!(cfg_put["code"], 200, "{cfg_put}");
    let d = &cfg_put["data"];
    assert_eq!(d["maxTurns"], 6, "{cfg_put}");
    assert_eq!(d["webSearch"], true, "{cfg_put}");
    assert_eq!(d["interactiveShell"], true, "{cfg_put}");
    assert_eq!(
        d["enabledTools"],
        json!(["http_request", "search_tools"]),
        "{cfg_put}"
    );
    assert_eq!(d["enabledSkills"], json!(["src-acceptance"]), "{cfg_put}");
    assert_eq!(d["enabledMcp"], json!(["mcp-demo"]), "{cfg_put}");
    assert_eq!(d["promptVariables"]["team"], "红队", "{cfg_put}");
    assert_eq!(d["wrapup"], "结束时输出摘要", "{cfg_put}");

    // ===== 提示词保存/版本/预览/链路/重置 =====
    let (_, pp) = call(&app, Method::PUT, "/business/agents/planner/prompt", Some(&token), Some(json!({
        "prompt": "你是 {agent_key}（{team}），日期 {date}，任务 {task_goal}，未定义变量 {unknown_var}。",
        "variables": {"team": "红队"}
    }))).await;
    assert_eq!(pp["code"], 200, "{pp}");
    let ver = pp["data"]["version"].as_i64().unwrap();
    assert!(ver >= 2, "{pp}");
    let (_, pv) = call(
        &app,
        Method::GET,
        "/business/agents/planner/prompt/versions",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(pv["code"], 200, "{pv}");
    assert!(
        pv["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["version"] == ver),
        "{pv}"
    );
    let (_, prev) = call(
        &app,
        Method::POST,
        "/business/agents/planner/prompt/preview",
        Some(&token),
        Some(json!({
            "taskGoal": "验证越权", "taskName": "预览任务", "taskTarget": "http://127.0.0.1:1"
        })),
    )
    .await;
    assert_eq!(prev["code"], 200, "{prev}");
    let rendered = prev["data"]["rendered"].as_str().unwrap();
    assert!(
        rendered.contains("验证越权") && rendered.contains("planner") && rendered.contains("红队"),
        "{prev}"
    );
    assert!(
        prev["data"]["unresolvedVariables"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "unknown_var"),
        "{prev}"
    );
    let (_, chain) = call(
        &app,
        Method::GET,
        "/business/agents/planner/prompt/chain",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(chain["code"], 200, "{chain}");
    assert!(
        chain["data"]["versions"].as_array().unwrap().len() >= 1,
        "{chain}"
    );
    let (_, reset) = call(
        &app,
        Method::POST,
        "/business/agents/planner/prompt/reset",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(reset["code"], 200, "{reset}");
    assert!(
        reset["data"]["prompt"]
            .as_str()
            .unwrap()
            .contains("Planner"),
        "{reset}"
    );

    // ===== 触发器 CRUD 与执行 =====
    let (_, trig) = call(&app, Method::POST, "/business/agents/planner/triggers", Some(&token), Some(json!({
        "name": "授权任务开场提示", "kind": "manual", "conditionExpr": "授权", "actionTemplate": "对任务「{task_name}」先做资产盘点（目标 {task_goal}）", "priority": 5
    }))).await;
    assert_eq!(trig["code"], 200, "{trig}");
    let trig_id = trig["data"]["triggerId"].as_i64().unwrap();
    let (_, bad_trig) = call(
        &app,
        Method::POST,
        "/business/agents/planner/triggers",
        Some(&token),
        Some(json!({
            "name": "非法类型", "kind": "cron", "actionTemplate": "x"
        })),
    )
    .await;
    assert_ne!(
        bad_trig["code"], 200,
        "invalid trigger kind should fail: {bad_trig}"
    );
    let (_, tl) = call(
        &app,
        Method::GET,
        "/business/agents/planner/triggers",
        Some(&token),
        None,
    )
    .await;
    assert!(
        tl["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["triggerId"] == trig_id && t["enabled"] == true),
        "{tl}"
    );
    let (_, te) = call(
        &app,
        Method::PUT,
        &format!("/business/triggers/{trig_id}"),
        Some(&token),
        Some(json!({"name": "授权任务开场提示（改）", "priority": 9})),
    )
    .await;
    assert_eq!(te["code"], 200, "{te}");
    // 建任务后手动触发
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "触发器任务", "target": mock, "goal": "授权验证 /profile", "mode": "mock"
        })),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();
    let (_, run) = call(
        &app,
        Method::POST,
        &format!("/business/agents/planner/triggers/run/{tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(run["code"], 200, "{run}");
    assert_eq!(run["data"]["created"], 1, "{run}");
    let hint_cnt = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND kind = 'trigger'",
            &[json!(tid)],
        )
        .unwrap();
    assert_eq!(hint_cnt, 1);
    let hint = state
        .db
        .query_one(
            "SELECT content FROM biz_task_hint WHERE task_id = ? AND kind = 'trigger'",
            &[json!(tid)],
        )
        .unwrap()
        .unwrap();
    assert!(
        hint["content"].as_str().unwrap().contains("触发器任务"),
        "{hint}"
    );
    let (_, td) = call(
        &app,
        Method::DELETE,
        &format!("/business/triggers/{trig_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(td["code"], 200, "{td}");

    // ===== 可见性与 LLM 路由/覆盖 =====
    let (_, vis) = call(
        &app,
        Method::GET,
        "/business/agents/worker/visibility",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(vis["code"], 200, "{vis}");
    assert!(
        vis["data"]["availableTools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "http_request"),
        "{vis}"
    );
    assert!(
        vis["data"]["availableSkills"].as_array().unwrap().len() >= 30,
        "{vis}"
    );
    let (_, vis_put) = call(
        &app,
        Method::PUT,
        "/business/agents/worker/visibility",
        Some(&token),
        Some(json!({
            "tools": ["http_request", "record_fact"], "skills": ["src-acceptance"], "mcp": []
        })),
    )
    .await;
    assert_eq!(vis_put["code"], 200, "{vis_put}");
    assert_eq!(
        vis_put["data"]["tools"],
        json!(["http_request", "record_fact"]),
        "{vis_put}"
    );
    let (_, vis2) = call(
        &app,
        Method::GET,
        "/business/agents/worker/visibility",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(
        vis2["data"]["enabledTools"],
        json!(["http_request", "record_fact"]),
        "{vis2}"
    );
    // 种子真实化迁移后不再内置 mock 通道，测试自行创建一个离线通道
    let (_, lp) = call(
        &app,
        Method::POST,
        "/business/llm/profile",
        Some(&token),
        Some(json!({
            "profileName": "测试离线通道", "baseUrl": "", "apiKey": "",
            "model": "mock-ruoyi-agent", "status": "0", "isDefault": true, "remark": "p1p2 test"
        })),
    )
    .await;
    assert_eq!(lp["code"], 200, "{lp}");
    let pid = state
        .db
        .query_i64(
            "SELECT COALESCE(MIN(profile_id),0) FROM biz_llm_profile",
            &[],
        )
        .unwrap();
    assert!(pid > 0, "seed should have llm profile");
    let (_, route0) = call(
        &app,
        Method::GET,
        "/business/agents/worker/llm-route",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(route0["code"], 200, "{route0}");
    let (_, ovr) = call(
        &app,
        Method::POST,
        "/business/agents/worker/llm-overrides",
        Some(&token),
        Some(json!({"profileId": pid, "effort": "high", "prompt": "覆盖提示词"})),
    )
    .await;
    assert_eq!(ovr["code"], 200, "{ovr}");
    let (_, route1) = call(
        &app,
        Method::GET,
        "/business/agents/worker/llm-route",
        Some(&token),
        None,
    )
    .await;
    assert!(
        route1["data"]["overrides"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["profileId"] == pid && o["effort"] == "high"),
        "{route1}"
    );
    let (_, ovd) = call(
        &app,
        Method::DELETE,
        &format!("/business/agents/worker/llm-overrides/{pid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ovd["code"], 200, "{ovd}");

    // ===== 技能文件树 / 上传 / 使用统计 / 缺失 / 删除 =====
    let (_, skl) = call(&app, Method::GET, "/business/skills", Some(&token), None).await;
    assert_eq!(skl["code"], 200, "{skl}");
    let skills = skl["data"].as_array().unwrap();
    assert!(skills.len() >= 35, "skills={}", skills.len());
    assert!(
        skills
            .iter()
            .any(|s| s["name"] == "src-acceptance" && s["usage"]["calls"].is_i64()),
        "{skl}"
    );
    // 上传 JSON 多文件
    let (_, up) = call(
        &app,
        Method::POST,
        "/business/skills/upload",
        Some(&token),
        Some(json!({
            "name": "p1-upload-skill",
            "files": [
                { "path": "SKILL.md", "content": "# P1 上传技能\n用于测试技能文件树与上传。" },
                { "path": "scripts/run.sh", "content": "echo hello-skill" }
            ]
        })),
    )
    .await;
    assert_eq!(up["code"], 200, "{up}");
    assert_eq!(up["data"]["files"], 2, "{up}");
    let (_, fl) = call(
        &app,
        Method::GET,
        "/business/skills/p1-upload-skill/files",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(fl["code"], 200, "{fl}");
    let entries = fl["data"]["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["path"] == "SKILL.md" && e["isDir"] == false),
        "{fl}"
    );
    assert!(
        entries
            .iter()
            .any(|e| e["path"] == "scripts" && e["isDir"] == true),
        "{fl}"
    );
    let (_, fr) = call(
        &app,
        Method::GET,
        "/business/skills/p1-upload-skill/files/SKILL.md",
        Some(&token),
        None,
    )
    .await;
    assert!(
        fr["data"]["content"]
            .as_str()
            .unwrap()
            .contains("P1 上传技能"),
        "{fr}"
    );
    let (_, fw) = call(
        &app,
        Method::PUT,
        "/business/skills/p1-upload-skill/files/scripts/run.sh",
        Some(&token),
        Some(json!({"content": "echo updated"})),
    )
    .await;
    assert_eq!(fw["code"], 200, "{fw}");
    let (_, fr2) = call(
        &app,
        Method::GET,
        "/business/skills/p1-upload-skill/files/scripts/run.sh",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(fr2["data"]["content"], "echo updated", "{fr2}");
    let (_, dc) = call(
        &app,
        Method::POST,
        "/business/skills/p1-upload-skill/dirs",
        Some(&token),
        Some(json!({"path": "references"})),
    )
    .await;
    assert_eq!(dc["code"], 200, "{dc}");
    // 路径穿越必须被拒
    let (_, trav) = call(
        &app,
        Method::GET,
        "/business/skills/p1-upload-skill/files/..%2F..%2Fetc%2Fpasswd",
        Some(&token),
        None,
    )
    .await;
    assert_ne!(trav["code"], 200, "traversal should be rejected: {trav}");
    // 元数据 & 使用统计
    let (_, meta) = call(
        &app,
        Method::PUT,
        "/business/skills/p1-upload-skill/meta",
        Some(&token),
        Some(json!({"category": "测试", "description": "上传技能描述"})),
    )
    .await;
    assert_eq!(meta["code"], 200, "{meta}");
    let (_, usg) = call(
        &app,
        Method::GET,
        "/business/skills/p1-upload-skill/usage",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(usg["code"], 200, "{usg}");
    assert_eq!(usg["data"]["totalCalls"], 0, "{usg}");
    // 缺失技能检测
    state
        .db
        .execute(
            "UPDATE biz_agent SET enabled_skills = ? WHERE agent_key = 'worker'",
            &[json!(["src-acceptance", "not-exist-skill"])],
        )
        .unwrap();
    let (_, miss) = call(
        &app,
        Method::GET,
        "/business/skills/missing",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(miss["code"], 200, "{miss}");
    assert!(
        miss["data"]["missing"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["agentKey"] == "worker" && m["skill"] == "not-exist-skill"),
        "{miss}"
    );
    // 删除技能（连同目录）
    let (_, sd) = call(
        &app,
        Method::DELETE,
        "/business/skills/p1-upload-skill",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sd["code"], 200, "{sd}");
    let (_, fl2) = call(
        &app,
        Method::GET,
        "/business/skills/p1-upload-skill/files",
        Some(&token),
        None,
    )
    .await;
    assert_ne!(
        fl2["code"], 200,
        "deleted skill should not be recreated: {fl2}"
    );

    // ===== MCP 刷新与调用 =====
    let (_, mcp_add) = call(&app, Method::POST, "/business/mcp", Some(&token), Some(json!({
        "name": "mock-http-mcp", "transport": "http", "url": format!("{mock}/mcp"), "headers": "{\"X-Test\":\"1\"}"
    }))).await;
    assert_eq!(mcp_add["code"], 200, "{mcp_add}");
    let mid = mcp_add["data"]["serverId"].as_i64().unwrap();
    let (_, mref) = call(
        &app,
        Method::POST,
        &format!("/business/mcp/{mid}/refresh"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(mref["code"], 200, "{mref}");
    assert_eq!(mref["data"]["status"], "ok", "{mref}");
    assert!(mref["data"]["toolCount"].as_i64().unwrap() >= 2, "{mref}");
    let (_, mcall) = call(
        &app,
        Method::POST,
        &format!("/business/mcp/{mid}/call"),
        Some(&token),
        Some(json!({"tool": "echo", "arguments": {"msg": "hi"}})),
    )
    .await;
    assert_eq!(mcall["code"], 200, "{mcall}");
    assert_eq!(mcall["data"]["ok"], true, "{mcall}");
    assert!(
        mcall["data"]["result"].to_string().contains("echo"),
        "{mcall}"
    );
    // stdio 服务：现已支持子进程 JSON-RPC；无有效 MCP 脚本时返回 ok=false + 错误信息（而不是未配置提示）
    let (_, mcp_stdio) = call(
        &app,
        Method::POST,
        "/business/mcp",
        Some(&token),
        Some(json!({"name": "stdio-mcp", "transport": "stdio", "command": "npx"})),
    )
    .await;
    let sid = mcp_stdio["data"]["serverId"].as_i64().unwrap();
    let (_, mcall2) = call(
        &app,
        Method::POST,
        &format!("/business/mcp/{sid}/call"),
        Some(&token),
        Some(json!({"tool": "x"})),
    )
    .await;
    assert_eq!(mcall2["code"], 200, "{mcall2}");
    assert_eq!(mcall2["data"]["ok"], false, "{mcall2}");
    assert_eq!(mcall2["data"]["transport"], "stdio", "{mcall2}");
    assert!(
        mcall2["data"]["error"]
            .as_str()
            .map(|e| !e.is_empty())
            .unwrap_or(false),
        "{mcall2}"
    );

    // ===== SSE 日志流 / 任务活动流 =====
    state.logs.push("info", "p1-test", "hello-sse-log");
    let req = Request::builder()
        .method(Method::GET)
        .uri("/business/logs/stream?since=0")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("text/event-stream")
    );
    let mut body = resp.into_body();
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
        .await
        .expect("logs stream frame timeout")
        .unwrap()
        .unwrap();
    let chunk = String::from_utf8_lossy(&frame.into_data().unwrap()).to_string();
    assert!(
        chunk.contains("event: log") && chunk.contains("hello-sse-log"),
        "chunk={chunk}"
    );
    drop(body);

    // 任务活动流：先写一条活动
    ruoyi_server::engine::record_activity(
        &state,
        tid,
        "p1_stream_test",
        "tester",
        "活动流测试消息",
        json!({"k": 1}),
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/business/task/{tid}/activity/stream?since=0"))
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
        .await
        .expect("activity stream frame timeout")
        .unwrap()
        .unwrap();
    let chunk = String::from_utf8_lossy(&frame.into_data().unwrap()).to_string();
    assert!(
        chunk.contains("event: activity") && chunk.contains("活动流测试消息"),
        "chunk={chunk}"
    );
    drop(body);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn intel_knowledge_notify_report_resource_and_gc() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let mock = spawn_mock().await;

    // ===== 漏洞情报运营 =====
    let (_, st0) = call(
        &app,
        Method::GET,
        "/business/vulnintel/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st0["code"], 200, "{st0}");
    assert_eq!(st0["data"]["config"]["enabled"], true, "{st0}");
    assert!(st0["data"]["counts"]["cves"].as_i64().is_some(), "{st0}");
    let (_, cfgp) = call(&app, Method::PUT, "/business/vulnintel/config", Some(&token), Some(json!({
        "items": { "enabled": true, "epss_enabled": true, "backfill_days": 7, "max_runtime_minutes": 20, "unknown_key": "x" }
    }))).await;
    assert_eq!(cfgp["code"], 200, "{cfgp}");
    let saved: Vec<String> = cfgp["data"]["saved"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect();
    assert!(saved.iter().any(|k| k == "epss_enabled"), "{cfgp}");
    assert!(!saved.iter().any(|k| k == "unknown_key"), "{cfgp}");
    assert_eq!(cfgp["data"]["config"]["epss_enabled"], true, "{cfgp}");
    assert_eq!(cfgp["data"]["config"]["backfill_days"], 7, "{cfgp}");
    let (_, cancel) = call(
        &app,
        Method::POST,
        "/business/vulnintel/sync/cancel",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cancel["code"], 200, "{cancel}");
    let (_, st1) = call(
        &app,
        Method::GET,
        "/business/vulnintel/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st1["data"]["cancelling"], true, "{st1}");
    let (_, probe) = call(
        &app,
        Method::POST,
        "/business/vulnintel/probe",
        Some(&token),
        Some(json!({"url": format!("{mock}/profile")})),
    )
    .await;
    assert_eq!(probe["code"], 200, "{probe}");
    assert_eq!(probe["data"]["ok"], true, "{probe}");
    assert_eq!(probe["data"]["statusCode"], 200, "{probe}");
    // EPSS / PoC 导入（URL 与 entries 两种）
    state
        .db
        .insert(
            "biz_vuln_intel",
            &[
                ("cve", json!("CVE-TEST-0001")),
                ("title", json!("测试漏洞")),
                ("severity", json!("high")),
                ("source", json!("test")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let (_, epss) = call(
        &app,
        Method::POST,
        "/business/vulnintel/epss/import",
        Some(&token),
        Some(json!({"url": format!("{mock}/feed.epss.csv")})),
    )
    .await;
    assert_eq!(epss["code"], 200, "{epss}");
    assert_eq!(epss["data"]["updated"], 1, "{epss}");
    let epss_val = state
        .db
        .query_one(
            "SELECT epss FROM biz_vuln_intel WHERE cve = 'CVE-TEST-0001'",
            &[],
        )
        .unwrap()
        .unwrap()["epss"]
        .as_f64()
        .unwrap();
    assert!((epss_val - 0.91).abs() < 1e-6, "epss={epss_val}");
    let (_, pocs) = call(
        &app,
        Method::POST,
        "/business/vulnintel/pocs/import",
        Some(&token),
        Some(json!({"url": format!("{mock}/pocs.json")})),
    )
    .await;
    assert_eq!(pocs["code"], 200, "{pocs}");
    assert_eq!(pocs["data"]["updated"], 1, "{pocs}");
    let poc_row = state
        .db
        .query_one(
            "SELECT poc_available, poc_url FROM biz_vuln_intel WHERE cve = 'CVE-TEST-0001'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(poc_row["poc_available"], 1, "{poc_row}");
    assert!(
        poc_row["poc_url"]
            .as_str()
            .unwrap()
            .contains("github.com/demo/poc"),
        "{poc_row}"
    );
    let (_, pocs_entries) = call(
        &app,
        Method::POST,
        "/business/vulnintel/pocs/import",
        Some(&token),
        Some(json!({"entries": [{"cve": "CVE-TEST-0001", "pocUrl": "https://example.com/poc2"}]})),
    )
    .await;
    assert_eq!(pocs_entries["code"], 200, "{pocs_entries}");
    let (_, epss_entries) = call(
        &app,
        Method::POST,
        "/business/vulnintel/epss/import",
        Some(&token),
        Some(json!({"entries": [{"cve": "CVE-TEST-0001", "epss": 0.5}]})),
    )
    .await;
    assert_eq!(epss_entries["code"], 200, "{epss_entries}");
    // nuclei 模板同步（不存在目录 → configured false；存在目录 → 入库）
    let (_, nuc0) = call(
        &app,
        Method::POST,
        "/business/vulnintel/nuclei/sync",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(nuc0["code"], 200, "{nuc0}");
    assert_eq!(nuc0["data"]["configured"], false, "{nuc0}");
    let ndir = dir.join("data").join("nuclei-templates").join("cves");
    std::fs::create_dir_all(&ndir).unwrap();
    std::fs::write(
        ndir.join("demo.yaml"),
        "id: demo\ninfo:\n  name: demo\ntags: cve,rce\n",
    )
    .unwrap();
    let (_, nuc1) = call(
        &app,
        Method::POST,
        "/business/vulnintel/nuclei/sync",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(nuc1["code"], 200, "{nuc1}");
    assert_eq!(nuc1["data"]["ok"], true, "{nuc1}");
    assert_eq!(nuc1["data"]["count"], 1, "{nuc1}");
    let (_, st2) = call(
        &app,
        Method::GET,
        "/business/vulnintel/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st2["data"]["counts"]["nucleiTemplates"], 1, "{st2}");
    assert_eq!(st2["data"]["counts"]["epssScored"], 1, "{st2}");
    assert!(
        st2["data"]["counts"]["pocs"].as_i64().unwrap() >= 1,
        "{st2}"
    );

    // ===== 知识库统计 / 分面 =====
    let (_, k1) = call(&app, Method::POST, "/business/knowledge", Some(&token), Some(json!({
        "title": "Java 越权利用要点", "content": "记录越权验证要点", "tags": "java,越权,IDOR", "source": "manual"
    }))).await;
    assert_eq!(k1["code"], 200, "{k1}");
    let (_, k2) = call(&app, Method::POST, "/business/knowledge", Some(&token), Some(json!({
        "title": "Nginx 解析漏洞", "content": "记录解析漏洞", "tags": "nginx,越权", "source": "agent"
    }))).await;
    assert_eq!(k2["code"], 200, "{k2}");
    let (_, kl) = call(
        &app,
        Method::GET,
        "/business/knowledge/list?q=越权",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(kl["code"], 200, "{kl}");
    let (_, ks) = call(
        &app,
        Method::GET,
        "/business/knowledge/stats",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ks["code"], 200, "{ks}");
    assert!(ks["data"]["total"].as_i64().unwrap() >= 2, "{ks}");
    assert!(
        ks["data"]["bySource"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "manual" && s["count"].as_i64().unwrap() >= 1),
        "{ks}"
    );
    assert!(ks["data"]["retrievalCount"].as_i64().unwrap() >= 1, "{ks}");
    assert!(
        ks["data"]["recentRetrieval"].as_array().unwrap().len() >= 1,
        "{ks}"
    );
    let (_, kf) = call(
        &app,
        Method::GET,
        "/business/knowledge/facets",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(kf["code"], 200, "{kf}");
    let facets = kf["data"]["facets"].as_array().unwrap();
    assert!(
        facets
            .iter()
            .any(|f| f["tag"] == "越权" && f["count"].as_i64().unwrap() >= 2),
        "{kf}"
    );

    // ===== 通知元数据 / Telegram / 限流 =====
    let (_, nm) = call(
        &app,
        Method::GET,
        "/business/notify/meta",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(nm["code"], 200, "{nm}");
    assert!(
        nm["data"]["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["kind"] == "telegram"),
        "{nm}"
    );
    let (_, tg) = call(&app, Method::POST, "/business/notify/channel", Some(&token), Some(json!({
        "name": "Telegram 告警", "kind": "telegram",
        "config": {"botToken": "123:abc", "chatId": "-100123", "apiBase": format!("{mock}/telegram")},
        "minIntervalS": 60
    }))).await;
    assert_eq!(tg["code"], 200, "{tg}");
    let chid = tg["data"]["channelId"].as_i64().unwrap();
    let (_, nm2) = call(
        &app,
        Method::GET,
        "/business/notify/meta",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(nm2["data"]["stats"]["channels"], 1, "{nm2}");
    assert_eq!(nm2["data"]["stats"]["enabled"], 1, "{nm2}");
    // 渠道列表带限流字段
    let (_, chl) = call(
        &app,
        Method::GET,
        "/business/notify/channel/list",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(chl["code"], 200, "{chl}");
    assert!(
        chl["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["channelId"] == chid && c["minIntervalS"] == 60),
        "{chl}"
    );
    // 限流：手动设置 last_sent_at 为当前时间，再次派发应入队 queued
    let now = ruoyi_core::time::now_ts();
    state
        .db
        .execute(
            "UPDATE biz_notify_channel SET last_sent_at = ? WHERE channel_id = ?",
            &[json!(now), json!(chid)],
        )
        .unwrap();
    let sent =
        ruoyi_server::routes::platform2::dispatch_notifications(&state, 0, "限流测试", "内容")
            .await
            .unwrap();
    assert_eq!(sent, 0, "rate limited channel should not send");
    let dl = state.db.query_one("SELECT status, error FROM biz_notify_delivery WHERE channel_id = ? ORDER BY delivery_id DESC LIMIT 1", &[json!(chid)]).unwrap().unwrap();
    assert_eq!(dl["status"], "queued", "{dl}");
    assert!(dl["error"].as_str().unwrap().contains("限流"), "{dl}");

    // ===== 报告在线编辑与版本 =====
    let (_, gen_report) = call(
        &app,
        Method::POST,
        "/business/report/generate",
        Some(&token),
        Some(json!({"taskId": 1})),
    )
    .await;
    assert_eq!(gen_report["code"], 200, "{gen_report}");
    let rid = gen_report["data"]["reportId"].as_i64().unwrap();
    let (_, ed) = call(&app, Method::PUT, &format!("/business/report/{rid}"), Some(&token), Some(json!({
        "title": "在线编辑后的报告标题", "content": "# 报告\n\n人工修订内容", "riskLevel": "high", "status": "draft"
    }))).await;
    assert_eq!(ed["code"], 200, "{ed}");
    assert!(ed["data"]["version"].as_i64().unwrap() >= 2, "{ed}");
    let (_, got) = call(
        &app,
        Method::GET,
        &format!("/business/report/{rid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(got["code"], 200, "{got}");
    let rep = &got["data"]["report"].clone();
    let rep_title = rep["title"]
        .as_str()
        .or_else(|| got["data"]["title"].as_str())
        .unwrap_or("");
    assert!(
        rep_title.contains("在线编辑后的报告标题")
            || got["data"].to_string().contains("在线编辑后的报告标题"),
        "{got}"
    );
    assert!(got["data"].to_string().contains("人工修订内容"), "{got}");
    let (_, vers) = call(
        &app,
        Method::GET,
        &format!("/business/report/{rid}/versions"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(vers["code"], 200, "{vers}");
    assert!(vers["data"].as_array().unwrap().len() >= 2, "{vers}");
    let (_, bad_st) = call(
        &app,
        Method::PUT,
        &format!("/business/report/{rid}"),
        Some(&token),
        Some(json!({"status": "archived"})),
    )
    .await;
    assert_ne!(bad_st["code"], 200, "{bad_st}");

    // ===== 资源 / retune / GC =====
    let (_, res0) = call(&app, Method::GET, "/business/resource", Some(&token), None).await;
    assert_eq!(res0["code"], 200, "{res0}");
    assert!(res0["data"]["cpus"].as_i64().unwrap() >= 1, "{res0}");
    assert!(
        res0["data"]["dataDirBytes"].as_i64().unwrap() >= 0,
        "{res0}"
    );
    let (_, res_put) = call(
        &app,
        Method::PUT,
        "/business/resource",
        Some(&token),
        Some(json!({"workers": 4, "concurrencyLimit": 8, "concurrencyEnabled": true})),
    )
    .await;
    assert_eq!(res_put["code"], 200, "{res_put}");
    let (_, res1) = call(&app, Method::GET, "/business/resource", Some(&token), None).await;
    assert_eq!(res1["data"]["workers"], 4, "{res1}");
    assert_eq!(res1["data"]["concurrencyLimit"], 8, "{res1}");
    assert_eq!(res1["data"]["concurrencyEnabled"], true, "{res1}");
    let (_, bad_res) = call(
        &app,
        Method::PUT,
        "/business/resource",
        Some(&token),
        Some(json!({"workers": 999})),
    )
    .await;
    assert_ne!(bad_res["code"], 200, "{bad_res}");
    let (_, retune) = call(
        &app,
        Method::POST,
        "/business/resource/retune",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(retune["code"], 200, "{retune}");
    assert!(retune["data"]["workers"].as_i64().unwrap() >= 1, "{retune}");
    // 写入一条很旧的活动后 GC
    state
        .db
        .insert(
            "biz_activity",
            &[
                ("task_id", json!(1)),
                ("seq", json!(999)),
                ("kind", json!("gc_test")),
                ("actor", json!("tester")),
                ("message", json!("旧活动")),
                ("payload", json!({})),
                ("create_time", json!("2000-01-01 00:00:00")),
            ],
        )
        .unwrap();
    let (_, gc_dry) = call(
        &app,
        Method::POST,
        "/business/gc",
        Some(&token),
        Some(json!({"days": 30, "dryRun": true})),
    )
    .await;
    assert_eq!(gc_dry["code"], 200, "{gc_dry}");
    assert_eq!(gc_dry["data"]["dryRun"], true, "{gc_dry}");
    assert!(
        gc_dry["data"]["candidates"]["activity"].as_i64().unwrap() >= 1,
        "{gc_dry}"
    );
    let old_still = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_activity WHERE create_time = '2000-01-01 00:00:00'",
            &[],
        )
        .unwrap();
    assert_eq!(old_still, 1, "dry-run must not delete");
    let (_, gc_real) = call(
        &app,
        Method::POST,
        "/business/gc",
        Some(&token),
        Some(json!({"days": 30, "dryRun": false})),
    )
    .await;
    assert_eq!(gc_real["code"], 200, "{gc_real}");
    assert!(
        gc_real["data"]["deleted"]["activity"].as_i64().unwrap() >= 1,
        "{gc_real}"
    );
    let old_gone = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_activity WHERE create_time = '2000-01-01 00:00:00'",
            &[],
        )
        .unwrap();
    assert_eq!(old_gone, 0, "gc should delete old activity");
    let gc_log = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_cleanup_log WHERE kind = 'gc'",
            &[],
        )
        .unwrap();
    assert_eq!(gc_log, 1, "gc should log cleanup");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn c2_webshell_and_egress_redteam() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let mock = spawn_mock().await;

    // 建任务（用于 WebShell 登记资产）
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "红队演练任务", "target": mock, "goal": "验证后渗透台账", "mode": "mock"
        })),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();

    // ===== C2 listener 启停 / Payload / 审批 =====
    let (_, lis) = call(
        &app,
        Method::POST,
        "/business/c2n/listeners",
        Some(&token),
        Some(json!({
            "name": "演练 C2", "mode": "manual", "callbackAddr": "http://127.0.0.1:9001/c2"
        })),
    )
    .await;
    assert_eq!(lis["code"], 200, "{lis}");
    let lid = lis["data"]["listenerId"].as_i64().unwrap();
    let (_, start) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/listeners/{lid}/start"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(start["code"], 200, "{start}");
    assert_eq!(start["data"]["status"], "active", "{start}");
    let (_, ll) = call(
        &app,
        Method::GET,
        "/business/c2n/listeners",
        Some(&token),
        None,
    )
    .await;
    assert!(
        ll["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["listenerId"] == lid && l["status"] == "active"),
        "{ll}"
    );
    let (_, bash) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/listeners/{lid}/payload"),
        Some(&token),
        Some(json!({"kind": "bash", "implant": "imp-001", "interval": 5})),
    )
    .await;
    assert_eq!(bash["code"], 200, "{bash}");
    assert!(
        bash["data"]["beaconUrl"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:9001/c2"),
        "{bash}"
    );
    assert!(
        bash["data"]["payload"]
            .as_str()
            .unwrap()
            .contains("BEACON="),
        "{bash}"
    );
    assert!(
        bash["data"]["payload"]
            .as_str()
            .unwrap()
            .contains("imp-001"),
        "{bash}"
    );
    for kind in ["python", "powershell", "http"] {
        let (_, pl) = call(
            &app,
            Method::POST,
            &format!("/business/c2n/listeners/{lid}/payload"),
            Some(&token),
            Some(json!({"kind": kind})),
        )
        .await;
        assert_eq!(pl["code"], 200, "payload {kind}: {pl}");
        assert!(!pl["data"]["payload"].as_str().unwrap().is_empty(), "{pl}");
    }
    let (_, bad_pl) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/listeners/{lid}/payload"),
        Some(&token),
        Some(json!({"kind": "perl"})),
    )
    .await;
    assert_ne!(bad_pl["code"], 200, "{bad_pl}");
    // 会话与任务审批
    let sid = state
        .db
        .insert(
            "biz_c2_session",
            &[
                ("listener_id", json!(lid)),
                ("implant_id", json!("imp-001")),
                ("remote_addr", json!("10.0.0.9")),
                ("status", json!("pending")),
                ("last_seen", json!(ruoyi_core::time::now_string())),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let (_, sappr) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/sessions/{sid}/approve"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sappr["code"], 200, "{sappr}");
    assert_eq!(sappr["data"]["status"], "approved", "{sappr}");
    let srow = state
        .db
        .query_one(
            "SELECT status FROM biz_c2_session WHERE session_id = ?",
            &[json!(sid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(srow["status"], "approved");
    let (_, t1) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/sessions/{sid}/tasks"),
        Some(&token),
        Some(json!({"command": "whoami"})),
    )
    .await;
    assert_eq!(t1["code"], 200, "{t1}");
    let task1 = t1["data"]["taskId"].as_i64().unwrap();
    let (_, tappr) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/tasks/{task1}/approve"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(tappr["code"], 200, "{tappr}");
    assert_eq!(tappr["data"]["status"], "approved", "{tappr}");
    let trow = state
        .db
        .query_one(
            "SELECT status, approved_by FROM biz_c2_task WHERE task_id = ?",
            &[json!(task1)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(trow["status"], "approved");
    assert_eq!(trow["approved_by"], "admin");
    let (_, t2) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/sessions/{sid}/tasks"),
        Some(&token),
        Some(json!({"command": "id"})),
    )
    .await;
    let task2 = t2["data"]["taskId"].as_i64().unwrap();
    let (_, tcancel) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/tasks/{task2}/cancel"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(tcancel["code"], 200, "{tcancel}");
    let trow2 = state
        .db
        .query_one(
            "SELECT status FROM biz_c2_task WHERE task_id = ?",
            &[json!(task2)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(trow2["status"], "cancelled");
    let (_, stop) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/listeners/{lid}/stop"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(stop["code"], 200, "{stop}");
    assert_eq!(stop["data"]["status"], "disabled", "{stop}");

    // ===== WebShell 台账：探测 / 批量探测 / 交互 / 登记资产 / 审计 =====
    let (_, ws_add) = call(&app, Method::POST, "/business/webshells", Some(&token), Some(json!({
        "name": "演练站点 shell", "url": format!("{mock}/sh"), "kind": "php", "taskId": tid, "note": "测试台账"
    }))).await;
    assert_eq!(ws_add["code"], 200, "{ws_add}");
    let wid = ws_add["data"]["webshellId"].as_i64().unwrap();
    let (_, probe) = call(
        &app,
        Method::POST,
        &format!("/business/webshells/{wid}/probe"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(probe["code"], 200, "{probe}");
    assert_eq!(probe["data"]["ok"], true, "{probe}");
    assert_eq!(probe["data"]["status"], "alive", "{probe}");
    assert_eq!(probe["data"]["statusCode"], 200, "{probe}");
    let (_, probe_all) = call(
        &app,
        Method::POST,
        "/business/webshells/probe-all",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(probe_all["code"], 200, "{probe_all}");
    assert_eq!(probe_all["data"]["total"], 1, "{probe_all}");
    assert_eq!(probe_all["data"]["alive"], 1, "{probe_all}");
    let (_, exec) = call(
        &app,
        Method::POST,
        &format!("/business/webshells/{wid}/exec"),
        Some(&token),
        Some(json!({"command": "whoami", "param": "cmd"})),
    )
    .await;
    assert_eq!(exec["code"], 200, "{exec}");
    assert_eq!(exec["data"]["ok"], true, "{exec}");
    assert!(
        exec["data"]["output"]
            .as_str()
            .unwrap()
            .contains("exec-ok:whoami"),
        "{exec}"
    );
    let (_, bad_exec) = call(
        &app,
        Method::POST,
        &format!("/business/webshells/{wid}/exec"),
        Some(&token),
        Some(json!({"command": "  "})),
    )
    .await;
    assert_ne!(bad_exec["code"], 200, "{bad_exec}");
    // 审计时间线：probe x2 + exec x1
    let (_, audit) = call(
        &app,
        Method::GET,
        &format!("/business/webshells/{wid}/audit"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(audit["code"], 200, "{audit}");
    let acts: Vec<String> = audit["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        acts.iter().filter(|a| *a == "probe").count() >= 2,
        "{audit}"
    );
    assert!(acts.iter().any(|a| a == "exec"), "{audit}");
    // 登记为任务资产（幂等）
    let (_, reg) = call(
        &app,
        Method::POST,
        &format!("/business/webshells/{wid}/register-asset"),
        Some(&token),
        Some(json!({"taskId": tid})),
    )
    .await;
    assert_eq!(reg["code"], 200, "{reg}");
    let asset_id = reg["data"]["assetId"].as_i64().unwrap();
    assert!(asset_id > 0, "{reg}");
    let (_, reg2) = call(
        &app,
        Method::POST,
        &format!("/business/webshells/{wid}/register-asset"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        reg2["data"]["assetId"], asset_id,
        "register asset should be idempotent: {reg2}"
    );
    let (_, assets) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/assets"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        assets["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["assetId"] == asset_id && a["service"] == "webshell"),
        "{assets}"
    );
    let (_, audit2) = call(
        &app,
        Method::GET,
        &format!("/business/webshells/{wid}/audit"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        audit2["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "register_asset"),
        "{audit2}"
    );

    // ===== 出口状态总览 =====
    let (_, eg) = call(
        &app,
        Method::GET,
        "/business/egress/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(eg["code"], 200, "{eg}");
    let d = &eg["data"];
    for k in [
        "activeEgressId",
        "sshEgress",
        "proxyPool",
        "tunnels",
        "listeners",
        "sshCapability",
    ] {
        assert!(!d[k].is_null(), "egress status missing {k}: {eg}");
    }
    assert!(d["proxyPool"]["total"].as_i64().is_some(), "{eg}");

    let _ = std::fs::remove_dir_all(&dir);
}
