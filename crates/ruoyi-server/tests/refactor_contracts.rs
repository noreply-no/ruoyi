//! 重构契约守卫层集成测试（覆盖 11 项问题修复）：
//! - P0：自定义工具真实执行闭环、运行期白名单鉴权（Schema/执行一致性）、stdio MCP 长连接池与失败错误码；
//! - P1：Planner/MainAgent 真实工具循环、专家路由打分与 `@agent_key` 指派、技能绑定边界与 `mcps:` 解锁归属、
//!   `run_seconds` 超时预算（harness 单元测试覆盖）、工具覆写（启用/描述/默认值）、`search_tools` 延迟解锁与全量 Schema、
//!   MCP 工具参数发现（`mcp_describe`/`refresh_mcp`）与创建/更新自动刷新；
//! - P2：种子幽灵工具名清理与幂等修复、Agent 可见性 API 校验、管理端系统工具清单/覆写。

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::{any, post};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_core::time::now_string;
use ruoyi_domain::{Intent, Task};
use ruoyi_harness::ToolExecutor;
use ruoyi_server::agent_tools::AgentToolExecutor;
use ruoyi_server::build_router;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_tests() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_state() -> (AppState, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-refactor-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    db.execute(
        "UPDATE sys_config SET config_value = 'false' WHERE config_key = 'sys.account.captchaEnabled'",
        &[],
    )
    .unwrap();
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

async fn login_admin(app: &Router) -> String {
    let (_, v) = call(
        app,
        Method::POST,
        "/login",
        None,
        Some(json!({ "username": "admin", "password": "admin123" })),
    )
    .await;
    assert_eq!(v["code"], 200, "login failed: {v}");
    v["token"].as_str().expect("token").to_string()
}

fn python_cmd() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

fn spec_names(specs: &[Value]) -> Vec<String> {
    specs
        .iter()
        .filter_map(|t| {
            t.pointer("/function/name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .collect()
}

fn spec_by_name<'a>(specs: &'a [Value], name: &str) -> Option<&'a Value> {
    specs
        .iter()
        .find(|t| t.pointer("/function/name").and_then(|v| v.as_str()) == Some(name))
}

fn make_exec(
    state: &AppState,
    task_id: i64,
    actor: &str,
    dir: &std::path::Path,
) -> AgentToolExecutor {
    let workdir = dir.join("data").join("tasks").join(task_id.to_string());
    std::fs::create_dir_all(&workdir).unwrap();
    AgentToolExecutor::new(state.clone(), task_id, workdir, actor.into(), 0, true)
}

struct HttpMock {
    base: String,
}

/// 本地 HTTP mock：`/echo` 支持任意方法，返回 `method=<M> hdr=<X-Custom> body=<body>`。
async fn spawn_http_mock() -> HttpMock {
    let app = Router::new().route(
        "/echo",
        any(
            |method: Method, headers: HeaderMap, body: String| async move {
                let hdr = headers
                    .get("x-custom")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                format!("method={method} hdr={hdr} body={body}")
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    HttpMock {
        base: format!("http://127.0.0.1:{}", addr.port()),
    }
}

fn write_mcp_python_server(dir: &std::path::Path, file_name: &str, tool_name: &str) -> PathBuf {
    let path = dir.join(file_name);
    let script = format!(
        r#"import sys, json
count = 0
TOOL = "{tool_name}"
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        req = json.loads(line)
    except Exception:
        continue
    mid = req.get("id")
    method = req.get("method", "")
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"protocolVersion": "2024-11-05", "capabilities": {{}}, "serverInfo": {{"name": "test", "version": "1"}}}}}}), flush=True)
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        tools = [
            {{"name": TOOL, "description": "increment counter", "inputSchema": {{"type": "object", "properties": {{"step": {{"type": "integer"}}}}}}}},
            {{"name": "fail", "description": "always fails", "inputSchema": {{"type": "object", "properties": {{}}}}}},
        ]
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"tools": tools}}}}), flush=True)
    elif method == "tools/call":
        params = req.get("params") or {{}}
        name = params.get("name")
        args = params.get("arguments") or {{}}
        if name == TOOL:
            count += 1
            step = int(args.get("step", 1) or 1)
            count += step - 1
            print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"content": [{{"type": "text", "text": "count=%d" % count}}], "isError": False}}}}), flush=True)
        elif name == "fail":
            print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"content": [{{"type": "text", "text": "boom"}}], "isError": True}}}}), flush=True)
        else:
            print(json.dumps({{"jsonrpc": "2.0", "id": mid, "error": {{"code": -32601, "message": "unknown tool"}}}}), flush=True)
    elif mid is not None:
        print(json.dumps({{"jsonrpc": "2.0", "id": mid, "error": {{"code": -32601, "message": "unknown method"}}}}), flush=True)
"#
    );
    std::fs::write(&path, script).unwrap();
    path
}

fn insert_mcp_row(state: &AppState, name: &str, script: &std::path::Path, visibility: &str) -> i64 {
    state
        .db
        .insert(
            "biz_mcp_server",
            &[
                ("name", json!(name)),
                ("transport", json!("stdio")),
                ("command", json!(python_cmd())),
                (
                    "args",
                    json!(json!([script.display().to_string()]).to_string()),
                ),
                ("enabled", json!(1)),
                ("status", json!("configured")),
                ("tools", json!("[]")),
                ("visibility_agents", json!(visibility)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap()
}

/// RAII 环境变量守卫：测试结束/恐慌时自动恢复原值，避免污染同进程其他测试。
struct EnvGuard {
    key: &'static str,
    old: Option<String>,
}

impl EnvGuard {
    fn set(key: &'static str, val: &str) -> Self {
        let old = std::env::var(key).ok();
        // SAFETY: 测试在 TEST_LOCK 串行区内运行。
        unsafe { std::env::set_var(key, val) };
        Self { key, old }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        // SAFETY: 测试在 TEST_LOCK 串行区内运行。
        unsafe {
            match &self.old {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }
}

#[tokio::test]
async fn t1_seed_whitelist_validation_and_search_tools() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login_admin(&app).await;

    // 1) 种子 Agent 工具名全部合法（无幽灵名/拼写错误）
    let known: BTreeSet<String> = ruoyi_server::agent_tools::builtin_tool_names()
        .iter()
        .cloned()
        .chain(std::iter::once("search_tools".to_string()))
        .collect();
    let rows = state
        .db
        .query_json("SELECT agent_key, tools, enabled_tools FROM biz_agent", &[])
        .unwrap();
    for r in &rows {
        let key = r["agent_key"].as_str().unwrap_or("");
        for col in ["tools", "enabled_tools"] {
            let list: Vec<String> = match &r[col] {
                Value::String(s) => serde_json::from_str(s).unwrap_or_default(),
                Value::Array(a) => a
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
                _ => Vec::new(),
            };
            for name in &list {
                assert!(
                    known.contains(name),
                    "agent {key} {col} contains invalid tool name: {name}"
                );
            }
        }
    }

    // 2) 老库幽灵工具名幂等修复
    state
        .db
        .execute(
            "UPDATE biz_agent SET tools = '[\"add_scope\",\"record_goal\",\"generate_report\",\"bash\"]', enabled_tools = '[\"record_finding\",\"render_finding_detail\",\"send_message\"]' WHERE agent_key = 'retester'",
            &[],
        )
        .unwrap();
    state
        .db
        .execute(
            "UPDATE biz_agent SET tools = '[\"generate_report\"]', enabled_tools = '[]' WHERE agent_key = 'reporter'",
            &[],
        )
        .unwrap();
    seed_all(&state.db).unwrap();
    let retester = state
        .db
        .query_one(
            "SELECT tools, enabled_tools FROM biz_agent WHERE agent_key = 'retester'",
            &[],
        )
        .unwrap()
        .unwrap();
    let r_tools: Vec<String> = serde_json::from_str(retester["tools"].as_str().unwrap()).unwrap();
    let r_enabled: Vec<String> =
        serde_json::from_str(retester["enabled_tools"].as_str().unwrap()).unwrap();
    assert_eq!(r_tools, vec!["add_task_scope", "set_goals", "bash"]);
    assert_eq!(r_enabled, vec!["report_finding", "send_message"]);
    let reporter = state
        .db
        .query_one(
            "SELECT tools, enabled_tools FROM biz_agent WHERE agent_key = 'reporter'",
            &[],
        )
        .unwrap()
        .unwrap();
    let rep_enabled: Vec<String> =
        serde_json::from_str(reporter["enabled_tools"].as_str().unwrap()).unwrap();
    assert!(
        !rep_enabled.is_empty(),
        "reporter should get valid default tools"
    );
    assert!(rep_enabled.iter().all(|n| known.contains(n)));

    // 3) 运行期白名单：Schema 与执行同一集合来源，且非空白名单无「回退全量」
    state
        .db
        .execute(
            "UPDATE biz_agent SET enabled_tools = '[\"http_request\"]', tools = '[\"http_request\"]' WHERE agent_key = 'worker'",
            &[],
        )
        .unwrap();
    let specs = ruoyi_server::routes::p1::agent_tool_specs(&state, "worker");
    let names = spec_names(&specs);
    assert!(
        names.contains(&"http_request".to_string()),
        "names={names:?}"
    );
    assert!(
        names.contains(&"load_skill".to_string()),
        "forced readonly must stay"
    );
    assert!(names.contains(&"search_tools".to_string()));
    assert!(
        !names.contains(&"sqlmap_scan".to_string()),
        "unlisted tool must be filtered"
    );
    assert!(!names.contains(&"web_search".to_string()));

    let exec = make_exec(&state, 0, "worker-1", &dir);
    let rc = exec
        .execute(
            "c-block",
            "sqlmap_scan",
            &json!({"url": "http://127.0.0.1"}),
        )
        .await;
    assert_eq!(
        rc.return_code, 1,
        "unlisted tool must be blocked at runtime"
    );
    assert!(
        rc.stderr.contains("[contract_blocked]"),
        "stderr={}",
        rc.stderr
    );
    let audit_status = state
        .db
        .query_one(
            "SELECT status, agent FROM biz_tool_audit WHERE tool = 'sqlmap_scan' ORDER BY audit_id DESC LIMIT 1",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(audit_status["status"].as_str(), Some("blocked"));
    assert_eq!(audit_status["agent"].as_str(), Some("worker"));

    // 白名单内的 search_tools 可用，且只检索白名单内工具（不会泄露未授权工具）
    let rc_search = exec
        .execute(
            "c-search",
            "search_tools",
            &json!({"query": "sqlmap_scan", "limit": 5}),
        )
        .await;
    assert_eq!(rc_search.return_code, 0, "stderr={}", rc_search.stderr);
    let search_out: Value = serde_json::from_str(&rc_search.stdout).unwrap();
    let hit_names: Vec<String> = search_out["tools"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|t| t["name"].as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        !hit_names.contains(&"sqlmap_scan".to_string()),
        "search_tools must respect whitelist: {hit_names:?}"
    );

    // 非空白名单全部不命中时：绝不回退全量 150 工具
    state
        .db
        .execute(
            "UPDATE biz_agent SET enabled_tools = '[\"definitely_missing_tool\"]', tools = '[]' WHERE agent_key = 'worker'",
            &[],
        )
        .unwrap();
    let empty_specs = ruoyi_server::routes::p1::agent_tool_specs(&state, "worker");
    let empty_names = spec_names(&empty_specs);
    assert!(
        !empty_names.contains(&"http_request".to_string()),
        "no fallback-to-all"
    );
    assert!(
        !empty_names.contains(&"sqlmap_scan".to_string()),
        "no fallback-to-all"
    );
    assert!(
        empty_names.len() < 30,
        "only forced + search_tools + mcp tools: {empty_names:?}"
    );

    // 4) 可见性 API 校验未知工具名（config 与 visibility 两个入口）
    let (_, bad_cfg) = call(
        &app,
        Method::PUT,
        "/business/agents/worker/config",
        Some(&token),
        Some(json!({"enabledTools": ["http_request", "ghost_tool_xyz"]})),
    )
    .await;
    assert_eq!(
        bad_cfg["code"], 400,
        "unknown tool must be rejected: {bad_cfg}"
    );
    assert!(
        bad_cfg["msg"]
            .as_str()
            .unwrap_or("")
            .contains("ghost_tool_xyz"),
        "error should list unknown tool: {bad_cfg}"
    );
    let (_, bad_vis) = call(
        &app,
        Method::PUT,
        "/business/agents/worker/visibility",
        Some(&token),
        Some(json!({"tools": ["ghost_tool_xyz"]})),
    )
    .await;
    assert_eq!(
        bad_vis["code"], 400,
        "visibility unknown tool must be rejected: {bad_vis}"
    );
    let (_, ok_cfg) = call(
        &app,
        Method::PUT,
        "/business/agents/worker/config",
        Some(&token),
        Some(json!({"enabledTools": ["http_request", "record_fact"]})),
    )
    .await;
    assert_eq!(ok_cfg["code"], 200, "valid tool names must save: {ok_cfg}");

    // 5) 可见性裁剪：search_tools 不重复 + 完整参数 Schema + 延迟解锁
    {
        let _env49 = EnvGuard::set("RUOYI_TOOL_VISIBILITY_LIMIT", "49");
        let specs49 = ruoyi_server::agent_tools::visible_tool_specs();
        let search_count49 = spec_names(&specs49)
            .iter()
            .filter(|n| *n == "search_tools")
            .count();
        assert_eq!(
            search_count49, 1,
            "search_tools must not duplicate at limit=49"
        );
    }
    {
        let _env60 = EnvGuard::set("RUOYI_TOOL_VISIBILITY_LIMIT", "60");
        let specs60 = ruoyi_server::agent_tools::visible_tool_specs();
        let names60 = spec_names(&specs60);
        assert_eq!(
            names60.iter().filter(|n| *n == "search_tools").count(),
            1,
            "search_tools must not duplicate at limit=60"
        );
        // limit=60 时 search_tools 本身就在前 60 个领域工具内，去重后总数为 60（不再重复追加）
        assert_eq!(specs60.len(), 60, "no duplicate search_tools at limit=60");
        // worker 已恢复全量白名单语义（空列表 = 全部启用目录，受可见性上限延迟裁剪）
        state
            .db
            .execute(
                "UPDATE biz_agent SET enabled_tools = '[]', tools = '[]' WHERE agent_key = 'worker'",
                &[],
            )
            .unwrap();
        let deferred_specs = ruoyi_server::routes::p1::agent_tool_specs(&state, "worker");
        let deferred_names = spec_names(&deferred_specs);
        // hostenv_inventory 位于 extra_tool_specs 后段（索引 > 60），开启可见性上限后应被延迟裁剪
        assert!(
            !deferred_names.contains(&"hostenv_inventory".to_string()),
            "deferred tool must be hidden at schema level: {deferred_names:?}"
        );
        assert!(deferred_names.contains(&"search_tools".to_string()));

        let exec = make_exec(&state, 0, "worker-1", &dir);
        let rc = exec
            .execute(
                "c-unlock",
                "search_tools",
                &json!({"query": "hostenv_inventory", "limit": 5}),
            )
            .await;
        assert_eq!(rc.return_code, 0, "stderr={}", rc.stderr);
        let out: Value = serde_json::from_str(&rc.stdout).unwrap();
        let tools = out["tools"].as_array().cloned().unwrap_or_default();
        let hit = tools
            .iter()
            .find(|t| t["name"].as_str() == Some("hostenv_inventory"))
            .unwrap_or_else(|| {
                panic!("hostenv_inventory should be found in deferred catalog: {out}")
            });
        let params = &hit["parameters"];
        assert!(
            params["properties"]
                .as_object()
                .map(|m| !m.is_empty())
                .unwrap_or(false),
            "search_tools must return full parameter schema: {hit}"
        );
        assert!(
            out["unlocked"]
                .as_array()
                .map(|a| a.iter().any(|v| v.as_str() == Some("hostenv_inventory")))
                .unwrap_or(false)
        );
        assert!(
            exec.grants
                .unlocked_tool_names()
                .contains("hostenv_inventory")
        );
        let unlocked_specs = ruoyi_server::agent_tools::specs_for_tool_names(
            &state,
            &exec.grants.unlocked_tool_names(),
        );
        assert!(spec_names(&unlocked_specs).contains(&"hostenv_inventory".to_string()));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t2_custom_tools_real_execution_and_test_route() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login_admin(&app).await;
    let mock = spawn_http_mock().await;

    // 创建任务（用于 scope/拦截/审计上下文）
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "自定义工具测试任务",
            "target": mock.base,
            "goal": "验证自定义工具真实执行",
            "mode": "mock"
        })),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();

    // 校验非法定义被拒绝
    let (_, bad_kind) = call(
        &app,
        Method::POST,
        "/business/custom-tool",
        Some(&token),
        Some(json!({"name": "bad-ct", "kind": "http", "definition": {}})),
    )
    .await;
    assert_eq!(
        bad_kind["code"], 400,
        "http custom tool needs url: {bad_kind}"
    );
    let (_, bad_builtin) = call(
        &app,
        Method::POST,
        "/business/custom-tool",
        Some(&token),
        Some(json!({"name": "bash", "kind": "command", "definition": {"command": "echo hi"}})),
    )
    .await;
    assert_eq!(
        bad_builtin["code"], 400,
        "custom tool must not shadow builtin: {bad_builtin}"
    );

    let create_ct = |name: &str, kind: &str, def: Value| {
        let app = app.clone();
        let token = token.clone();
        let name = name.to_string();
        let kind = kind.to_string();
        async move {
            let (_, v) = call(
                &app,
                Method::POST,
                "/business/custom-tool",
                Some(&token),
                Some(json!({"name": name, "kind": kind, "description": format!("desc-{name}"), "definition": def, "enabled": true})),
            )
            .await;
            assert_eq!(v["code"], 200, "create custom tool {name} failed: {v}");
            v["data"]["toolId"].as_i64().unwrap()
        }
    };
    let ct_http = create_ct(
        "ct-http-echo",
        "http",
        json!({
            "url": format!("{}/echo", mock.base),
            "method": "POST",
            "headers": {"X-Custom": "{{input}}"},
            "body": "{\"msg\":\"{{input}}\"}"
        }),
    )
    .await;
    let _ct_cmd = create_ct(
        "ct-cmd-echo",
        "command",
        json!({"command": "echo custom-{{input}}"}),
    )
    .await;
    let ct_cmd_fail = create_ct("ct-cmd-fail", "command", json!({"command": "exit 3"})).await;
    let _ct_blocked = create_ct(
        "ct-http-out-of-scope",
        "http",
        json!({"url": "http://blocked.example/x", "method": "GET"}),
    )
    .await;
    let ct_script = create_ct(
        "ct-script-input",
        "script",
        json!({"script": "print('script-out:' + str(RUOYI_INPUT))"}),
    )
    .await;

    // 重名被拒绝
    let (_, dup) = call(
        &app,
        Method::POST,
        "/business/custom-tool",
        Some(&token),
        Some(
            json!({"name": "ct-cmd-echo", "kind": "command", "definition": {"command": "echo x"}}),
        ),
    )
    .await;
    assert_eq!(
        dup["code"], 400,
        "duplicate custom tool name must be rejected: {dup}"
    );

    // 自定义工具出现在系统工具清单（kind=custom）与 Agent Schema 目录
    let (_, sys_list) = call(
        &app,
        Method::GET,
        "/business/system-tools/list",
        Some(&token),
        None,
    )
    .await;
    let sys_tools = sys_list["data"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let ct_entry = spec_by_name(&sys_tools, "ct-http-echo").expect("custom tool in system list");
    assert_eq!(ct_entry["function"]["kind"].as_str(), Some("custom"));
    assert!(
        spec_by_name(&sys_tools, "bash").is_some(),
        "bash must be listed"
    );
    assert!(
        spec_by_name(&sys_tools, "mcp_call").is_some(),
        "mcp_call must be listed"
    );
    let worker_specs = ruoyi_server::routes::p1::agent_tool_specs(&state, "worker");
    assert!(spec_names(&worker_specs).contains(&"ct-http-echo".to_string()));

    // 真实执行（Agent 工具调用路径）
    let exec = make_exec(&state, tid, "worker-1", &dir);
    let rc_http = exec
        .execute("c-ct-http", "ct-http-echo", &json!({"input": "hi"}))
        .await;
    assert_eq!(rc_http.return_code, 0, "stderr={}", rc_http.stderr);
    assert!(
        rc_http.stdout.contains("\"statusCode\":200"),
        "stdout={}",
        rc_http.stdout
    );
    assert!(
        rc_http.stdout.contains("hdr=hi"),
        "stdout={}",
        rc_http.stdout
    );
    assert!(rc_http.stdout.contains("msg"), "stdout={}", rc_http.stdout);

    let rc_cmd = exec
        .execute("c-ct-cmd", "ct-cmd-echo", &json!({"input": "world"}))
        .await;
    assert_eq!(rc_cmd.return_code, 0, "stderr={}", rc_cmd.stderr);
    assert!(
        rc_cmd.stdout.contains("custom-world"),
        "stdout={}",
        rc_cmd.stdout
    );

    let rc_fail = exec.execute("c-ct-fail", "ct-cmd-fail", &json!({})).await;
    assert_eq!(
        rc_fail.return_code, 3,
        "real non-zero exit code must be preserved, stderr={}",
        rc_fail.stderr
    );

    let rc_script = exec
        .execute("c-ct-script", "ct-script-input", &json!({"input": "xyz"}))
        .await;
    assert_eq!(rc_script.return_code, 0, "stderr={}", rc_script.stderr);
    assert!(
        rc_script.stdout.contains("script-out:xyz"),
        "stdout={}",
        rc_script.stdout
    );

    // 管理端 /test 真实执行（不再对 script/command 返回假 ok:true）
    let (_, test_ok) = call(
        &app,
        Method::POST,
        &format!("/business/custom-tool/{ct_script}/test"),
        Some(&token),
        Some(json!({"input": "route"})),
    )
    .await;
    assert_eq!(test_ok["code"], 200, "{test_ok}");
    assert_eq!(test_ok["data"]["ok"], json!(true), "{test_ok}");
    assert_eq!(test_ok["data"]["returnCode"], json!(0), "{test_ok}");
    assert!(
        test_ok["data"]["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("script-out:route"),
        "{test_ok}"
    );
    let (_, test_fail) = call(
        &app,
        Method::POST,
        &format!("/business/custom-tool/{ct_cmd_fail}/test"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(test_fail["data"]["ok"], json!(false), "{test_fail}");
    assert_eq!(test_fail["data"]["returnCode"], json!(3), "{test_fail}");
    let (_, test_http) = call(
        &app,
        Method::POST,
        &format!("/business/custom-tool/{ct_http}/test"),
        Some(&token),
        Some(json!({"taskId": tid, "input": "api"})),
    )
    .await;
    assert_eq!(test_http["data"]["ok"], json!(true), "{test_http}");
    assert!(
        test_http["data"]["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("statusCode"),
        "{test_http}"
    );

    // 自定义 HTTP 工具仍受范围/RoE 校验约束（任务目标已自动授权 mock.base，越界主机必须被拦截）
    state
        .settings
        .lock()
        .insert("biz.scope.enforce".into(), "true".into());
    let rc_scope = exec
        .execute("c-ct-scope", "ct-http-out-of-scope", &json!({}))
        .await;
    assert_eq!(
        rc_scope.return_code, 1,
        "scope enforcement must block custom http tool"
    );
    assert!(
        rc_scope.stderr.contains("scope")
            || rc_scope.stderr.contains("blocked")
            || rc_scope.stderr.contains("RoE"),
        "stderr={}",
        rc_scope.stderr
    );
    state
        .settings
        .lock()
        .insert("biz.scope.enforce".into(), "false".into());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t3_mcp_stdio_pool_describe_refresh_visibility_and_agent_tools() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login_admin(&app).await;

    let script = write_mcp_python_server(&dir, "mcp_pool_server.py", "bump");
    let server_id = insert_mcp_row(&state, "pool-test-mcp", &script, "[]");

    // 1) 长连接复用：连续两次 tools/call 复用同一子进程（计数 1 → 2）
    let first = ruoyi_server::mcp::call_tool(&state, server_id, "bump", json!({}))
        .await
        .unwrap();
    assert_eq!(first["ok"], json!(true), "{first}");
    assert_eq!(first["text"].as_str(), Some("count=1"), "{first}");
    let refreshed = ruoyi_server::mcp::refresh(&state, server_id).await.unwrap();
    assert_eq!(refreshed["ok"], json!(true), "{refreshed}");
    assert_eq!(refreshed["toolCount"].as_i64(), Some(2), "{refreshed}");
    let second = ruoyi_server::mcp::call_tool(&state, server_id, "bump", json!({}))
        .await
        .unwrap();
    assert_eq!(
        second["text"].as_str(),
        Some("count=2"),
        "stdio session must persist: {second}"
    );

    // 2) 显式失效后重建进程（计数归零）
    state.mcp_pool.invalidate(server_id).await;
    let third = ruoyi_server::mcp::call_tool(&state, server_id, "bump", json!({}))
        .await
        .unwrap();
    assert_eq!(
        third["text"].as_str(),
        Some("count=1"),
        "invalidated pool must respawn: {third}"
    );

    // 3) MCP isError=true 与 JSON-RPC error 都作为失败返回（不再伪装成功）
    let fail = ruoyi_server::mcp::call_tool(&state, server_id, "fail", json!({}))
        .await
        .unwrap();
    assert_eq!(fail["ok"], json!(false), "{fail}");
    assert!(
        fail["error"].as_str().unwrap_or("").contains("boom"),
        "{fail}"
    );
    let err_by_name =
        ruoyi_server::mcp::call_by_name(&state, "pool-test-mcp", "fail", json!({})).await;
    assert!(err_by_name.is_err(), "isError must surface as Err");
    assert!(err_by_name.unwrap_err().contains("boom"));
    let unknown = ruoyi_server::mcp::call_by_name(&state, "pool-test-mcp", "nope", json!({})).await;
    assert!(unknown.is_err(), "JSON-RPC error must surface as Err");
    assert!(unknown.unwrap_err().contains("unknown tool"));

    // 4) Agent 工具层：mcp_call 失败回执 rc=1；mcp_describe/refresh_mcp 可用
    let exec = make_exec(&state, 0, "worker-1", &dir);
    let rc_fail = exec
        .execute(
            "c-mcp-fail",
            "mcp_call",
            &json!({"server": "pool-test-mcp", "tool": "fail", "arguments": {}}),
        )
        .await;
    assert_eq!(
        rc_fail.return_code, 1,
        "MCP failure must be rc=1: stdout={}",
        rc_fail.stdout
    );
    assert!(rc_fail.stderr.contains("boom"), "stderr={}", rc_fail.stderr);
    let rc_ok = exec
        .execute(
            "c-mcp-ok",
            "mcp_call",
            &json!({"server": "pool-test-mcp", "tool": "bump", "arguments": {}}),
        )
        .await;
    assert_eq!(rc_ok.return_code, 0, "stderr={}", rc_ok.stderr);
    assert!(rc_ok.stdout.contains("count="), "stdout={}", rc_ok.stdout);
    let rc_desc = exec
        .execute(
            "c-mcp-desc",
            "mcp_describe",
            &json!({"server": "pool-test-mcp", "tool": "bump"}),
        )
        .await;
    assert_eq!(rc_desc.return_code, 0, "stderr={}", rc_desc.stderr);
    let desc: Value = serde_json::from_str(&rc_desc.stdout).unwrap();
    assert_eq!(desc["server"].as_str(), Some("pool-test-mcp"));
    assert!(
        desc["inputSchema"]["properties"]["step"].is_object(),
        "mcp_describe must return full inputSchema: {desc}"
    );
    let rc_list = exec
        .execute(
            "c-mcp-list",
            "mcp_describe",
            &json!({"server": "pool-test-mcp"}),
        )
        .await;
    assert_eq!(rc_list.return_code, 0, "stderr={}", rc_list.stderr);
    let list_json: Value = serde_json::from_str(&rc_list.stdout).unwrap();
    assert!(
        list_json["tools"]
            .as_array()
            .map(|a| a.len() == 2)
            .unwrap_or(false),
        "{list_json}"
    );
    let rc_refresh = exec
        .execute(
            "c-mcp-refresh",
            "refresh_mcp",
            &json!({"server": "pool-test-mcp"}),
        )
        .await;
    assert_eq!(rc_refresh.return_code, 0, "stderr={}", rc_refresh.stderr);
    assert!(
        rc_refresh.stdout.contains("toolCount"),
        "stdout={}",
        rc_refresh.stdout
    );

    // 5) Schema 与提示词：包含 mcp_call/mcp_describe/refresh_mcp，提示词不再出现 HTTP 刷新路径且带参数键
    let specs = ruoyi_server::routes::p1::agent_tool_specs(&state, "worker");
    let names = spec_names(&specs);
    for t in ["mcp_call", "mcp_describe", "refresh_mcp"] {
        assert!(names.contains(&t.to_string()), "{t} missing: {names:?}");
    }
    let note = ruoyi_server::routes::p1::agent_tool_note(&state, "worker");
    assert!(
        !note.contains("/business/mcp/{serverId}/refresh"),
        "prompt must not reference HTTP path"
    );
    assert!(
        note.contains("mcp_describe") && note.contains("refresh_mcp"),
        "note={note}"
    );
    assert!(
        note.contains("step"),
        "MCP prompt should include parameter keys: {note}"
    );

    // 6) visibility_agents 约束（含显式 enabled_mcp 与回退全量路径）
    state
        .db
        .execute(
            "UPDATE biz_mcp_server SET visibility_agents = '[\"recon\"]' WHERE server_id = ?",
            &[json!(server_id)],
        )
        .unwrap();
    let grants = ruoyi_server::agent_contract::RuntimeGrants::new();
    let denied = ruoyi_server::agent_contract::mcp_server_allowed_for_agent(
        &state,
        "web_operator",
        None,
        &grants,
        "pool-test-mcp",
    );
    assert!(
        denied.is_err(),
        "web_operator must be denied by visibility_agents"
    );
    let allowed = ruoyi_server::agent_contract::mcp_server_allowed_for_agent(
        &state,
        "recon",
        None,
        &grants,
        "pool-test-mcp",
    );
    assert!(allowed.is_ok(), "recon should be allowed: {allowed:?}");
    // recon Agent 工具真实调用成功
    let recon_exec = make_exec(&state, 0, "recon", &dir);
    let rc_recon = recon_exec
        .execute(
            "c-recon-mcp",
            "mcp_call",
            &json!({"server": "pool-test-mcp", "tool": "bump", "arguments": {}}),
        )
        .await;
    assert_eq!(
        rc_recon.return_code, 0,
        "recon mcp_call failed: {}",
        rc_recon.stderr
    );
    // web_operator 调用被拒绝
    let web_exec = make_exec(&state, 0, "web_operator", &dir);
    let rc_web = web_exec
        .execute(
            "c-web-mcp",
            "mcp_call",
            &json!({"server": "pool-test-mcp", "tool": "bump", "arguments": {}}),
        )
        .await;
    assert_eq!(
        rc_web.return_code, 1,
        "web_operator must be denied: {}",
        rc_web.stdout
    );
    assert!(
        rc_web.stderr.contains("MCP 服务") || rc_web.stderr.contains("contract_blocked"),
        "stderr={}",
        rc_web.stderr
    );
    state
        .db
        .execute(
            "UPDATE biz_mcp_server SET visibility_agents = '[]' WHERE server_id = ?",
            &[json!(server_id)],
        )
        .unwrap();

    // 7) HTTP API：mcp edit 自动刷新并失效连接池；MCP 服务创建/更新 Agent 工具自动刷新
    let (_, edit_resp) = call(
        &app,
        Method::PUT,
        "/business/mcp",
        Some(&token),
        Some(json!({
            "serverId": server_id,
            "name": "pool-test-mcp",
            "transport": "stdio",
            "command": python_cmd(),
            "args": json!([script.display().to_string()]).to_string(),
            "url": "",
            "headers": "{}",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(edit_resp["code"], 200, "{edit_resp}");
    assert_eq!(
        edit_resp["data"]["refresh"]["toolCount"].as_i64(),
        Some(2),
        "{edit_resp}"
    );
    // edit 后连接池已失效：下一调用为新进程（count=1）
    let after_edit = ruoyi_server::mcp::call_tool(&state, server_id, "bump", json!({}))
        .await
        .unwrap();
    assert_eq!(
        after_edit["text"].as_str(),
        Some("count=1"),
        "mcp_edit must invalidate pool: {after_edit}"
    );

    // Agent 工具 create_mcp / update_mcp：自动 tools/list 发现 + 更新后刷新
    let script2 = write_mcp_python_server(&dir, "mcp_pool_server_v2.py", "bump_v2");
    let exec = make_exec(&state, 0, "worker-1", &dir);
    let rc_create = exec
        .execute(
            "c-create-mcp",
            "create_mcp",
            &json!({
                "name": "agent-created-mcp",
                "transport": "stdio",
                "command": python_cmd(),
                "args": [script.display().to_string()],
                "enabled": true
            }),
        )
        .await;
    assert_eq!(rc_create.return_code, 0, "stderr={}", rc_create.stderr);
    let created: Value = serde_json::from_str(&rc_create.stdout).unwrap();
    let created_id = created["serverId"].as_i64().unwrap();
    assert_eq!(
        created["toolCount"].as_i64(),
        Some(2),
        "create_mcp must auto-discover tools: {created}"
    );
    let rc_update = exec
        .execute(
            "c-update-mcp",
            "update_mcp",
            &json!({
                "server_id": created_id,
                "args": [script2.display().to_string()]
            }),
        )
        .await;
    assert_eq!(rc_update.return_code, 0, "stderr={}", rc_update.stderr);
    let updated: Value = serde_json::from_str(&rc_update.stdout).unwrap();
    assert_eq!(
        updated["refresh"]["toolCount"].as_i64(),
        Some(2),
        "update_mcp must refresh: {updated}"
    );
    let cached = state
        .db
        .query_one(
            "SELECT tools FROM biz_mcp_server WHERE server_id = ?",
            &[json!(created_id)],
        )
        .unwrap()
        .unwrap();
    let cached_tools: Value =
        serde_json::from_str(cached["tools"].as_str().unwrap_or("[]")).unwrap();
    assert!(
        cached_tools
            .as_array()
            .map(|a| a.iter().any(|t| t["name"].as_str() == Some("bump_v2")))
            .unwrap_or(false),
        "tools cache should reflect new script after update: {cached_tools}"
    );
    let rc_call_v2 = exec
        .execute(
            "c-call-v2",
            "mcp_call",
            &json!({"server": "agent-created-mcp", "tool": "bump_v2", "arguments": {}}),
        )
        .await;
    assert_eq!(rc_call_v2.return_code, 0, "stderr={}", rc_call_v2.stderr);
    assert!(
        rc_call_v2.stdout.contains("count=1"),
        "stdout={}",
        rc_call_v2.stdout
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t4_skills_boundary_mcps_unlock_overrides_and_routing() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login_admin(&app).await;

    let script = write_mcp_python_server(&dir, "mcp_skill_server.py", "bump");
    let server_id = insert_mcp_row(&state, "pool-test-mcp", &script, "[]");

    // 1) 技能绑定边界：web_operator 仅绑定 src-acceptance
    state
        .db
        .execute(
            "UPDATE biz_agent SET enabled_skills = '[\"src-acceptance\"]', enabled_mcp = '[\"other-mcp\"]' WHERE agent_key = 'web_operator'",
            &[],
        )
        .unwrap();
    let exec = make_exec(&state, 0, "web_operator", &dir);
    let rc_forbidden = exec
        .execute(
            "c-skill-bad",
            "load_skill",
            &json!({"name": "vuln-hunting"}),
        )
        .await;
    assert_eq!(
        rc_forbidden.return_code, 1,
        "unbound skill must be rejected"
    );
    assert!(
        rc_forbidden.stderr.contains("[skill_forbidden]"),
        "stderr={}",
        rc_forbidden.stderr
    );
    let rc_bound = exec
        .execute(
            "c-skill-ok",
            "load_skill",
            &json!({"name": "src-acceptance"}),
        )
        .await;
    assert_eq!(rc_bound.return_code, 0, "stderr={}", rc_bound.stderr);
    let rc_query = exec
        .execute("c-skill-query", "load_skill", &json!({"query": "vuln"}))
        .await;
    assert_eq!(rc_query.return_code, 0, "stderr={}", rc_query.stderr);
    let q: Value = serde_json::from_str(&rc_query.stdout).unwrap();
    assert!(
        q["matches"]
            .as_array()
            .map(|a| a
                .iter()
                .all(|m| m["name"].as_str() == Some("src-acceptance")))
            .unwrap_or(false),
        "query results must respect bound skills: {q}"
    );
    let usage = state
        .db
        .query_one(
            "SELECT agent_key, calls FROM biz_skill_usage WHERE skill_name = 'src-acceptance'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        usage["agent_key"].as_str(),
        Some("web_operator"),
        "attribution must use expert key"
    );
    assert!(usage["calls"].as_i64().unwrap_or(0) >= 1);

    // 2) 技能 frontmatter mcps: 解锁 MCP 服务（加载前 mcp_call 不可用，加载后可调用）
    let skill_content = "---\nname: mcp-bound-skill\ndescription: 绑定 MCP 的技能\nmcps:\n  - pool-test-mcp\n---\n# 用法\n调用 pool-test-mcp 的 bump。\n";
    state
        .db
        .insert(
            "biz_skill",
            &[
                ("name", json!("mcp-bound-skill")),
                ("category", json!("test")),
                ("description", json!("绑定 MCP 的技能")),
                ("content", json!(skill_content)),
                ("enabled", json!(1)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    state
        .db
        .execute(
            "UPDATE biz_agent SET enabled_skills = '[\"mcp-bound-skill\"]', enabled_mcp = '[\"other-mcp\"]' WHERE agent_key = 'verifier'",
            &[],
        )
        .unwrap();
    let v_exec = make_exec(&state, 0, "verifier", &dir);
    let rc_before = v_exec
        .execute(
            "c-unlock-before",
            "mcp_call",
            &json!({"server": "pool-test-mcp", "tool": "bump", "arguments": {}}),
        )
        .await;
    assert_eq!(
        rc_before.return_code, 1,
        "mcp_call should be unavailable before skill unlock"
    );
    assert!(
        rc_before.stderr.contains("[contract_blocked]"),
        "stderr={}",
        rc_before.stderr
    );
    let rc_load = v_exec
        .execute(
            "c-unlock-load",
            "load_skill",
            &json!({"name": "mcp-bound-skill"}),
        )
        .await;
    assert_eq!(rc_load.return_code, 0, "stderr={}", rc_load.stderr);
    let loaded: Value = serde_json::from_str(&rc_load.stdout).unwrap();
    assert!(
        loaded["unlockedMcps"]
            .as_array()
            .map(|a| a.iter().any(|v| v.as_str() == Some("pool-test-mcp")))
            .unwrap_or(false),
        "load_skill should report unlockedMcps: {loaded}"
    );
    let rc_after = v_exec
        .execute(
            "c-unlock-after",
            "mcp_call",
            &json!({"server": "pool-test-mcp", "tool": "bump", "arguments": {}}),
        )
        .await;
    assert_eq!(
        rc_after.return_code, 0,
        "skill mcps unlock should allow call: {}",
        rc_after.stderr
    );
    assert!(
        rc_after.stdout.contains("count="),
        "stdout={}",
        rc_after.stdout
    );
    let usage2 = state
        .db
        .query_one(
            "SELECT agent_key FROM biz_skill_usage WHERE skill_name = 'mcp-bound-skill'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(usage2["agent_key"].as_str(), Some("verifier"));

    // 3) 技能全量索引（绑定 > 8 个技能时仍全部可见）
    for i in 0..10 {
        state
            .db
            .insert(
                "biz_skill",
                &[
                    ("name", json!(format!("idx-skill-{i}"))),
                    ("category", json!("test")),
                    ("description", json!(format!("索引测试技能 {i}"))),
                    ("content", json!("---\nname: idx\n---\nbody")),
                    ("enabled", json!(1)),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            )
            .unwrap();
    }
    let idx_skills: Vec<String> = (0..10).map(|i| format!("idx-skill-{i}")).collect();
    state
        .db
        .insert(
            "biz_agent",
            &[
                ("agent_key", json!("skill-index-agent")),
                ("agent_name", json!("技能索引测试")),
                ("role", json!("worker")),
                ("enabled_tools", json!("[]")),
                ("enabled_skills", json!(idx_skills)),
                ("enabled", json!(1)),
                ("prompt", json!("test")),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let idx_note =
        ruoyi_server::routes::p1::agent_tool_note_for_mode(&state, "skill-index-agent", true);
    for i in 0..10 {
        assert!(
            idx_note.contains(&format!("idx-skill-{i}")),
            "bound skill idx-skill-{i} missing from prompt index"
        );
    }
    assert!(
        !idx_note.contains("vuln-hunting"),
        "bound agent prompt index must not leak unbound skills"
    );

    // 4) 工具覆写：启用开关 / 描述覆盖 / 参数默认值（Schema + 运行期同时生效）
    let (_, ov_resp) = call(
        &app,
        Method::PUT,
        "/business/system-tools/override",
        Some(&token),
        Some(json!({
            "tool": "http_request",
            "enabled": true,
            "description": "OVERRIDE-HTTP",
            "defaults": {"method": "POST", "timeout_s": 7}
        })),
    )
    .await;
    assert_eq!(ov_resp["code"], 200, "{ov_resp}");
    let worker_specs = ruoyi_server::routes::p1::agent_tool_specs(&state, "worker");
    let http_spec = spec_by_name(&worker_specs, "http_request").expect("http_request spec");
    assert_eq!(
        http_spec["function"]["description"].as_str(),
        Some("OVERRIDE-HTTP")
    );
    assert_eq!(
        http_spec["function"]["parameters"]["properties"]["method"]["default"].as_str(),
        Some("POST")
    );
    assert_eq!(
        http_spec["function"]["parameters"]["properties"]["timeout_s"]["default"].as_i64(),
        Some(7)
    );

    let mock = spawn_http_mock().await;
    let w_exec = make_exec(&state, 0, "worker-1", &dir);
    let rc_default = w_exec
        .execute(
            "c-ov-default",
            "http_request",
            &json!({"url": format!("{}/echo", mock.base)}),
        )
        .await;
    assert_eq!(rc_default.return_code, 0, "stderr={}", rc_default.stderr);
    assert!(
        rc_default.stdout.contains("method=POST"),
        "defaults must be applied at runtime: {}",
        rc_default.stdout
    );
    let rc_explicit = w_exec
        .execute(
            "c-ov-explicit",
            "http_request",
            &json!({"url": format!("{}/echo", mock.base), "method": "GET"}),
        )
        .await;
    assert_eq!(rc_explicit.return_code, 0, "stderr={}", rc_explicit.stderr);
    assert!(
        rc_explicit.stdout.contains("method=GET"),
        "explicit args must not be overwritten by defaults: {}",
        rc_explicit.stdout
    );

    // 全局停用：Schema 剔除、运行期拦截、管理页仍可见（enabled=false）
    let (_, dis_resp) = call(
        &app,
        Method::PUT,
        "/business/system-tools/override",
        Some(&token),
        Some(json!({"tool": "record_fact", "enabled": false})),
    )
    .await;
    assert_eq!(dis_resp["code"], 200, "{dis_resp}");
    let specs_after = ruoyi_server::routes::p1::agent_tool_specs(&state, "worker");
    assert!(!spec_names(&specs_after).contains(&"record_fact".to_string()));
    let rc_disabled = w_exec
        .execute("c-ov-disabled", "record_fact", &json!({"fact": "x"}))
        .await;
    assert_eq!(rc_disabled.return_code, 1);
    assert!(
        rc_disabled.stderr.contains("[contract_blocked]"),
        "stderr={}",
        rc_disabled.stderr
    );
    let (_, sys_list) = call(
        &app,
        Method::GET,
        "/business/system-tools/list",
        Some(&token),
        None,
    )
    .await;
    let sys_tools = sys_list["data"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let rec_spec = spec_by_name(&sys_tools, "record_fact").expect("disabled tool still listed");
    assert_eq!(rec_spec["function"]["enabled"], json!(false));
    let http_listed = spec_by_name(&sys_tools, "http_request").unwrap();
    assert_eq!(
        http_listed["function"]["descriptionOverride"].as_str(),
        Some("OVERRIDE-HTTP")
    );
    assert_eq!(
        http_listed["function"]["defaults"]["method"].as_str(),
        Some("POST")
    );
    // 未知工具覆写被拒绝
    let (_, bad_ov) = call(
        &app,
        Method::PUT,
        "/business/system-tools/override",
        Some(&token),
        Some(json!({"tool": "not_a_tool", "enabled": true})),
    )
    .await;
    assert_eq!(bad_ov["code"], 400, "{bad_ov}");

    // 5) 专家路由打分与 @agent_key 显式指派
    let task = Task {
        task_name: "Web 渗透测试".into(),
        target: "http://example.test".into(),
        ..Default::default()
    };
    let route = |summary: &str| {
        let intent = Intent {
            summary: summary.into(),
            ..Default::default()
        };
        ruoyi_server::engine::select_agent_for_intent(&state, &task, &intent).0
    };
    assert_eq!(route("资产发现与端口服务指纹识别"), "recon");
    assert_eq!(route("对目标做全端口扫描"), "recon");
    assert_eq!(route("验证订单接口越权（IDOR）"), "web_operator");
    assert_eq!(route("对登录接口做指纹识别"), "web_operator");
    assert_eq!(route("域控横向移动与 SMB 枚举"), "ad_operator");
    assert_eq!(route("k8s 容器逃逸与云元数据探测"), "cloud_operator");
    let (line_summary, line_agent) =
        ruoyi_server::engine::parse_planner_line(&state, "@recon 对目标做全端口扫描");
    assert_eq!(line_summary, "对目标做全端口扫描");
    assert_eq!(line_agent.as_deref(), Some("recon"));
    let (raw_line, no_agent) =
        ruoyi_server::engine::parse_planner_line(&state, "@ghost_agent 做某事");
    assert_eq!(raw_line, "@ghost_agent 做某事");
    assert!(no_agent.is_none());

    let tid = state
        .db
        .insert(
            "biz_task",
            &[
                ("task_name", json!("路由测试任务")),
                ("target", json!("http://example.test")),
                ("goal", json!("验证显式专家指派")),
                ("mode", json!("mock")),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let intent_id = state
        .db
        .create_intent(&Intent {
            task_id: tid,
            summary: "验证订单接口越权（IDOR）".into(),
            state: "open".into(),
            ..Default::default()
        })
        .unwrap();
    let intent = Intent {
        intent_id,
        task_id: tid,
        summary: "验证订单接口越权（IDOR）".into(),
        ..Default::default()
    };
    state
        .db
        .execute(
            "UPDATE biz_intent SET agent_key = 'recon' WHERE intent_id = ?",
            &[json!(intent_id)],
        )
        .unwrap();
    let (resolved, reason) = ruoyi_server::engine::resolve_intent_agent(&state, &task, &intent);
    assert_eq!(resolved, "recon", "explicit agent_key must win");
    assert_eq!(reason, "planner 指定专家");
    state
        .db
        .execute(
            "UPDATE biz_intent SET agent_key = '' WHERE intent_id = ?",
            &[json!(intent_id)],
        )
        .unwrap();
    let (auto, _) = ruoyi_server::engine::resolve_intent_agent(&state, &task, &intent);
    assert_eq!(auto, "web_operator");
    state
        .db
        .execute(
            "UPDATE biz_intent SET agent_key = 'ghost_agent' WHERE intent_id = ?",
            &[json!(intent_id)],
        )
        .unwrap();
    let (fallback, _) = ruoyi_server::engine::resolve_intent_agent(&state, &task, &intent);
    assert_eq!(
        fallback, "web_operator",
        "unknown explicit agent falls back to routing"
    );
    // 释放 MCP 服务连接池
    state.mcp_pool.invalidate(server_id).await;

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn t5_planner_and_mainagent_tool_loops_with_mock_llm() {
    let _guard = lock_tests();
    let (state, dir) = test_state();

    let bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_ref = bodies.clone();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let bodies = bodies_ref.clone();
            async move {
                let has_tool = body["messages"]
                    .as_array()
                    .map(|arr| arr.iter().any(|m| m["role"] == "tool"))
                    .unwrap_or(false);
                bodies.lock().unwrap().push(body);
                let message = if has_tool {
                    json!({
                        "role": "assistant",
                        "content": "最终规划：\n- 对目标做全端口扫描与服务指纹识别"
                    })
                } else {
                    json!({
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [{
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "goal_status", "arguments": "{}"}
                        }]
                    })
                };
                Json(json!({
                    "choices": [{
                        "message": message,
                        "finish_reason": if has_tool { "stop" } else { "tool_calls" }
                    }],
                    "usage": {"prompt_tokens": 30, "completion_tokens": 10, "total_tokens": 40}
                }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://127.0.0.1:{}", addr.port());

    for (role, priority) in [("planner", 999), ("mainagent", 998)] {
        state
            .db
            .insert(
                "biz_llm_profile",
                &[
                    ("profile_name", json!(format!("mock-{role}"))),
                    ("base_url", json!(format!("{base}/v1"))),
                    ("api_key", json!("test-key")),
                    ("model", json!("mock-gpt")),
                    ("role", json!(role)),
                    ("priority", json!(priority)),
                    ("is_default", json!(0)),
                    ("status", json!("0")),
                    ("remark", json!("契约测试 mock")),
                    ("create_time", json!(now_string())),
                ],
            )
            .unwrap();
    }
    let tid = state
        .db
        .insert(
            "biz_task",
            &[
                ("task_name", json!("LLM 工具循环测试")),
                ("target", json!("http://127.0.0.1")),
                ("goal", json!("验证 Planner/MainAgent 真实工具循环")),
                ("mode", json!("llm")),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();

    // 1) Planner 只读工具循环：真实调用 goal_status 后再输出规划
    let planner_allowed = ruoyi_server::engine::planner_allowed_tools(&state);
    assert!(
        !planner_allowed.contains("bash"),
        "planner must not get bash"
    );
    assert!(
        !planner_allowed.contains("http_request"),
        "planner must not send HTTP"
    );
    let planner_tools = ruoyi_server::agent_tools::specs_for_tool_names(&state, &planner_allowed);
    let planner_out = ruoyi_server::engine::run_agent_tool_loop(
        &state,
        tid,
        "planner",
        "你是规划者，只能调用只读工具。".into(),
        "请规划下一轮意图。".into(),
        planner_allowed,
        planner_tools,
        4,
        30,
        "planner-loop-test",
    )
    .await
    .expect("planner loop should succeed");
    assert!(
        planner_out.text.contains("最终规划"),
        "final text={}",
        planner_out.text
    );
    assert!(
        planner_out.tool_calls >= 1,
        "planner should have executed goal_status"
    );
    let transcript_path = dir
        .join("data")
        .join("tasks")
        .join(tid.to_string())
        .join("planner-loop-test.transcript.json");
    let transcript = std::fs::read_to_string(&transcript_path).expect("planner transcript exists");
    assert!(
        transcript.contains("goal_status"),
        "transcript should record tool call"
    );

    {
        let recorded = bodies.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            recorded.len() >= 2,
            "expected >=2 LLM calls: {}",
            recorded.len()
        );
        for req in recorded.iter() {
            let tool_names: Vec<String> = req["tools"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|t| t["function"]["name"].as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            assert!(
                !tool_names.contains(&"bash".to_string()),
                "planner schema must not include bash: {tool_names:?}"
            );
            assert!(
                tool_names.contains(&"goal_status".to_string()),
                "planner schema should include goal_status: {tool_names:?}"
            );
        }
        assert!(
            recorded.iter().any(|r| r["messages"]
                .as_array()
                .map(|a| a.iter().any(|m| m["role"] == "tool"))
                .unwrap_or(false)),
            "second planner LLM call must carry tool result"
        );
    }

    // 2) MainAgent 工具循环（含编排工具；侧问仅只读）
    bodies.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let main_allowed = ruoyi_server::engine::mainagent_allowed_tools(&state, false);
    assert!(!main_allowed.contains("bash"));
    assert!(main_allowed.contains("add_intent"));
    let side_allowed = ruoyi_server::engine::mainagent_allowed_tools(&state, true);
    assert!(
        !side_allowed.contains("add_intent"),
        "side question must be read-only"
    );
    assert!(side_allowed.contains("kb_search"));
    let main_tools = ruoyi_server::agent_tools::specs_for_tool_names(&state, &main_allowed);
    let main_out = ruoyi_server::engine::run_agent_tool_loop(
        &state,
        tid,
        "mainagent",
        "你是主智能体。".into(),
        "请回答运营者。".into(),
        main_allowed,
        main_tools,
        4,
        30,
        "mainagent-loop-test",
    )
    .await
    .expect("mainagent loop should succeed");
    assert!(!main_out.text.is_empty());
    assert!(main_out.tool_calls >= 1);
    {
        let recorded = bodies.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!recorded.is_empty());
        for req in recorded.iter() {
            let tool_names: Vec<String> = req["tools"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|t| t["function"]["name"].as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            assert!(!tool_names.contains(&"bash".to_string()));
            assert!(tool_names.contains(&"add_intent".to_string()));
        }
    }
    // 3) 运行时门禁：即使模型强行调用未在 policy 内的 bash，也会被契约守卫拦截
    let exec = AgentToolExecutor::new(
        state.clone(),
        tid,
        dir.join("data").join("tasks").join(tid.to_string()),
        "planner".into(),
        0,
        true,
    )
    .with_allowed_tools(ruoyi_server::engine::planner_allowed_tools(&state));
    let rc = exec
        .execute("c-planner-bash", "bash", &json!({"command": "echo hi"}))
        .await;
    assert_eq!(rc.return_code, 1);
    assert!(
        rc.stderr.contains("[contract_blocked]"),
        "stderr={}",
        rc.stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}
