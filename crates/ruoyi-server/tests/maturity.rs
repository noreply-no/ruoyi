//! 成熟平台补齐测试：Agent 领域工具（HTTP/登录/资产/事实/漏洞/图谱/意图/作业/脚本/审计）、
//! 事件驱动引擎与 criteria 目标闸门、上下文预算、双图持久化、证据角色与回归回放/自检、
//! 范围自动审批、主智能体对话/纠偏/广播/侧问、运营接口（命令审计/日志/诊断包/流量保留/
//! 批量任务/分类/关系/设置/宿主工具目录/LLM 角色定价/MCP 健康检查/WebShell 台账/报告版本与 zip）。

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_harness::ToolExecutor;
use ruoyi_harness::{ModelRequest, TranscriptMessage};
use ruoyi_server::agent_tools::AgentToolExecutor;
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
        std::env::temp_dir().join(format!("ruoyi-mat-test-{}", uuid::Uuid::new_v4().simple()));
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

async fn call_raw(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
) -> (StatusCode, Vec<u8>, String) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes, ct)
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

async fn spawn_target() -> String {
    let app = Router::new()
        .route(
            "/login",
            post(|headers: axum::http::HeaderMap, body: String| async move {
                let ct = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let (user, pass) = if ct.contains("json") {
                    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    (v["username"].as_str().unwrap_or("").to_string(), v["password"].as_str().unwrap_or("").to_string())
                } else {
                    let mut u = String::new();
                    let mut pw = String::new();
                    for pair in body.split('&') {
                        if let Some((k, val)) = pair.split_once('=') {
                            if k == "username" { u = val.to_string(); }
                            if k == "password" { pw = val.to_string(); }
                        }
                    }
                    (u, pw)
                };
                if user == "alice" && pass == "s3cret" {
                    ([(axum::http::header::SET_COOKIE, "SESSION=ok-123; Path=/; HttpOnly")], Json(json!({"code":200,"msg":"ok"})))
                } else {
                    ([(axum::http::header::SET_COOKIE, "SESSION=bad; Path=/")], Json(json!({"code":401,"msg":"bad creds"})))
                }
            }),
        )
        .route(
            "/profile",
            get(|headers: axum::http::HeaderMap| async move {
                use axum::response::IntoResponse;
                let cookie = headers.get(axum::http::header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
                if cookie.contains("SESSION=ok-123") {
                    Json(json!({"code":200,"data":{"user":"alice","email":"alice@example.com","phone":"13800000000"}})).into_response()
                } else {
                    (axum::http::StatusCode::UNAUTHORIZED, Json(json!({"code":401,"msg":"unauthorized"}))).into_response()
                }
            }),
        )
        .route("/api/users", get(|| async { Json(json!({"code":200,"data":{"userId":2,"nickName":"若依","phonenumber":"15888888888","email":"ry@163.com"}})) }))
        .route("/app.js", get(|| async { "var k='AKIAABCDEFGHIJKLMNOP'; var u='/api/v1/secret/users';\n//# sourceMappingURL=app.js.map\n" }))
        .route("/app.js.map", get(|| async { "{\"version\":3,\"sources\":[\"src/main.ts\"]}" }))
        .route("/mcp", post(|| async { Json(json!({"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"fofa_search"},{"name":"fofa_host"}]}})) }))
        .route(
            "/search",
            post(|| async {
                Json(json!({"results":[{"title":"ruoyi search result","url":"https://example.com/ruoyi","snippet":"环境探测自动启用的联网搜索"}]}))
            }),
        )
        .route(
            "/v1/chat/completions",
            post(|| async {
                Json(json!({"choices":[{"message":{"content":"这是一张测试图片，包含文字 ruoyi-vision"}}],"usage":{"prompt_tokens":12,"completion_tokens":8}}))
            }),
        )
        .route("/echo", post(|body: String| async move { Json(json!({"echo": body})) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{}", addr.port())
}

fn unwrap_json(stdout: &str) -> Value {
    for line in stdout.lines() {
        let t = line.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return v;
            }
        }
    }
    json!({})
}

#[tokio::test]
async fn agent_domain_tools_evidence_and_graph() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let target = spawn_target().await;
    // 本用例验证严格范围护栏：显式打开 biz.scope.enforce（默认开放授权）
    let (_, enf) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.scope.enforce": "true"}})),
    )
    .await;
    assert_eq!(enf["code"], 200, "{enf}");

    // 新建任务 + 授权范围（127.0.0.1）
    let (_, created) = call(&app, Method::POST, "/business/task", Some(&token), Some(json!({
        "taskName": "领域工具测试", "target": target, "goal": "验证 /profile 水平越权并登记证据", "mode": "mock"
    }))).await;
    let tid = created["data"]["taskId"].as_i64().unwrap();
    let (_, sc) = call(
        &app,
        Method::POST,
        "/business/scope",
        Some(&token),
        Some(json!({"taskId": tid, "target": "127.0.0.1", "scopeType": "host"})),
    )
    .await;
    assert_eq!(sc["code"], 200, "{sc}");
    let workdir = state.config.data_dir.join("tasks").join(tid.to_string());
    let ex = AgentToolExecutor::new(state.clone(), tid, workdir, "worker-1".into(), 0, false);

    // 1) 资产写入：范围内新增，范围外隔离
    let r = ex
        .execute(
            "c1",
            "insert_assets",
            &json!({"assets": [target, "http://evil.example.com/api"]}),
        )
        .await;
    assert_eq!(r.return_code, 0, "insert_assets err={}", r.stderr);
    let v: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(v["added"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["quarantined"].as_array().unwrap().len(), 1, "{v}");

    // 2) 写回守卫：范围内可写，范围外拒绝
    let r = ex
        .execute(
            "c2",
            "record_fact",
            &json!({"title": "接口泄露", "content": "用户接口返回手机号", "asset": target}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    let r_bad = ex
        .execute(
            "c3",
            "record_fact",
            &json!({"title": "越界", "content": "x", "asset": "http://evil.example.com"}),
        )
        .await;
    assert_eq!(r_bad.return_code, 1);
    assert!(r_bad.stderr.contains("scope_blocked"), "{}", r_bad.stderr);

    // 3) 漏洞上报：证据门槛 + 去重
    let r_low = ex.execute("c4", "report_finding", &json!({"title": "水平越权", "severity": "high", "evidence_level": "L2", "asset": target})).await;
    assert_eq!(r_low.return_code, 1);
    assert!(r_low.stderr.contains("L3"), "{}", r_low.stderr);
    let r_ok = ex.execute("c5", "report_finding", &json!({
        "title": "水平越权读取用户资料", "severity": "high", "evidence_level": "L3", "asset": target,
        "summary": "替换用户标识后可读取他人邮箱与手机号", "detail": "详情", "remediation": "服务端校验归属", "cwe": "CWE-639"
    })).await;
    assert_eq!(r_ok.return_code, 0, "{}", r_ok.stderr);
    let fv: Value = serde_json::from_str(&r_ok.stdout).unwrap();
    let fid = fv["findingId"].as_i64().unwrap();
    let r_dup = ex.execute("c6", "report_finding", &json!({"title": "水平越权读取用户资料", "severity": "high", "evidence_level": "L3", "asset": target, "cwe": "CWE-639"})).await;
    let fv2: Value = serde_json::from_str(&r_dup.stdout).unwrap();
    assert_eq!(
        fv2["findingId"].as_i64().unwrap(),
        fid,
        "duplicate fingerprint should dedup"
    );

    // 4) 会话登录 + cookie 复用 + 流量角色 + 回归回放/自检
    let r = ex.execute("c7", "session_login", &json!({"url": format!("{target}/login"), "username": "alice", "password": "s3cret", "session": "alice"})).await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    let lv = unwrap_json(&r.stdout);
    assert_eq!(lv["success"], true, "{lv}");
    let r = ex.execute("c8", "http_request", &json!({"url": format!("{target}/profile"), "session": "alice", "evidence_role": "proof"})).await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("alice@example.com"), "{}", r.stdout);
    let proof = unwrap_json(&r.stdout);
    let proof_tid = proof["trafficId"].as_i64().unwrap_or(0);
    let r = ex
        .execute(
            "c9",
            "http_request",
            &json!({"url": format!("{target}/api/users?userId=2"), "evidence_role": "baseline"}),
        )
        .await;
    let base_tid: i64 = unwrap_json(&r.stdout)["trafficId"].as_i64().unwrap_or(0);
    assert!(
        proof_tid > 0 && base_tid > 0,
        "traffic ids proof={proof_tid} base={base_tid}"
    );
    // 绑定 baseline + proof（带角色/快照版本）
    let (_, b1) = call(
        &app,
        Method::POST,
        &format!("/business/finding/{fid}/traffic"),
        Some(&token),
        Some(json!({"trafficId": base_tid, "role": "baseline"})),
    )
    .await;
    assert_eq!(b1["code"], 200, "{b1}");
    let (_, b2) = call(
        &app,
        Method::POST,
        &format!("/business/finding/{fid}/traffic"),
        Some(&token),
        Some(json!({"trafficId": proof_tid, "role": "proof"})),
    )
    .await;
    assert_eq!(b2["code"], 200, "{b2}");
    assert_eq!(b2["data"]["role"], "proof");
    assert_eq!(b2["data"]["version"], 2);
    // 回归回放（token 断言优先）
    let (_, rep) = call(
        &app,
        Method::POST,
        &format!("/business/finding/{fid}/regression/replay"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(rep["code"], 200, "{rep}");
    assert_eq!(rep["data"]["status"], "pass", "{rep}");
    assert_eq!(rep["data"]["priority"], "token", "{rep}");
    // 对抗式自检
    let (_, chk) = call(
        &app,
        Method::POST,
        &format!("/business/finding/{fid}/self-check"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(chk["code"], 200, "{chk}");
    assert_eq!(chk["data"]["passed"], true, "{chk}");

    // 5) 审批拦截：DELETE 进入待审批（Agent 工具返回待审批错误）
    let r = ex
        .execute(
            "c10",
            "http_request",
            &json!({"method": "DELETE", "url": format!("{target}/api/users/2")}),
        )
        .await;
    assert_eq!(r.return_code, 1);
    assert!(r.stderr.contains("待审批"), "{}", r.stderr);

    // 6) 差异对比 / 探活 / PoC / 情报 / 证据 / 脚本 / 作业
    let r = ex.execute("c11", "diff_responses", &json!({"a": "{\"id\":1,\"email\":\"a@x.com\"}", "b": "{\"id\":2,\"email\":\"b@x.com\"}"})).await;
    assert_eq!(r.return_code, 0);
    assert!(r.stdout.contains("body_diff_or_idor"), "{}", r.stdout);
    let r = ex
        .execute(
            "c12",
            "http_probe",
            &json!({"urls": [format!("{target}/api/users"), "http://evil.example.com/x"]}),
        )
        .await;
    assert_eq!(r.return_code, 0);
    assert!(r.stdout.contains("statusCode"), "{}", r.stdout);
    assert!(
        r.stdout.contains("scope_blocked") || r.stdout.contains("\"ok\":false"),
        "{}",
        r.stdout
    );
    let r = ex
        .execute(
            "c13",
            "poc_scaffold",
            &json!({"category": "idor", "url": format!("{target}/profile"), "param": "userId"}),
        )
        .await;
    assert_eq!(r.return_code, 0);
    assert!(r.stdout.contains("水平越权"), "{}", r.stdout);
    let r = ex
        .execute("c14", "search_vulns", &json!({"keyword": "Spring"}))
        .await;
    assert_eq!(r.return_code, 0);
    assert!(r.stdout.contains("CVE-"), "{}", r.stdout);
    let r = ex
        .execute("c15", "get_poc", &json!({"cve": "CVE-2022-22965"}))
        .await;
    assert_eq!(r.return_code, 0);
    assert!(r.stdout.contains("pocAvailable"), "{}", r.stdout);
    let r = ex
        .execute(
            "c16",
            "save_evidence",
            &json!({"kind": "http", "title": "越权响应", "content": "alice@example.com"}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    let r = ex
        .execute(
            "c17",
            "save_script",
            &json!({"name": "hello.sh", "content": "echo script-ok-ruoyi"}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    let r = ex
        .execute(
            "c18",
            "run_script",
            &json!({"name": "hello.sh", "timeout_s": 20}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    // run_script 现在返回结构化结果（name/returnCode/stdout/stderr），外层可能被包裹为不可信输出标签
    let raw = r.stdout.trim();
    let json_part = raw
        .find('{')
        .and_then(|i| raw.rfind('}').map(|j| &raw[i..=j]))
        .unwrap_or(raw);
    let sv: Value = serde_json::from_str(json_part).unwrap_or(json!({}));
    assert_eq!(sv["name"], "hello.sh", "{}", r.stdout);
    assert_eq!(sv["returnCode"], 0, "{}", r.stdout);
    let r = ex
        .execute("c19", "job_start", &json!({"command": "echo job-ok-ruoyi"}))
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    let jv: Value = serde_json::from_str(&r.stdout).unwrap();
    let jid = jv["jobId"].as_i64().unwrap();
    let mut done = false;
    for _ in 0..80 {
        let rr = ex
            .execute("c20", "job_status", &json!({"job_id": jid}))
            .await;
        if rr.stdout.contains("done") {
            done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(done, "job should finish");
    let rr = ex
        .execute("c21", "job_output", &json!({"job_id": jid}))
        .await;
    assert!(rr.stdout.contains("job-ok-ruoyi"), "{}", rr.stdout);

    // 7) 专项审计：js_audit（sourcemap + secret）、api_contract、miniapp_audit
    let r = ex
        .execute(
            "c22",
            "js_audit",
            &json!({"url": format!("{target}/app.js")}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("app.js.map"), "{}", r.stdout);
    assert!(r.stdout.contains("aws_ak"), "{}", r.stdout);
    let contract = json!({"openapi":"3.0.0","paths":{"/api/users":{"get":{"summary":"list users","security":[{"bearer":[]}]},"delete":{"summary":"delete user"}}}}).to_string();
    let r = ex
        .execute("c23", "api_contract", &json!({"content": contract}))
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("authRequiredCount"), "{}", r.stdout);
    assert!(r.stdout.contains("\"total\":2"), "{}", r.stdout);
    let mini = "AppID wx1234567890abcdef; const env='prod-cloud-1'; fetch('https://api.shop.example.com/v1/order'); const appSecret='abcdefghijklmnop';";
    let r = ex
        .execute("c24", "miniapp_audit", &json!({"content": mini}))
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("wx1234567890abcdef"), "{}", r.stdout);
    assert!(r.stdout.contains("secrets"), "{}", r.stdout);

    // 8) 图谱总览 / 意图 / 目标 / 工具检索
    let r = ex
        .execute(
            "c25",
            "add_intent",
            &json!({"summary": "补充验证 /api/users 越权"}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    let r = ex
        .execute("c26", "graph_overview", &json!({"view": "index"}))
        .await;
    assert_eq!(r.return_code, 0);
    assert!(r.stdout.contains("[GRAPH INDEX"), "{}", r.stdout);
    assert!(
        r.stdout.len() <= 3000 + 200,
        "index too large: {}",
        r.stdout.len()
    );
    let r = ex.execute("c27", "goal_status", &json!({})).await;
    assert_eq!(r.return_code, 0);
    assert!(r.stdout.contains("goals"), "{}", r.stdout);
    let r = ex
        .execute(
            "c28",
            "search_tools",
            &json!({"query": "http request cookie"}),
        )
        .await;
    assert_eq!(r.return_code, 0);
    assert!(r.stdout.contains("http_request"), "{}", r.stdout);

    // 9) 命令审计 / 实时日志 / 双图总览 API
    let (_, audit) = call(
        &app,
        Method::GET,
        &format!("/business/audit/tools?taskId={tid}&limit=200"),
        Some(&token),
        None,
    )
    .await;
    let rows = audit["data"].as_array().unwrap();
    assert!(rows.len() >= 20, "audit rows={}", rows.len());
    assert!(
        rows.iter()
            .any(|r| r["tool"] == "http_request" && r["status"] == "ok"),
        "{audit}"
    );
    let (_, logs) = call(
        &app,
        Method::GET,
        "/business/logs/recent?since=0&limit=100",
        Some(&token),
        None,
    )
    .await;
    assert!(
        logs["data"]["logs"].as_array().unwrap().len() >= 1,
        "{logs}"
    );
    let (_, ov) = call(
        &app,
        Method::GET,
        &format!("/business/graph/overview?taskId={tid}&view=index"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ov["code"], 200, "{ov}");
    assert!(ov["data"]["indexBytes"].as_u64().unwrap() <= 3000, "{ov}");
    assert!(
        ov["data"]["graph"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "finding")
    );
    let (_, ex_graph) = call(
        &app,
        Method::GET,
        &format!("/business/graph/exploration?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        ex_graph["data"]["graphNodes"].as_array().unwrap().len() >= 2,
        "{ex_graph}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn event_driven_engine_criteria_and_ops() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let target = spawn_target().await;

    // ---------- 事件驱动引擎 + criteria 目标闸门（L4 无法达成 → 第 2 轮后诚实 timeout） ----------
    let (_, created) = call(&app, Method::POST, "/business/task", Some(&token), Some(json!({
        "taskName": "事件驱动引擎测试", "target": target, "goal": "验证越权并取得 L4 证据", "mode": "mock"
    }))).await;
    let tid = created["data"]["taskId"].as_i64().unwrap();
    state
        .db
        .execute(
            "UPDATE biz_goal SET acceptance = 'L4' WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    state
        .db
        .execute(
            "UPDATE biz_task SET max_rounds = 2 WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    let (_, started) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/start"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(started["code"], 200, "{started}");
    let mut st = Value::Null;
    for _ in 0..400 {
        let (_, s) = call(
            &app,
            Method::GET,
            &format!("/business/task/{tid}/engine"),
            Some(&token),
            None,
        )
        .await;
        st = s["data"].clone();
        if st["running"] == false {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(st["running"], false, "{st}");
    assert_eq!(
        st["taskStatus"], "timeout",
        "unmet criteria must not be reported as completed: {st}"
    );
    assert_eq!(st["stopReason"], "goals_unmet", "{st}");
    assert_eq!(st["round"], 2, "{st}");
    assert!(
        st["intents"].as_array().unwrap().len() >= 4,
        "round 2 should add follow-up intents: {st}"
    );
    let kinds: Vec<String> = st["activities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["kind"].as_str().map(|s| s.to_string()))
        .collect();
    for expect in [
        "round_complete",
        "goal_gate",
        "report_generated",
        "engine_timeout",
    ] {
        assert!(
            kinds.iter().any(|k| k == expect),
            "missing {expect}: {kinds:?}"
        );
    }
    let (_, rep) = call(
        &app,
        Method::GET,
        &format!("/business/report/list?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert!(rep["data"].as_array().unwrap().len() >= 1, "{rep}");

    // ---------- 主智能体对话 / 纠偏 / 广播 / 侧问 ----------
    let (_, chat) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/chat"),
        Some(&token),
        Some(json!({"message": "请优先复核 /profile 越权证据"})),
    )
    .await;
    assert_eq!(chat["code"], 200, "{chat}");
    assert!(
        !chat["data"]["reply"].as_str().unwrap().is_empty(),
        "{chat}"
    );
    let (_, hints) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/hints"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        hints["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["kind"] == "chat"),
        "{hints}"
    );
    let (_, steer) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/steer"),
        Some(&token),
        Some(json!({"content": "不要再尝试破坏性写入"})),
    )
    .await;
    assert_eq!(steer["code"], 200, "{steer}");
    let (_, bc) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/broadcast"),
        Some(&token),
        Some(json!({"content": "全员注意保持最小验证"})),
    )
    .await;
    assert_eq!(bc["code"], 200, "{bc}");
    let (_, sq) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/side-question"),
        Some(&token),
        Some(json!({"question": "当前有几个确认漏洞？"})),
    )
    .await;
    assert_eq!(sq["code"], 200, "{sq}");
    assert!(!sq["data"]["answer"].as_str().unwrap().is_empty(), "{sq}");
    let (_, sqs) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/side-questions"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sqs["data"].as_array().unwrap().len(), 1, "{sqs}");
    // 会话置顶
    let conv_id = chat["data"]["conversationId"].as_i64().unwrap();
    let (_, pin) = call(
        &app,
        Method::POST,
        &format!("/business/conversation/{conv_id}/pin"),
        Some(&token),
        Some(json!({"pinned": true})),
    )
    .await;
    assert_eq!(pin["code"], 200, "{pin}");
    let (_, convs) = call(
        &app,
        Method::GET,
        "/business/conversation/list",
        Some(&token),
        None,
    )
    .await;
    assert!(
        convs["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["conversationId"] == conv_id && c["pinned"] == true),
        "{convs}"
    );
    // listener / C2 多形态回连地址
    let (_, ln) = call(&app, Method::POST, "/business/listener/start", Some(&token), Some(json!({"name": "manual-ln", "port": 0, "mode": "manual", "callbackAddr": "203.0.113.9:4444"}))).await;
    assert_eq!(ln["code"], 200, "{ln}");
    assert_eq!(ln["data"]["mode"], "manual", "{ln}");
    assert_eq!(ln["data"]["callbackAddr"], "203.0.113.9:4444", "{ln}");
    let (_, lns) = call(
        &app,
        Method::GET,
        "/business/listener/list",
        Some(&token),
        None,
    )
    .await;
    assert!(
        lns["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "manual-ln"
                && l["mode"] == "manual"
                && l["callbackAddr"] == "203.0.113.9:4444"),
        "{lns}"
    );
    call(
        &app,
        Method::POST,
        "/business/listener/manual-ln/stop",
        Some(&token),
        None,
    )
    .await;
    let (_, c2m) = call(&app, Method::POST, "/business/c2n/listeners", Some(&token), Some(json!({"name": "manual-c2", "mode": "manual", "callbackAddr": "https://203.0.113.9:8443/c2/beacon/x"}))).await;
    assert_eq!(c2m["code"], 200, "{c2m}");
    assert_eq!(c2m["data"]["mode"], "manual", "{c2m}");
    let (_, c2ls) = call(
        &app,
        Method::GET,
        "/business/c2n/listeners",
        Some(&token),
        None,
    )
    .await;
    assert!(
        c2ls["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "manual-c2"
                && l["mode"] == "manual"
                && l["callbackAddr"] == "https://203.0.113.9:8443/c2/beacon/x"),
        "{c2ls}"
    );

    // ---------- 范围自动审批策略 ----------
    let (_, pol) = call(
        &app,
        Method::PUT,
        "/business/scope/policy",
        Some(&token),
        Some(json!({"mode": "all"})),
    )
    .await;
    assert_eq!(pol["code"], 200, "{pol}");
    let (_, ap) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/scope/apply"),
        Some(&token),
        Some(json!({"target": "new-sub.example.org", "scopeType": "domain"})),
    )
    .await;
    assert_eq!(ap["data"]["state"], "approved", "{ap}");
    call(
        &app,
        Method::PUT,
        "/business/scope/policy",
        Some(&token),
        Some(json!({"mode": "off"})),
    )
    .await;
    let (_, ap2) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/scope/apply"),
        Some(&token),
        Some(json!({"target": "another.example.org", "scopeType": "domain"})),
    )
    .await;
    assert_eq!(ap2["data"]["state"], "pending", "{ap2}");
    let (_, pol_get) = call(
        &app,
        Method::GET,
        "/business/scope/policy",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(pol_get["data"]["mode"], "off", "{pol_get}");

    // ---------- 任务批量 / 分类 / 元数据 / 关系 ----------
    let (_, batch) = call(&app, Method::POST, "/business/task/batch", Some(&token), Some(json!({"taskName": "批量", "targets": [target, target], "goal": "批量资产盘点", "category": "资产测绘"}))).await;
    assert_eq!(batch["code"], 200, "{batch}");
    let bids = batch["data"]["taskIds"].as_array().unwrap().clone();
    assert_eq!(bids.len(), 2);
    let bid = bids[0].as_i64().unwrap();
    let (_, meta) = call(
        &app,
        Method::PUT,
        &format!("/business/task/{bid}/meta"),
        Some(&token),
        Some(json!({"category": "专项", "tags": "web,idor"})),
    )
    .await;
    assert_eq!(meta["code"], 200, "{meta}");
    assert_eq!(meta["data"]["category"], "专项");
    let (_, cats) = call(
        &app,
        Method::GET,
        "/business/task/categories",
        Some(&token),
        None,
    )
    .await;
    assert!(
        cats["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "专项"),
        "{cats}"
    );
    let (_, rel) = call(
        &app,
        Method::POST,
        &format!("/business/task/{bid}/relations"),
        Some(&token),
        Some(json!({"relatedTaskId": tid, "kind": "followup"})),
    )
    .await;
    assert_eq!(rel["code"], 200, "{rel}");
    let rid = rel["data"]["relationId"].as_i64().unwrap();
    let (_, rell) = call(
        &app,
        Method::GET,
        &format!("/business/task/{bid}/relations"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rell["data"].as_array().unwrap().len(), 1);
    let (_, reld) = call(
        &app,
        Method::DELETE,
        &format!("/business/task/relations/{rid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(reld["code"], 200, "{reld}");

    // ---------- 设置聚合 / 宿主工具目录 / 调度 ----------
    let (_, settings) = call(
        &app,
        Method::GET,
        "/business/settings/all",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(settings["code"], 200, "{settings}");
    assert_eq!(settings["data"]["scope"]["autoApprove"], "off");
    assert!(
        settings["data"]["i18n"]["locales"]
            .as_array()
            .unwrap()
            .len()
            == 5
    );
    let (_, cat) = call(
        &app,
        Method::GET,
        "/business/hostenv/catalog",
        Some(&token),
        None,
    )
    .await;
    let cat_total = cat["data"]["total"].as_i64().unwrap_or(0);
    assert!(cat_total >= 92, "{cat}");
    assert_eq!(
        cat["data"]["tools"].as_array().unwrap().len() as i64,
        cat_total,
        "{cat}"
    );
    let (_, pv) = call(
        &app,
        Method::PUT,
        "/business/scheduler/peak-valley",
        Some(&token),
        Some(json!({"enabled": false, "peakStart": "09:00", "peakEnd": "18:00"})),
    )
    .await;
    assert_eq!(pv["code"], 200, "{pv}");
    let (_, sch) = call(
        &app,
        Method::GET,
        "/business/scheduler/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sch["data"]["peakValley"]["enabled"], false, "{sch}");

    // ---------- LLM 角色路由 / 定价 / 原始记录 ----------
    let (_, price) = call(
        &app,
        Method::PUT,
        "/business/llm/pricing",
        Some(&token),
        Some(json!({"model": "mock-ruoyi-agent", "inputPerM": 1.0, "outputPerM": 2.0})),
    )
    .await;
    assert_eq!(price["code"], 200, "{price}");
    let (_, role) = call(
        &app,
        Method::PUT,
        "/business/llm/profile/1/role",
        Some(&token),
        Some(json!({"role": "worker"})),
    )
    .await;
    assert_eq!(role["code"], 200, "{role}");
    // 直接经通道池调用一次 mock 模型，产生带原始请求/响应与成本的记录
    // 种子已执行真实化迁移（移除 mock 通道），测试自行创建离线通道
    let (_, lp) = call(
        &app,
        Method::POST,
        "/business/llm/profile",
        Some(&token),
        Some(json!({
            "profileName": "测试离线通道", "baseUrl": "", "apiKey": "",
            "model": "mock-ruoyi-agent", "status": "0", "isDefault": true, "remark": "maturity test"
        })),
    )
    .await;
    assert_eq!(lp["code"], 200, "{lp}");
    let test_pid = lp["data"]["profileId"].as_i64().unwrap_or(0);
    let (_, lr) = call(
        &app,
        Method::PUT,
        &format!("/business/llm/profile/{test_pid}/role"),
        Some(&token),
        Some(json!({"role": "worker"})),
    )
    .await;
    assert_eq!(lr["code"], 200, "{lr}");
    let req = ModelRequest {
        model: "worker".into(),
        system: "test".into(),
        messages: vec![TranscriptMessage::user("hello")],
        tools: vec![],
    };
    let resp = ruoyi_server::llm::complete_with_pool(&state, tid, "worker-1", req)
        .await
        .expect("mock pool call");
    assert!(!resp.content.is_empty());
    let (_, recs) = call(
        &app,
        Method::GET,
        "/business/llm/records?raw=1&limit=10",
        Some(&token),
        None,
    )
    .await;
    let row = &recs["data"][0];
    assert_eq!(row["role"], "worker", "{row}");
    assert!(row["costUsd"].as_f64().unwrap_or(0.0) > 0.0, "{row}");
    assert!(
        row["requestJson"].as_str().unwrap_or("").contains("hello"),
        "{row}"
    );
    assert!(
        row["responseJson"].as_str().unwrap_or("").len() > 2,
        "{row}"
    );
    let (_, pool) = call(
        &app,
        Method::GET,
        "/business/llm/pool/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(pool["data"]["profiles"][0]["role"], "worker", "{pool}");
    assert!(
        pool["data"]["byRole"].as_array().unwrap().len() >= 1,
        "{pool}"
    );

    // ---------- 漏洞情报：版本区间 / 同步水位 / 资产指纹反查 ----------
    let (_, synced) = call(&app, Method::POST, "/business/vulnintel/sync", Some(&token), Some(json!({
        "source": "kev",
        "entries": [{"cve": "CVE-2025-7777", "title": "Spring Framework 远程代码执行", "severity": "critical", "summary": "Spring Framework 版本受影响", "pocAvailable": true, "versionStart": "5.0.0", "versionEnd": "5.3.17", "cvss": 9.8}]
    }))).await;
    assert_eq!(synced["code"], 200, "{synced}");
    let (_, ss) = call(
        &app,
        Method::GET,
        "/business/vulnintel/sync-state",
        Some(&token),
        None,
    )
    .await;
    assert!(
        ss["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["source"] == "kev" && s["lastCount"].as_i64().unwrap_or(0) >= 1),
        "{ss}"
    );
    let (_, cv) = call(
        &app,
        Method::GET,
        "/business/vulnintel/check-version?cve=CVE-2025-7777&version=5.3.10",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cv["data"]["versionInRange"], true, "{cv}");
    let (_, cv2) = call(
        &app,
        Method::GET,
        "/business/vulnintel/check-version?cve=CVE-2025-7777&version=6.0.0",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cv2["data"]["versionInRange"], false, "{cv2}");
    // 资产指纹命中
    state.db.execute("UPDATE biz_asset SET fingerprint = 'Spring Framework 5.3.10', service = 'http' WHERE task_id = ?", &[json!(tid)]).unwrap();
    let (_, ma) = call(
        &app,
        Method::POST,
        "/business/vulnintel/match-assets",
        Some(&token),
        Some(json!({"taskId": tid})),
    )
    .await;
    assert_eq!(ma["code"], 200, "{ma}");
    assert!(ma["data"]["matched"].as_i64().unwrap() >= 1, "{ma}");
    assert!(ma["data"]["hintsCreated"].as_i64().unwrap() >= 1, "{ma}");

    // ---------- MCP 健康检查（HTTP JSON-RPC） ----------
    let (_, mcp) = call(
        &app,
        Method::POST,
        "/business/mcp",
        Some(&token),
        Some(json!({"name": "mock-mcp", "transport": "http", "url": format!("{target}/mcp")})),
    )
    .await;
    assert_eq!(mcp["code"], 200, "{mcp}");
    let (_, hc) = call(
        &app,
        Method::POST,
        "/business/mcp/health/check",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(hc["code"], 200, "{hc}");
    assert!(
        hc["data"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "mock-mcp" && r["status"] == "ok" && r["toolCount"] == 2),
        "{hc}"
    );
    let (_, ml) = call(&app, Method::GET, "/business/mcp/list", Some(&token), None).await;
    let mrow = ml["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "mock-mcp")
        .cloned()
        .unwrap();
    assert_eq!(mrow["status"], "ok", "{mrow}");
    assert_eq!(mrow["toolCount"], 2, "{mrow}");

    // ---------- WebShell 台账 ----------
    let (_, ws) = call(&app, Method::POST, "/business/webshell", Some(&token), Some(json!({"name": "测试台账", "url": "http://127.0.0.1/shell.php", "kind": "php", "note": "演练登记"}))).await;
    assert_eq!(ws["code"], 200, "{ws}");
    let wsid = ws["data"]["webshellId"].as_i64().unwrap();
    let (_, wsa) = call(
        &app,
        Method::POST,
        &format!("/business/webshell/{wsid}/audit"),
        Some(&token),
        Some(json!({"note": "已复核归属与清理计划"})),
    )
    .await;
    assert_eq!(wsa["code"], 200, "{wsa}");
    let (_, wsl) = call(
        &app,
        Method::GET,
        "/business/webshell/list",
        Some(&token),
        None,
    )
    .await;
    assert!(
        wsl["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["webshellId"] == wsid && w["note"].as_str().unwrap().contains("审计")),
        "{wsl}"
    );

    // ---------- 报告版本 / 一漏洞一 docx zip / 诊断包 / 流量保留 ----------
    let (_, gen_report) = call(
        &app,
        Method::POST,
        "/business/report/generate",
        Some(&token),
        Some(json!({"taskId": tid})),
    )
    .await;
    assert_eq!(gen_report["code"], 200, "{gen_report}");
    let rpid = gen_report["data"]["reportId"].as_i64().unwrap();
    let (_, vers) = call(
        &app,
        Method::GET,
        &format!("/business/report/{rpid}/versions"),
        Some(&token),
        None,
    )
    .await;
    assert!(vers["data"].as_array().unwrap().len() >= 1, "{vers}");
    let (st, zip_bytes, ct) = call_raw(
        &app,
        Method::GET,
        &format!("/business/report/{rpid}/docx-zip"),
        Some(&token),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("zip"), "{ct}");
    assert_eq!(&zip_bytes[..2], b"PK");
    let (st, diag, ct) = call_raw(
        &app,
        Method::GET,
        "/business/diagnostics/export",
        Some(&token),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("zip"));
    assert_eq!(&diag[..2], b"PK");
    let diag_s = String::from_utf8_lossy(&diag);
    assert!(
        diag_s.contains("version.json") && diag_s.contains("metrics.json"),
        "diagnostics zip entries missing"
    );
    let (_, rs) = call(
        &app,
        Method::GET,
        "/business/traffic/retention/status?days=1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rs["code"], 200, "{rs}");
    let (_, rc) = call(
        &app,
        Method::POST,
        "/business/traffic/retention/cleanup",
        Some(&token),
        Some(json!({"days": 1, "dryRun": true})),
    )
    .await;
    assert_eq!(rc["data"]["dryRun"], true, "{rc}");
    assert_eq!(rc["data"]["deleted"], 0, "{rc}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn build_plain_wxapkg(files: &[(&str, &str)]) -> Vec<u8> {
    let mut index: Vec<u8> = Vec::new();
    index.extend_from_slice(&(files.len() as u32).to_be_bytes());
    let mut body: Vec<u8> = Vec::new();
    let mut entries: Vec<(String, u32, u32)> = Vec::new();
    for (name, content) in files {
        let nb = name.as_bytes();
        let off = body.len() as u32;
        body.extend_from_slice(content.as_bytes());
        entries.push((name.to_string(), off, content.len() as u32));
        index.extend_from_slice(&(nb.len() as u32).to_be_bytes());
        index.extend_from_slice(nb);
        // 占位 offset/size，稍后按绝对偏移回填
        index.extend_from_slice(&0u32.to_be_bytes());
        index.extend_from_slice(&(content.len() as u32).to_be_bytes());
    }
    let index_len = index.len() as u32;
    let body_len = body.len() as u32;
    let data_start = 14 + index_len;
    // 回填绝对 offset
    let mut cursor = 4;
    for (name, off, _sz) in &entries {
        let nlen = name.as_bytes().len();
        let pos = cursor + 4 + nlen;
        let abs = data_start + off;
        index[pos..pos + 4].copy_from_slice(&abs.to_be_bytes());
        cursor = pos + 8;
    }
    let mut out = Vec::new();
    out.push(0xBE);
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&index_len.to_be_bytes());
    out.extend_from_slice(&body_len.to_be_bytes());
    out.push(0xED);
    out.extend_from_slice(&index);
    out.extend_from_slice(&body);
    out
}

#[tokio::test]
async fn env_capabilities_detect_and_complete() {
    use base64::Engine as _;
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let target = spawn_target().await;

    // 1) 宿主环境 92 项探测 + 能力列表 + hostd banner
    let (_, inv) = call(
        &app,
        Method::GET,
        "/business/hostenv/catalog",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(inv["code"], 200, "{inv}");
    let d = &inv["data"];
    let total = d["total"].as_i64().unwrap_or(0);
    assert!(total >= 92, "{d}");
    assert_eq!(d["tools"].as_array().unwrap().len() as i64, total);
    assert_eq!(d["categories"].as_array().unwrap().len(), 13);
    assert_eq!(
        d["available"].as_i64().unwrap() + d["missing"].as_i64().unwrap(),
        total
    );
    assert!(d["hostd"]["banner"].as_str().unwrap_or("").len() > 0, "{d}");
    assert!(
        d["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["purpose"].as_str().unwrap_or("").len() > 0 && t["available"].is_boolean())
    );
    let caps = d["capabilities"].as_array().unwrap();
    assert_eq!(caps.len(), 4, "{caps:?}");
    for key in ["web_search", "vision", "miniapp_unpack", "ssh_tunnel"] {
        assert!(
            caps.iter().any(|c| c["key"] == key
                && c["available"].is_boolean()
                && c["hint"].as_str().unwrap_or("").len() > 0),
            "missing capability {key}"
        );
    }
    let (_, caps2) = call(
        &app,
        Method::GET,
        "/business/capabilities/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(caps2["code"], 200, "{caps2}");
    assert_eq!(caps2["data"]["capabilities"].as_array().unwrap().len(), 4);
    // 宿主工具探测：至少 bash/curl 等在 PATH 中（具体环境可能不同，仅要求至少一个可用且缺失项有安装提示）
    let tools = d["tools"].as_array().unwrap();
    assert!(
        tools.iter().any(|t| t["available"] == true),
        "expected at least one host tool available"
    );
    assert!(
        tools
            .iter()
            .filter(|t| t["available"] == false)
            .all(|t| t["install"].as_str().unwrap_or("").len() > 0),
        "missing tools must carry install hints"
    );

    // 2) 联网搜索：未配置 → 提示；配置 generic 网关后真实请求 mock
    let (_, ws0) = call(
        &app,
        Method::POST,
        "/business/tool/web-search",
        Some(&token),
        Some(json!({"query": "ruoyi"})),
    )
    .await;
    assert_eq!(ws0["code"], 200, "{ws0}");
    assert_eq!(ws0["data"]["ok"], false);
    assert_eq!(ws0["data"]["configured"], false);
    assert!(ws0["data"]["hints"].as_array().unwrap().len() >= 2);
    for (k, v, name) in [
        ("biz.search.provider", "generic".to_string(), "搜索后端"),
        (
            "biz.search.base_url",
            format!("{target}/search"),
            "搜索网关地址",
        ),
        ("biz.search.api_key", "test-key".to_string(), "搜索凭据"),
    ] {
        state
            .db
            .insert(
                "sys_config",
                &[
                    ("config_name", json!(name)),
                    ("config_key", json!(k)),
                    ("config_value", json!(v)),
                    ("config_type", json!("N")),
                    ("create_by", json!("admin")),
                    ("create_time", json!(ruoyi_core::time::now_string())),
                ],
            )
            .unwrap();
    }
    let (_, ws1) = call(
        &app,
        Method::POST,
        "/business/tool/web-search",
        Some(&token),
        Some(json!({"query": "ruoyi", "count": 3})),
    )
    .await;
    assert_eq!(ws1["code"], 200, "{ws1}");
    assert_eq!(ws1["data"]["ok"], true, "{ws1}");
    assert_eq!(ws1["data"]["provider"], "generic", "{ws1}");
    assert!(
        ws1["data"]["results"][0]["url"]
            .as_str()
            .unwrap()
            .contains("example.com"),
        "{ws1}"
    );
    let workdir = state.config.data_dir.join("tasks").join("1");
    let ex = AgentToolExecutor::new(
        state.clone(),
        1,
        workdir.clone(),
        "worker-1".into(),
        0,
        false,
    );
    let r = ex
        .execute("w1", "web_search", &json!({"query": "ruoyi"}))
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("example.com"), "{}", r.stdout);

    // 3) 视觉分析：未配置 → 提示；配置 vision 通道后真实调用 mock；本地图片路径 + 越界拒绝
    let (_, v0) = call(
        &app,
        Method::POST,
        "/business/tool/vision",
        Some(&token),
        Some(json!({"images": ["data:image/png;base64,iVBORw0KGgo="]})),
    )
    .await;
    assert_eq!(v0["code"], 200, "{v0}");
    assert_eq!(v0["data"]["ok"], false);
    assert_eq!(v0["data"]["configured"], false);
    state
        .db
        .insert(
            "biz_llm_profile",
            &[
                ("profile_name", json!("vision-test")),
                ("base_url", json!(format!("{target}/v1"))),
                ("api_key", json!("vision-key")),
                ("model", json!("gpt-4o")),
                ("role", json!("vision")),
                ("is_default", json!(0)),
                ("status", json!("0")),
                ("priority", json!(0)),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let (_, v1) = call(&app, Method::POST, "/business/tool/vision", Some(&token), Some(json!({"taskId": 1, "images": ["data:image/png;base64,iVBORw0KGgo="], "prompt": "描述图片"}))).await;
    assert_eq!(v1["code"], 200, "{v1}");
    assert_eq!(v1["data"]["ok"], true, "{v1}");
    assert!(
        v1["data"]["answer"]
            .as_str()
            .unwrap()
            .contains("ruoyi-vision"),
        "{v1}"
    );
    // 本地图片（任务目录内）
    let task_dir = state.config.data_dir.join("tasks").join("1");
    std::fs::create_dir_all(&task_dir).unwrap();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(b"fake-png-body");
    std::fs::write(task_dir.join("shot.png"), &png).unwrap();
    let r = ex
        .execute(
            "v2",
            "vision_analyze",
            &json!({"images": ["shot.png"], "prompt": "看图"}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("ruoyi-vision"), "{}", r.stdout);
    let r_bad = ex
        .execute(
            "v3",
            "vision_analyze",
            &json!({"images": ["../../../etc/passwd"]}),
        )
        .await;
    assert_eq!(
        r_bad.return_code, 1,
        "path traversal must be rejected: {}",
        r_bad.stdout
    );

    // 4) 小程序解包：明文 wxapkg（自动选择 python 脚本或 Rust 回退）+ 路径穿越拒绝
    let pkg = build_plain_wxapkg(&[
        ("app.json", "{\"pages\":[\"pages/index/index\"]}"),
        (
            "pages/index/index.js",
            "Page({data:{}}); const appid='wx1234567890abcdef'; const api='https://api.shop.example.com/v1/user';",
        ),
    ]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&pkg);
    let (_, up) = call(&app, Method::POST, "/business/miniapp/unpack", Some(&token), Some(json!({
        "taskId": 1, "filename": "demo.wxapkg", "contentBase64": b64, "appid": "wx1234567890abcdef"
    }))).await;
    assert_eq!(up["code"], 200, "{up}");
    assert_eq!(up["data"]["ok"], true, "{up}");
    assert!(up["data"]["files"].as_i64().unwrap() >= 2, "{up}");
    assert!(
        up["data"]["fileList"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_str().unwrap_or("").contains("app.json")),
        "{up}"
    );
    assert!(
        up["data"]["sourceDir"].as_str().unwrap_or("").len() > 0,
        "{up}"
    );
    let audit = &up["data"]["audit"];
    assert!(
        audit["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("api.shop.example.com")),
        "{audit}"
    );
    // 解包产物自动登记资产（AppID / 接口域名）
    let asset_cnt = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_asset WHERE task_id = 1 AND source = 'miniapp-unpack'",
            &[],
        )
        .unwrap_or(0);
    assert!(
        asset_cnt >= 1,
        "miniapp assets should be registered, got {asset_cnt}"
    );
    let bad_pkg = build_plain_wxapkg(&[("../evil.txt", "x")]);
    let bad_b64 = base64::engine::general_purpose::STANDARD.encode(&bad_pkg);
    let (bad_st, bad_up) = call(
        &app,
        Method::POST,
        "/business/miniapp/unpack",
        Some(&token),
        Some(json!({"taskId": 1, "filename": "bad.wxapkg", "contentBase64": bad_b64})),
    )
    .await;
    assert!(
        bad_st != StatusCode::OK || bad_up["data"]["ok"] == false,
        "path traversal package must be rejected: {bad_up}"
    );
    // Agent 工具 miniapp_unpack（path 指向任务目录内）
    std::fs::write(task_dir.join("mini.wxapkg"), &pkg).unwrap();
    let r = ex
        .execute(
            "m1",
            "miniapp_unpack",
            &json!({"path": "mini.wxapkg", "filename": "mini.wxapkg"}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("app.json"), "{}", r.stdout);

    // 5) SSH 隧道：环境探测 + 无 ssh/sshpass 时返回可操作提示；有则真实起停
    let (_, eg) = call(&app, Method::POST, "/business/egress/ssh", Some(&token), Some(json!({"name": "tunnel-test", "host": "127.0.0.1", "port": 22, "username": "ops", "password": "secret-pass"}))).await;
    assert_eq!(eg["code"], 200, "{eg}");
    let egid = eg["data"]["egressId"].as_i64().unwrap();
    let (_, tun) = call(
        &app,
        Method::POST,
        &format!("/business/egress/ssh/{egid}/tunnel/start"),
        Some(&token),
        Some(json!({"mode": "socks5"})),
    )
    .await;
    assert_eq!(tun["code"], 200, "{tun}");
    if tun["data"]["ok"] == true {
        let (_, tl) = call(
            &app,
            Method::GET,
            "/business/egress/tunnels",
            Some(&token),
            None,
        )
        .await;
        assert!(
            tl["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["egressId"] == egid && t["mode"] == "socks5"),
            "{tl}"
        );
        let (_, stp) = call(
            &app,
            Method::POST,
            &format!("/business/egress/ssh/{egid}/tunnel/stop"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(stp["data"]["stopped"], true, "{stp}");
    } else {
        assert_eq!(tun["data"]["configured"], false, "{tun}");
        assert!(
            tun["data"]["error"].as_str().unwrap_or("").len() > 0
                || tun["data"]["hints"]
                    .as_array()
                    .map(|a| !a.is_empty())
                    .unwrap_or(false),
            "{tun}"
        );
    }
    let (_, tl2) = call(
        &app,
        Method::GET,
        "/business/egress/tunnels",
        Some(&token),
        None,
    )
    .await;
    assert!(tl2["data"].is_array(), "{tl2}");

    let _ = std::fs::remove_dir_all(&dir);
}
