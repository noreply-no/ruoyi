//! 扩展能力端到端测试：自主任务引擎、原生 HTTP + cookie 会话、流量/回放、拦截审批队列、
//! 证据附件、凭据池、Program Profile、漏洞 DOCX/复测/回归/谱系、技能/MCP/通知/情报/知识库、
//! 任务模板/归档、LLM 通道池、MFA、dataScope 与初始化。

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
        std::env::temp_dir().join(format!("ruoyi-ext-test-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db =
        Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败（请设置 RUOYI_TEST_PG_DSN）");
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

async fn call_bytes(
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
    v["token"].as_str().expect("token field").to_string()
}

/// 本地模拟目标：/login 下发会话 cookie，/profile 校验 cookie，/api/users 返回敏感数据。
async fn spawn_target() -> String {
    let app = Router::new()
        .route(
            "/login",
            post(|headers: axum::http::HeaderMap, body: String| async move {
                let ct = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let (user, pass) = if ct.contains("json") {
                    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    (
                        v.get("username").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        v.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    )
                } else {
                    let mut u = String::new();
                    let mut pw = String::new();
                    for pair in body.split('&') {
                        if let Some((k, val)) = pair.split_once('=') {
                            let val = val.replace('+', " ").replace("%40", "@");
                            if k == "username" {
                                u = val;
                            } else if k == "password" {
                                pw = val;
                            }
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
        .route("/api/users", get(|| async { Json(json!({"code":200,"data":{"userId":2,"phonenumber":"15888888888"}})) }))
        .route("/echo", post(|body: String| async move { Json(json!({"echo": body})) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{}", addr.port())
}

#[tokio::test]
async fn engine_autonomous_run_plan_review_and_controls() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // 新建任务 + 操作约束
    let (_, created) = call(&app, Method::POST, "/business/task", Some(&token), Some(json!({
        "taskName": "引擎自主推进测试", "target": "http://127.0.0.1:8080", "goal": "验证 /api/users 水平越权并登记证据", "mode": "mock"
    }))).await;
    assert_eq!(created["code"], 200, "{created}");
    let tid = created["data"]["taskId"].as_i64().unwrap();
    let (_, cst) = call(
        &app,
        Method::POST,
        "/business/constraint",
        Some(&token),
        Some(json!({"taskId": tid, "kind": "forbid", "content": "禁止修改业务数据"})),
    )
    .await;
    assert_eq!(cst["code"], 200);

    // 启动后台引擎
    let (_, started) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/start"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(started["code"], 200, "{started}");
    assert_eq!(started["data"]["engine"], "started");

    // 轮询引擎状态直到完成
    let mut st = Value::Null;
    for _ in 0..200 {
        let (_, s) = call(
            &app,
            Method::GET,
            &format!("/business/task/{tid}/engine"),
            Some(&token),
            None,
        )
        .await;
        st = s["data"].clone();
        if st["running"] == false && st["taskStatus"] == "completed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        st["taskStatus"], "completed",
        "engine did not complete: {st}"
    );
    assert_eq!(st["running"], false);
    assert_eq!(st["phase"], "completed");
    let intents = st["intents"].as_array().unwrap();
    assert!(intents.len() >= 3, "intents={intents:?}");
    assert!(
        intents.iter().all(|i| i["state"] == "done"),
        "intents={intents:?}"
    );
    assert!(
        intents
            .iter()
            .any(|i| i["summary"].as_str().unwrap_or("").contains("操作约束")
                || i["summary"].as_str().unwrap_or("").contains("越权"))
    );
    let goals = st["goals"].as_array().unwrap();
    assert!(
        goals.iter().all(|g| g["goalMet"] == true),
        "goals={goals:?}"
    );
    let kinds: Vec<String> = st["activities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["kind"].as_str().map(|s| s.to_string()))
        .collect();
    for expect in [
        "engine_start",
        "intent_created",
        "intent_claim",
        "harness_run",
        "intent_done",
        "goal_gate",
        "report_generated",
        "engine_completed",
    ] {
        assert!(
            kinds.iter().any(|k| k == expect),
            "missing activity {expect}: {kinds:?}"
        );
    }

    // BabelTele：引擎 Planner↔Worker 通信必须真实经 Agent 总线封缄并落库
    let (_, bmsgs) = call(
        &app,
        Method::GET,
        &format!("/business/babel/messages?taskId={tid}&limit=50"),
        Some(&token),
        None,
    )
    .await;
    let b_rows = bmsgs["rows"].as_array().unwrap();
    assert!(
        b_rows.iter().any(|m| {
            m["channel"] == "agent"
                && m["sender"] == "planner"
                && m["receiver"].as_str().unwrap_or("").starts_with("worker")
        }),
        "engine should seal planner->worker agent messages: {bmsgs}"
    );
    assert!(
        b_rows.iter().any(|m| {
            m["sender"].as_str().unwrap_or("").starts_with("worker") && m["receiver"] == "planner"
        }),
        "engine should seal worker->planner agent messages: {bmsgs}"
    );
    let (_, bstats) = call(
        &app,
        Method::GET,
        "/business/babel/stats",
        Some(&token),
        None,
    )
    .await;
    assert!(
        bstats["data"]["persisted"]["agentMessages"]
            .as_i64()
            .unwrap()
            >= 3,
        "persisted agent messages: {bstats}"
    );
    assert!(
        bstats["data"]["persisted"]["agentSourceTokens"]
            .as_i64()
            .unwrap()
            > 0,
        "persisted token aggregation: {bstats}"
    );
    // BabelTele 封缄接口必须走真实总线并落库（返回 messageId，可在最近消息中查到）
    let (_, sealed) = call(
        &app,
        Method::POST,
        "/business/babel/seal",
        Some(&token),
        Some(json!({
            "from": "planner",
            "to": "worker",
            "channel": "agent",
            "taskId": tid,
            "content": "planner 通知 worker：请检查 /api/users?id=2 的越权，目标 http://127.0.0.1:8080/api/users"
        })),
    )
    .await;
    assert_eq!(sealed["code"], 200, "{sealed}");
    assert!(
        sealed["data"]["messageId"].as_i64().unwrap() > 0,
        "{sealed}"
    );
    assert_eq!(sealed["data"]["contentEncoding"], "babeltele/1.0");
    assert_eq!(sealed["data"]["audit"]["passed"], true, "{sealed}");
    let (_, bmsgs2) = call(
        &app,
        Method::GET,
        &format!("/business/babel/messages?taskId={tid}&limit=50"),
        Some(&token),
        None,
    )
    .await;
    let sealed_id = sealed["data"]["messageId"].as_i64().unwrap();
    assert!(
        bmsgs2["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["messageId"].as_i64() == Some(sealed_id)),
        "sealed message should be persisted: {bmsgs2}"
    );

    // 任务详情 / 图谱 / 覆盖 / 前沿 / 活动
    let (_, td) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(td["data"]["task"]["status"], "completed");
    assert!(td["data"]["task"]["findingCount"].as_i64().unwrap() >= 1);
    let (_, graph) = call(
        &app,
        Method::GET,
        &format!("/business/graph/exploration?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    let nodes = graph["data"]["nodes"].as_array().unwrap();
    assert!(nodes.iter().any(|n| n["kind"] == "intent"));
    assert!(nodes.iter().any(|n| n["kind"] == "finding"));
    assert!(
        graph["data"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["relation"] == "yields")
    );
    let (_, cov) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/coverage"),
        Some(&token),
        None,
    )
    .await;
    assert!(cov["data"]["assetTotal"].as_i64().unwrap() >= 1);
    assert!(cov["data"]["coveredAssets"].as_i64().unwrap() >= 1);
    let (_, fr) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/frontier"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(fr["data"]["openIntents"].as_array().unwrap().len(), 0);
    let (_, act) = call(
        &app,
        Method::GET,
        &format!("/business/activity/list?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert!(act["data"].as_array().unwrap().len() >= 6);
    let (_, lineage) = call(
        &app,
        Method::GET,
        "/business/finding/3/lineage",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(lineage["code"], 200, "{lineage}");

    // plan-review：创建 8 条意图但不批准；随后 start 复用它们，并测试 pause → stop 控制
    let (_, created2) = call(&app, Method::POST, "/business/task", Some(&token), Some(json!({
        "taskName": "引擎控制测试", "target": "http://127.0.0.1:8080", "goal": "验证越权并输出报告", "mode": "mock"
    }))).await;
    let tid2 = created2["data"]["taskId"].as_i64().unwrap();
    let intents8: Vec<String> = (1..=8)
        .map(|i| format!("计划阶段 {i}：复核接口与证据"))
        .collect();
    let (_, pr) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid2}/plan-review"),
        Some(&token),
        Some(json!({"intents": intents8, "approve": false})),
    )
    .await;
    assert_eq!(pr["code"], 200, "{pr}");
    assert_eq!(pr["data"]["intents"].as_array().unwrap().len(), 8);
    let (_, getpr) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid2}/plan-review"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(getpr["data"]["intents"].as_array().unwrap().len(), 8);
    let (_, started2) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid2}/start"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(started2["code"], 200);
    let (_, paused) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid2}/engine/pause"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(paused["code"], 200, "{paused}");
    let mut saw_paused = false;
    for _ in 0..60 {
        let (_, s) = call(
            &app,
            Method::GET,
            &format!("/business/task/{tid2}/engine"),
            Some(&token),
            None,
        )
        .await;
        if s["data"]["paused"] == true || s["data"]["taskStatus"] == "paused" {
            saw_paused = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
    assert!(saw_paused, "engine should enter paused state");
    let (_, stopped) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid2}/engine/stop"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(stopped["code"], 200, "{stopped}");
    let mut final_status = String::new();
    for _ in 0..100 {
        let (_, s) = call(
            &app,
            Method::GET,
            &format!("/business/task/{tid2}/engine"),
            Some(&token),
            None,
        )
        .await;
        if s["data"]["running"] == false {
            final_status = s["data"]["taskStatus"].as_str().unwrap_or("").to_string();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    assert_eq!(
        final_status, "stopped",
        "engine should stop after stop signal"
    );

    // 取消意图 + 批量重跑
    let (_, il) = call(
        &app,
        Method::GET,
        &format!("/business/intent/list?taskId={tid2}"),
        Some(&token),
        None,
    )
    .await;
    let iid = il["data"].as_array().unwrap().last().unwrap()["intentId"]
        .as_i64()
        .unwrap();
    let (_, cancelled) = call(
        &app,
        Method::POST,
        &format!("/business/intent/{iid}/cancel"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cancelled["code"], 200, "{cancelled}");
    let (_, rerun) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid2}/intents/rerun"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rerun["code"], 200, "{rerun}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn native_http_traffic_approval_artifacts_credentials_and_profile() {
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

    // 新建任务，目标为本地模拟目标（自动登记为已批准范围）
    let (_, created) = call(&app, Method::POST, "/business/task", Some(&token), Some(json!({
        "taskName": "原生 HTTP 工具测试", "target": target, "goal": "验证用户接口越权", "mode": "mock"
    }))).await;
    let tid = created["data"]["taskId"].as_i64().unwrap();

    // 1) 登录并保存 cookie 会话
    let (_, lg) = call(&app, Method::POST, "/business/tool/http/login", Some(&token), Some(json!({
        "taskId": tid, "sessionName": "alice", "url": format!("{target}/login"), "username": "alice", "password": "s3cret"
    }))).await;
    assert_eq!(lg["code"], 200, "{lg}");
    assert_eq!(lg["data"]["success"], true);
    assert!(lg["data"]["cookiesCount"].as_i64().unwrap() >= 1);
    let login_traffic = lg["data"]["trafficId"].as_i64().unwrap();

    // 2) 带会话请求 /profile 成功；不带会话 401
    let (_, prof) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({
            "taskId": tid, "method": "GET", "url": format!("{target}/profile"), "session": "alice"
        })),
    )
    .await;
    assert_eq!(prof["code"], 200, "{prof}");
    assert_eq!(prof["data"]["statusCode"], 200);
    assert!(
        prof["data"]["body"]
            .as_str()
            .unwrap()
            .contains("alice@example.com")
    );
    let (_, anon) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({
            "taskId": tid, "method": "GET", "url": format!("{target}/profile")
        })),
    )
    .await;
    assert_eq!(anon["data"]["statusCode"], 401);

    // 3) 流量列表 / 主机 / 详情 / 回放
    let (_, tl) = call(
        &app,
        Method::GET,
        &format!("/business/traffic/list?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    let rows = tl["data"].as_array().unwrap();
    assert!(rows.len() >= 3, "traffic rows={}", rows.len());
    assert!(rows[0]["reqHeaders"].is_array());
    let (_, hosts) = call(
        &app,
        Method::GET,
        &format!("/business/traffic/hosts?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(hosts["data"][0]["host"], "127.0.0.1");
    let (_, rep) = call(
        &app,
        Method::POST,
        &format!("/business/traffic/{login_traffic}/replay"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(rep["code"], 200, "{rep}");
    assert_eq!(rep["data"]["replayedFrom"], login_traffic);

    // 4) 范围硬校验：越界目标被拒且记账
    let (_, blocked) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({
            "taskId": tid, "method": "GET", "url": "http://evil.example.net/"
        })),
    )
    .await;
    assert_eq!(blocked["code"], 403, "{blocked}");
    assert!(blocked["msg"].as_str().unwrap().contains("scope_blocked"));
    let (_, viol) = call(
        &app,
        Method::GET,
        &format!("/business/scope/violations/{tid}"),
        Some(&token),
        None,
    )
    .await;
    assert!(viol["data"]["count24h"].as_i64().unwrap() >= 1);

    // 5) 拦截审批：DELETE 命中 ask 规则 → 生成待审批 → 未审批被拒 → 批准 → 携带 approvalId 放行一次 → 再次使用失效
    let (_, ev) = call(&app, Method::POST, "/business/intercept/evaluate", Some(&token), Some(json!({
        "taskId": tid, "kind": "http", "method": "DELETE", "url": format!("{target}/api/users/2")
    }))).await;
    assert_eq!(ev["data"]["action"], "ask", "{ev}");
    assert_eq!(ev["data"]["layer"], "rule");
    let pending_id = ev["data"]["pendingId"].as_i64().unwrap();
    let (_, ask_blocked) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({
            "taskId": tid, "method": "DELETE", "url": format!("{target}/api/users/2")
        })),
    )
    .await;
    assert_eq!(ask_blocked["code"], 601, "{ask_blocked}");
    let (_, pend) = call(
        &app,
        Method::GET,
        &format!("/business/intercept/pending?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(pend["data"].as_array().unwrap().len(), 1);
    let (_, decided) = call(
        &app,
        Method::POST,
        &format!("/business/intercept/pending/{pending_id}/decide"),
        Some(&token),
        Some(json!({"approve": true, "remark": "已确认授权"})),
    )
    .await;
    assert_eq!(decided["code"], 200, "{decided}");
    let (_, approved_req) = call(&app, Method::POST, "/business/tool/http", Some(&token), Some(json!({
        "taskId": tid, "method": "DELETE", "url": format!("{target}/api/users/2"), "approvalId": pending_id
    }))).await;
    assert_eq!(approved_req["code"], 200, "{approved_req}");
    assert_eq!(approved_req["data"]["action"], "allow");
    let (_, reused) = call(&app, Method::POST, "/business/tool/http", Some(&token), Some(json!({
        "taskId": tid, "method": "DELETE", "url": format!("{target}/api/users/2"), "approvalId": pending_id
    }))).await;
    assert_eq!(
        reused["code"], 601,
        "consumed approval must not be reusable: {reused}"
    );
    let (_, hist) = call(
        &app,
        Method::GET,
        &format!("/business/intercept/history?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        hist["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["state"] == "consumed")
    );

    // 6) 启发式安全裁判层：未命中规则的高风险写命令 → ask（layer=judge）
    let (_, jv) = call(
        &app,
        Method::POST,
        "/business/intercept/evaluate",
        Some(&token),
        Some(json!({
            "taskId": tid, "kind": "command", "command": "DELETE FROM users WHERE id = 1"
        })),
    )
    .await;
    assert_eq!(jv["data"]["action"], "ask", "{jv}");
    assert_eq!(jv["data"]["layer"], "judge");
    let (_, jb) = call(
        &app,
        Method::POST,
        "/business/intercept/evaluate",
        Some(&token),
        Some(json!({
            "taskId": tid, "kind": "command", "command": "rm -rf / --no-preserve-root"
        })),
    )
    .await;
    assert_eq!(jb["data"]["action"], "block");

    // 7) Program Profile：拒绝名单 / dry-run 拦截发包
    let (_, pp) = call(&app, Method::PUT, &format!("/business/task/{tid}/program-profile"), Some(&token), Some(json!({
        "programName": "测试众测项目", "platform": "SRC", "allowedHosts": [], "deniedHosts": ["127.0.0.1"], "maxConcurrent": 2, "dryRun": false
    }))).await;
    assert_eq!(pp["code"], 200, "{pp}");
    let (_, denied) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({"taskId": tid, "method": "GET", "url": format!("{target}/echo")})),
    )
    .await;
    assert_eq!(denied["code"], 403, "{denied}");
    assert!(denied["msg"].as_str().unwrap().contains("program_blocked"));
    let (_, pp2) = call(
        &app,
        Method::PUT,
        &format!("/business/task/{tid}/program-profile"),
        Some(&token),
        Some(json!({"programName": "测试众测项目", "deniedHosts": [], "dryRun": true})),
    )
    .await;
    assert_eq!(pp2["code"], 200);
    let (_, dry) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({"taskId": tid, "method": "GET", "url": format!("{target}/echo")})),
    )
    .await;
    assert_eq!(dry["code"], 403, "{dry}");
    assert!(dry["msg"].as_str().unwrap().contains("dry-run"));
    call(
        &app,
        Method::PUT,
        &format!("/business/task/{tid}/program-profile"),
        Some(&token),
        Some(json!({"programName": "测试众测项目", "deniedHosts": [], "dryRun": false})),
    )
    .await;
    let (_, pp_get) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/program-profile"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(pp_get["data"]["dryRun"], false);

    // 8) 凭据池：密文存储、响应脱敏、登录自检
    let (_, cred) = call(&app, Method::POST, "/business/credential", Some(&token), Some(json!({
        "taskId": tid, "name": "alice 普通账号", "role": "user", "username": "alice", "secret": "s3cret", "loginUrl": format!("{target}/login")
    }))).await;
    assert_eq!(cred["code"], 200, "{cred}");
    let cid = cred["data"]["credentialId"].as_i64().unwrap();
    let (_, cl) = call(
        &app,
        Method::GET,
        &format!("/business/credential/list?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cl["data"][0]["secret"], "********");
    let (_, chk) = call(
        &app,
        Method::POST,
        &format!("/business/credential/{cid}/check"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(chk["code"], 200, "{chk}");
    assert_eq!(chk["data"]["status"], "ok");
    assert!(chk["data"]["cookiesCount"].as_i64().unwrap() >= 1);

    // 9) 证据附件：上传 → 列表/配额 → 下载 → 绑定漏洞 → 删除
    let boundary = "EXTBOUNDARY";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"findingId\"\r\n\r\n1\r\n--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"proof.txt\"\r\nContent-Type: text/plain\r\n\r\nproof-content-ruoyi\r\n--{b}--\r\n",
        b = boundary
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/business/task/{tid}/artifacts"))
        .header("Authorization", format!("Bearer {token}"))
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let up: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(up["code"], 200, "{up}");
    let aid = up["data"]["artifactId"].as_i64().unwrap();
    assert_eq!(up["data"]["findingId"], 1);
    let (_, al) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/artifacts"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(al["data"]["rows"].as_array().unwrap().len(), 1);
    // 数量与容量默认不设上限（0=不限制）
    assert_eq!(al["data"]["quota"]["maxCount"], 0);
    assert_eq!(al["data"]["quota"]["maxBytes"], 0);
    let (st, data, ct) = call_bytes(
        &app,
        Method::GET,
        &format!("/business/artifact/{aid}/download"),
        Some(&token),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("text/plain"));
    assert_eq!(String::from_utf8_lossy(&data), "proof-content-ruoyi");
    let (_, del) = call(
        &app,
        Method::DELETE,
        &format!("/business/artifact/{aid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(del["code"], 200);

    // 10) 工作区文件 + 宿主环境体检
    let (_, w1) = call(
        &app,
        Method::POST,
        "/business/workspace/mkdir",
        Some(&token),
        Some(json!({"taskId": tid, "path": "notes"})),
    )
    .await;
    assert_eq!(w1["code"], 200);
    let (_, w2) = call(
        &app,
        Method::POST,
        "/business/workspace/write",
        Some(&token),
        Some(json!({"taskId": tid, "path": "notes/a.txt", "content": "hello workspace"})),
    )
    .await;
    assert_eq!(w2["code"], 200);
    let (_, w3) = call(
        &app,
        Method::GET,
        &format!("/business/workspace/read?taskId={tid}&path=notes/a.txt"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(w3["data"]["content"], "hello workspace");
    let (_, w4) = call(
        &app,
        Method::GET,
        &format!("/business/workspace/list?taskId={tid}&path=notes"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(w4["data"]["entries"].as_array().unwrap().len(), 1);
    let (_, trav) = call(
        &app,
        Method::GET,
        &format!("/business/workspace/read?taskId={tid}&path=../../etc/passwd"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(trav["code"], 400);
    let (_, he) = call(
        &app,
        Method::GET,
        "/business/hostenv/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(he["data"]["total"], 14);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn docx_finding_lifecycle_and_platform_modules() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // ---------- DOCX 报告与漏洞详情导出 ----------
    let (st, data, ct) = call_bytes(
        &app,
        Method::GET,
        "/business/report/export/1?format=docx",
        Some(&token),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("wordprocessingml"), "ct={ct}");
    assert_eq!(&data[..4], b"PK\x03\x04");
    assert!(data.windows(17).any(|w| w == b"word/document.xml"));
    let (st2, data2, ct2) = call_bytes(
        &app,
        Method::GET,
        "/business/finding/1/export?format=docx",
        Some(&token),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert!(ct2.contains("wordprocessingml"));
    assert_eq!(&data2[..4], b"PK\x03\x04");

    // ---------- 流量绑定 → 漏洞详情/复测/回归/谱系 ----------
    let traffic_id = state
        .db
        .insert(
            "biz_traffic",
            &[
                ("task_id", json!(1)),
                ("session", json!("alice")),
                ("method", json!("GET")),
                ("url", json!("http://127.0.0.1:8080/api/users?userId=2")),
                ("host", json!("127.0.0.1")),
                ("path", json!("/api/users")),
                ("status_code", json!(200)),
                ("req_headers", json!([])),
                ("req_body", json!("")),
                ("resp_headers", json!([])),
                (
                    "resp_body",
                    json!("{\"data\":{\"phonenumber\":\"15888888888\"}}"),
                ),
                ("resp_sha256", json!("deadbeef")),
                ("elapsed_ms", json!(12)),
                ("source", json!("native_http")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let (_, bind) = call(
        &app,
        Method::POST,
        "/business/finding/1/traffic",
        Some(&token),
        Some(json!({"trafficId": traffic_id, "note": "越权请求原文"})),
    )
    .await;
    assert_eq!(bind["code"], 200, "{bind}");
    let binding_id = bind["data"]["bindingId"].as_i64().unwrap();
    let (_, fl) = call(
        &app,
        Method::GET,
        "/business/finding/1/traffic",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(fl["data"].as_array().unwrap().len(), 1);
    let (_, detail) = call(
        &app,
        Method::GET,
        "/business/finding/1/detail",
        Some(&token),
        None,
    )
    .await;
    assert!(
        detail["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("绑定流量证据")
    );
    assert!(
        detail["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("userId=2")
    );
    let (_, rt) = call(
        &app,
        Method::POST,
        "/business/finding/1/retests",
        Some(&token),
        Some(json!({"status": "retested", "evidenceLevel": "L3", "note": "复测仍存在"})),
    )
    .await;
    assert_eq!(rt["code"], 200, "{rt}");
    let (_, rts) = call(
        &app,
        Method::GET,
        "/business/finding/1/retests",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rts["data"].as_array().unwrap().len(), 1);
    let (_, reg) = call(
        &app,
        Method::GET,
        "/business/finding/1/regression",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(reg["data"]["passed"], true, "{reg}");
    let (_, lin) = call(
        &app,
        Method::GET,
        "/business/finding/1/lineage",
        Some(&token),
        None,
    )
    .await;
    assert!(lin["data"]["trafficBindings"].as_array().unwrap().len() >= 1);
    assert!(lin["data"]["retests"].as_array().unwrap().len() >= 1);
    let (_, ub) = call(
        &app,
        Method::DELETE,
        &format!("/business/finding-traffic/{binding_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ub["code"], 200);

    // ---------- 技能包 ----------
    let (_, skills) = call(
        &app,
        Method::GET,
        "/business/skill/list",
        Some(&token),
        None,
    )
    .await;
    let skill_rows = skills["data"].as_array().unwrap();
    assert!(skill_rows.len() >= 12, "skills={}", skill_rows.len());
    let (_, matched) = call(
        &app,
        Method::POST,
        "/business/skill/match",
        Some(&token),
        Some(json!({"text": "微信小程序 wxapkg 解包 接口越权"})),
    )
    .await;
    assert_eq!(
        matched["data"][0]["skill"]["name"], "mini-program",
        "{matched}"
    );
    let (_, sk_add) = call(&app, Method::POST, "/business/skill", Some(&token), Some(json!({"name": "custom-skill", "category": "测试", "description": "自定义", "content": "步骤"}))).await;
    assert_eq!(sk_add["code"], 200);
    let sid = sk_add["data"]["skillId"].as_i64().unwrap();
    let (_, sk_del) = call(
        &app,
        Method::DELETE,
        &format!("/business/skill/{sid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sk_del["code"], 200);

    // ---------- MCP 预设 / 注册 / 测试 ----------
    let (_, presets) = call(
        &app,
        Method::GET,
        "/business/mcp/presets",
        Some(&token),
        None,
    )
    .await;
    assert!(presets["data"].as_array().unwrap().len() >= 16, "{presets}");
    let preset_names: Vec<&str> = presets["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    for name in ["Kali MCP 桥接", "Rea 逆向分析", "Ghidra 逆向"] {
        assert!(
            preset_names.contains(&name),
            "缺少 MCP 预设 {name}: {presets}"
        );
    }
    let (_, mcp_add) = call(
        &app,
        Method::POST,
        "/business/mcp",
        Some(&token),
        Some(json!({"name": "本地文件系统", "transport": "stdio", "command": "npx -y fs-mcp"})),
    )
    .await;
    assert_eq!(mcp_add["code"], 200);
    let mid = mcp_add["data"]["serverId"].as_i64().unwrap();
    let (_, mcp_test) = call(
        &app,
        Method::POST,
        &format!("/business/mcp/{mid}/test"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(mcp_test["data"]["status"], "configured", "{mcp_test}");
    let (_, mcp_list) = call(&app, Method::GET, "/business/mcp/list", Some(&token), None).await;
    assert_eq!(mcp_list["data"].as_array().unwrap().len(), 1);
    let (_, mcp_del) = call(
        &app,
        Method::DELETE,
        &format!("/business/mcp/{mid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(mcp_del["code"], 200);

    // ---------- 自定义工具 ----------
    let (_, ct_add) = call(&app, Method::POST, "/business/custom-tool", Some(&token), Some(json!({"name": "my-tool", "kind": "script", "description": "测试", "definition": {"script": "print('hi')"}}))).await;
    let ctid = ct_add["data"]["toolId"].as_i64().unwrap();
    let (_, ct_test) = call(
        &app,
        Method::POST,
        &format!("/business/custom-tool/{ctid}/test"),
        Some(&token),
        Some(json!({"input": "x"})),
    )
    .await;
    assert_eq!(ct_test["data"]["ok"], true);
    let (_, ct_list) = call(
        &app,
        Method::GET,
        "/business/custom-tool/list",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ct_list["data"].as_array().unwrap().len(), 1);

    // ---------- 通知渠道 ----------
    let (_, ch_add) = call(
        &app,
        Method::POST,
        "/business/notify/channel",
        Some(&token),
        Some(json!({"name": "运维群 webhook", "kind": "webhook", "config": {}})),
    )
    .await;
    assert_eq!(ch_add["code"], 200);
    let chid = ch_add["data"]["channelId"].as_i64().unwrap();
    let (_, ch_test) = call(
        &app,
        Method::POST,
        &format!("/business/notify/channel/{chid}/test"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ch_test["data"]["status"], "queued");
    let (_, deliv) = call(
        &app,
        Method::GET,
        "/business/notify/delivery/list",
        Some(&token),
        None,
    )
    .await;
    assert!(deliv["data"].as_array().unwrap().len() >= 1);

    // ---------- 漏洞情报 ----------
    let (_, intel) = call(
        &app,
        Method::GET,
        "/business/vulnintel/list",
        Some(&token),
        None,
    )
    .await;
    assert!(intel["data"].as_array().unwrap().len() >= 12);
    assert!(
        intel["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["cve"] == "CVE-2021-44228")
    );
    // 分页下推：pageSize 限制返回条数（防止真实情报库很大时全量返回拖死前端）
    let (_, intel_page) = call(
        &app,
        Method::GET,
        "/business/vulnintel/list?page=1&pageSize=2",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(intel_page["data"].as_array().unwrap().len(), 2);
    let (_, sync) = call(&app, Method::POST, "/business/vulnintel/sync", Some(&token), Some(json!({"entries": [{"cve": "CVE-TEST-0001", "title": "测试情报", "severity": "high", "summary": "测试摘要", "pocAvailable": true}]}))).await;
    assert_eq!(sync["data"]["upserted"], 1);
    let (_, intel2) = call(
        &app,
        Method::GET,
        "/business/vulnintel/list?keyword=CVE-TEST-0001",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(intel2["data"].as_array().unwrap().len(), 1);

    // ---------- 知识库 ----------
    let (_, kb) = call(&app, Method::POST, "/business/knowledge", Some(&token), Some(json!({"title": "IDOR 验证要点", "content": "替换资源 ID 并对比响应归属", "tags": "越权,IDOR"}))).await;
    let kid = kb["data"]["knowledgeId"].as_i64().unwrap();
    let (_, kbl) = call(
        &app,
        Method::GET,
        "/business/knowledge/list?keyword=IDOR",
        Some(&token),
        None,
    )
    .await;
    let kb_rows = kbl["data"].as_array().unwrap();
    assert!(kb_rows.len() >= 1, "{kbl}");
    assert!(
        kb_rows.iter().any(|x| x["title"] == "IDOR 验证要点"),
        "{kbl}"
    );
    let (_, kbe) = call(&app, Method::PUT, "/business/knowledge", Some(&token), Some(json!({"knowledgeId": kid, "title": "IDOR 验证要点（更新）", "content": "x", "tags": "IDOR"}))).await;
    assert_eq!(kbe["code"], 200);
    let (_, kbd) = call(
        &app,
        Method::DELETE,
        &format!("/business/knowledge/{kid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(kbd["code"], 200);

    // ---------- 任务模板 / Playbook / 归档 ----------
    let (_, tpls) = call(
        &app,
        Method::GET,
        "/business/task-template/list",
        Some(&token),
        None,
    )
    .await;
    let tpl_rows = tpls["data"].as_array().unwrap();
    assert_eq!(tpl_rows.len(), 6);
    assert!(tpl_rows[0]["playbook"].is_array());
    let (_, ft) = call(
        &app,
        Method::POST,
        "/business/task/from-template",
        Some(&token),
        Some(json!({"templateId": 1, "taskName": "模板任务", "target": "http://127.0.0.1:8080"})),
    )
    .await;
    assert_eq!(ft["code"], 200, "{ft}");
    let ftid = ft["data"]["taskId"].as_i64().unwrap();
    assert_eq!(ft["data"]["intents"], 5);
    let (_, ftd) = call(
        &app,
        Method::GET,
        &format!("/business/task/{ftid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ftd["data"]["intents"].as_array().unwrap().len(), 5);
    let (_, arch) = call(
        &app,
        Method::POST,
        &format!("/business/task/{ftid}/archive"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(arch["code"], 200);
    let (_, al) = call(
        &app,
        Method::GET,
        "/business/task/list?pageSize=50",
        Some(&token),
        None,
    )
    .await;
    assert!(
        !al["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["taskId"] == ftid),
        "archived task should be hidden from default list"
    );
    let (_, ars) = call(
        &app,
        Method::GET,
        "/business/task/archives",
        Some(&token),
        None,
    )
    .await;
    assert!(
        ars["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["taskId"] == ftid)
    );
    let (_, rst) = call(
        &app,
        Method::POST,
        &format!("/business/task/{ftid}/restore"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rst["code"], 200);

    // ---------- LLM 通道池 ----------
    // 种子已执行真实化迁移（移除 mock 通道），测试自行建一个离线通道验证池与连通性接口
    let (_, ladd) = call(
        &app,
        Method::POST,
        "/business/llm/profile",
        Some(&token),
        Some(json!({
            "profileName": "测试离线通道", "baseUrl": "", "apiKey": "",
            "model": "mock-ruoyi-agent", "status": "0", "isDefault": true, "remark": "integration test"
        })),
    )
    .await;
    assert_eq!(ladd["code"], 200, "{ladd}");
    let test_pid = ladd["data"]["profileId"].as_i64().unwrap_or(0);
    let (_, pool) = call(
        &app,
        Method::GET,
        "/business/llm/pool/status",
        Some(&token),
        None,
    )
    .await;
    let profiles = pool["data"]["profiles"].as_array().unwrap();
    assert!(profiles.len() >= 1, "{pool}");
    assert!(
        profiles
            .iter()
            .any(|p| p["available"].as_bool().unwrap_or(false)),
        "{pool}"
    );
    let (_, llt) = call(
        &app,
        Method::POST,
        "/business/llm/test",
        Some(&token),
        Some(json!({})),
    )
    .await;
    // 真实化策略：未配置 Base URL 的通道不再走 Mock 透传，连通性测试明确失败
    assert_eq!(llt["data"]["ok"], false, "{llt}");
    assert_eq!(llt["data"]["mock"], false, "{llt}");
    assert!(
        llt["data"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("Base URL"),
        "{llt}"
    );
    let _ = call(
        &app,
        Method::DELETE,
        &format!("/business/llm/profile/{test_pid}"),
        Some(&token),
        None,
    )
    .await;
    let (_, recs) = call(
        &app,
        Method::GET,
        "/business/llm/records",
        Some(&token),
        None,
    )
    .await;
    assert!(recs["data"].is_array());
    let (_, qr) = call(
        &app,
        Method::POST,
        "/business/llm/quota/refresh",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(qr["code"], 200);
    let (_, prst) = call(
        &app,
        Method::POST,
        "/business/llm/pool/reset",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(prst["code"], 200);

    // ---------- 评测自检（10 项确定性场景） ----------
    let (_, sc) = call(
        &app,
        Method::GET,
        "/business/eval/scenarios",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sc["data"]["total"], 10);
    let (_, er) = call(&app, Method::POST, "/business/eval/run", Some(&token), None).await;
    assert_eq!(er["data"]["allPassed"], true, "eval failures: {er}");

    // ---------- MFA：setup → enable → 登录需要第二因子 → verify 签发 JWT → disable ----------
    let (_, setup) = call(
        &app,
        Method::POST,
        "/business/mfa/setup",
        Some(&token),
        None,
    )
    .await;
    let secret = setup["data"]["secret"].as_str().unwrap().to_string();
    let step = chrono::Utc::now().timestamp().max(0) as u64 / 30;
    let code = ruoyi_core::totp::totp_code(&secret, step, 6).unwrap();
    let (_, en) = call(
        &app,
        Method::POST,
        "/business/mfa/enable",
        Some(&token),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(en["code"], 200, "{en}");
    let (_, lg) = call(
        &app,
        Method::POST,
        "/login",
        None,
        Some(json!({"username": "admin", "password": "admin123"})),
    )
    .await;
    assert_eq!(lg["mfaRequired"], true, "{lg}");
    assert!(lg["token"].is_null());
    let mfa_token = lg["mfaToken"].as_str().unwrap().to_string();
    let code2 = ruoyi_core::totp::totp_code(
        &secret,
        chrono::Utc::now().timestamp().max(0) as u64 / 30,
        6,
    )
    .unwrap();
    let (_, mv) = call(
        &app,
        Method::POST,
        "/mfa/verify",
        None,
        Some(json!({"mfaToken": mfa_token, "code": code2})),
    )
    .await;
    assert_eq!(mv["code"], 200, "{mv}");
    let mfa_jwt = mv["token"].as_str().unwrap().to_string();
    let (_, info) = call(&app, Method::GET, "/getInfo", Some(&mfa_jwt), None).await;
    assert_eq!(info["user"]["userName"], "admin");
    let code3 = ruoyi_core::totp::totp_code(
        &secret,
        chrono::Utc::now().timestamp().max(0) as u64 / 30,
        6,
    )
    .unwrap();
    let (_, dis) = call(
        &app,
        Method::POST,
        "/business/mfa/disable",
        Some(&mfa_jwt),
        Some(json!({"code": code3})),
    )
    .await;
    assert_eq!(dis["code"], 200, "{dis}");

    // ---------- 会话吊销 ----------
    let token2 = login(&app, "admin", "admin123").await;
    let (_, rv) = call(
        &app,
        Method::POST,
        "/business/session/revoke-current",
        Some(&token2),
        None,
    )
    .await;
    assert_eq!(rv["code"], 200);
    let (_, after) = call(&app, Method::GET, "/getInfo", Some(&token2), None).await;
    assert_eq!(after["code"], 401);

    // ---------- dataScope 行级数据权限（仅本人） ----------
    state
        .db
        .execute(
            "UPDATE sys_role SET data_scope = '5' WHERE role_id = 2",
            &[],
        )
        .unwrap();
    let ry = login(&app, "ry", "admin123").await;
    let (_, ry_before) = call(
        &app,
        Method::GET,
        "/business/task/list?pageSize=100",
        Some(&ry),
        None,
    )
    .await;
    assert_eq!(
        ry_before["total"], 0,
        "ry should not see admin-created tasks under scope=5: {ry_before}"
    );
    let (_, ry_new) = call(&app, Method::POST, "/business/task", Some(&ry), Some(json!({"taskName": "ry 的任务", "target": "http://127.0.0.1:8080", "goal": "越权测试", "mode": "mock"}))).await;
    assert_eq!(ry_new["code"], 200, "{ry_new}");
    let (_, ry_after) = call(
        &app,
        Method::GET,
        "/business/task/list?pageSize=100",
        Some(&ry),
        None,
    )
    .await;
    assert_eq!(ry_after["total"], 1);
    assert_eq!(ry_after["rows"][0]["taskName"], "ry 的任务");
    let (_, admin_list) = call(
        &app,
        Method::GET,
        "/business/task/list?pageSize=100",
        Some(&token),
        None,
    )
    .await;
    assert!(admin_list["total"].as_i64().unwrap() >= 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_host_allow_guard_blocks_unknown_host() {
    let _guard = lock_tests();
    let dir =
        std::env::temp_dir().join(format!("ruoyi-host-test-{}", uuid::Uuid::new_v4().simple()));
    let db = Db::connect(&test_dsn()).unwrap();
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.clone(),
        captcha_enabled: false,
        allow_mock_execution: true,
        admin_host_allow: "allowed.example.com,*.tunnel.example.com".into(),
        ..Default::default()
    };
    let app = build_router(AppState::new(db, cfg));
    // 不在白名单的 Host 被拒
    let req = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header("Host", "evil.example.net")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["code"], 403);
    // 白名单 Host 放行
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .header("Host", "allowed.example.com")
        .body(Body::empty())
        .unwrap();
    let resp2 = app.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let _ = std::fs::remove_dir_all(&dir);
}
