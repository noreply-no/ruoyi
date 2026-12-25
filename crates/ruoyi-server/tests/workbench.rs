//! P0 WebUI 工作台接口测试：任务聚合工作台、批量控制、任务级规则/资产/范围/目标/约束/意图/LLM、
//! 覆盖图、漏洞分组/深入/复测/资产树/导出、资产 DSL 与统计、流量交换/导出/清理、可编辑设置与安全加固、
//! MFA 恢复码、对话工作台（流式 SSE/会话管理/上传/提及）、全局搜索/侧边栏/统计。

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
    let dir = std::env::temp_dir().join(format!("ruoyi-wb-test-{}", uuid::Uuid::new_v4().simple()));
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
        .route("/profile", get(|headers: axum::http::HeaderMap| async move {
            use axum::response::IntoResponse;
            let cookie = headers.get(axum::http::header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
            if cookie.contains("SESSION=ok-123") {
                Json(json!({"code":200,"data":{"user":"alice","email":"alice@example.com"}})).into_response()
            } else {
                (axum::http::StatusCode::UNAUTHORIZED, Json(json!({"code":401,"msg":"unauthorized"}))).into_response()
            }
        }))
        .route("/api/users", get(|| async { Json(json!({"code":200,"data":{"userId":2,"phonenumber":"15888888888"}})) }))
        .route(
            "/search",
            post(|| async { Json(json!({"results":[{"title":"ruoyi","url":"https://example.com/r","snippet":"ok"}]})) }),
        )
        .route("/echo", post(|body: String| async move { Json(json!({"echo": body})) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{}", addr.port())
}

#[tokio::test]
async fn task_workbench_crud_controls_and_coverage() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let target = spawn_target().await;

    let (_, created) = call(&app, Method::POST, "/business/task", Some(&token), Some(json!({
        "taskName": "工作台测试任务", "target": target, "goal": "验证 /profile 越权", "mode": "mock"
    }))).await;
    let tid = created["data"]["taskId"].as_i64().unwrap();

    // 1) 聚合工作台
    let (_, wb) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/workbench"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(wb["code"], 200, "{wb}");
    let d = &wb["data"];
    for key in [
        "task",
        "goals",
        "intents",
        "assets",
        "findings",
        "scopes",
        "interceptRules",
        "activities",
        "coverage",
        "graph",
        "engine",
        "llm",
        "budget",
    ] {
        assert!(!d[key].is_null(), "workbench missing {key}");
    }
    assert_eq!(d["task"]["taskId"], tid);

    // 2) 任务级拦截规则 CRUD / toggle
    let (_, r) = call(&app, Method::POST, &format!("/business/task/{tid}/intercept-rules"), Some(&token), Some(json!({
        "ruleName": "任务级 echo 拦截", "ruleKind": "command", "pattern": "echo *", "action": "ask", "remark": "测试"
    }))).await;
    assert_eq!(r["code"], 200, "{r}");
    let rid = r["data"]["ruleId"].as_i64().unwrap();
    let (_, rl) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/intercept-rules"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        rl["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["ruleId"] == rid && x["taskId"] == tid),
        "{rl}"
    );
    let (_, rt) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/intercept-rules/{rid}/toggle"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rt["data"]["enabled"], false, "{rt}");
    let (_, re) = call(
        &app,
        Method::PUT,
        &format!("/business/task/{tid}/intercept-rules/{rid}"),
        Some(&token),
        Some(json!({"action": "block"})),
    )
    .await;
    assert_eq!(re["code"], 200, "{re}");
    let (_, rd) = call(
        &app,
        Method::DELETE,
        &format!("/business/task/{tid}/intercept-rules/{rid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rd["code"], 200, "{rd}");

    // 3) 任务级资产 CRUD / refs
    let (_, a) = call(&app, Method::POST, &format!("/business/task/{tid}/assets"), Some(&token), Some(json!({"host": "127.0.0.1", "port": 18080, "protocol": "http", "service": "nginx", "fingerprint": "nginx/1.24"}))).await;
    assert_eq!(a["code"], 200, "{a}");
    let aid = a["data"]["assetId"].as_i64().unwrap();
    let (_, al) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/assets"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        al["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["assetId"] == aid),
        "{al}"
    );
    let (_, refs) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/asset-refs"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        refs["data"]["refs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["assetId"] == aid),
        "{refs}"
    );
    let (_, ad) = call(
        &app,
        Method::DELETE,
        &format!("/business/task/{tid}/assets/{aid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ad["code"], 200, "{ad}");

    // 4) 任务级范围 / 审批 / 隔离区 / 越界
    let (_, s) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/scope"),
        Some(&token),
        Some(json!({"target": "127.0.0.1", "scopeType": "host"})),
    )
    .await;
    assert_eq!(s["code"], 200, "{s}");
    let sid = s["data"]["scopeId"].as_i64().unwrap();
    let (_, s2) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/scope"),
        Some(&token),
        Some(json!({"target": "app.example.org", "scopeType": "domain", "source": "agent"})),
    )
    .await;
    let sid2 = s2["data"]["scopeId"].as_i64().unwrap();
    assert_eq!(s2["data"]["state"], "pending", "{s2}");
    let (_, dec) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/scope/{sid2}/approve"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dec["code"], 200, "{dec}");
    let (_, sl) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/scope"),
        Some(&token),
        None,
    )
    .await;
    assert!(sl["data"].as_array().unwrap().len() >= 3, "{sl}");
    assert!(
        sl["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["scopeId"] == sid2 && x["state"] == "approved"),
        "{sl}"
    );
    let (_, sd) = call(
        &app,
        Method::DELETE,
        &format!("/business/task/{tid}/scope/{sid2}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sd["code"], 200, "{sd}");
    state
        .db
        .insert(
            "biz_asset_quarantine",
            &[
                ("task_id", json!(tid)),
                ("asset", json!("http://evil.example.com")),
                ("host", json!("evil.example.com")),
                ("reason", json!("测试隔离")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let (_, ql) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/quarantine"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ql["data"].as_array().unwrap().len(), 1, "{ql}");
    let qid = ql["data"][0]["quarantineId"].as_i64().unwrap();
    let (_, qd) = call(
        &app,
        Method::DELETE,
        &format!("/business/task/{tid}/quarantine/{qid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(qd["code"], 200, "{qd}");
    let (_, sv) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/scope-violations"),
        Some(&token),
        None,
    )
    .await;
    assert!(sv["data"].is_array(), "{sv}");
    let _ = sid;

    // 5) 目标 / 约束
    let (_, g) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/goals"),
        Some(&token),
        Some(json!({"title": "验证越权并取证", "acceptance": "L3；高危"})),
    )
    .await;
    assert_eq!(g["code"], 200, "{g}");
    let gid = g["data"]["goalId"].as_i64().unwrap();
    let (_, ge) = call(
        &app,
        Method::PUT,
        &format!("/business/task/{tid}/goals/{gid}"),
        Some(&token),
        Some(json!({"acceptance": "L3；高危；漏洞>=1"})),
    )
    .await;
    assert_eq!(ge["code"], 200, "{ge}");
    let (_, c) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/constraints"),
        Some(&token),
        Some(json!({"kind": "forbid", "content": "禁止修改业务数据"})),
    )
    .await;
    assert_eq!(c["code"], 200, "{c}");
    let cid = c["data"]["constraintId"].as_i64().unwrap();
    let (_, ce) = call(
        &app,
        Method::PUT,
        &format!("/business/task/{tid}/constraints/{cid}"),
        Some(&token),
        Some(json!({"kind": "forbid", "content": "禁止修改业务数据（含删除）"})),
    )
    .await;
    assert_eq!(ce["code"], 200, "{ce}");
    let (_, cl) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/constraints"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        cl["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["constraintId"] == cid),
        "{cl}"
    );
    let (_, cd) = call(
        &app,
        Method::DELETE,
        &format!("/business/task/{tid}/constraints/{cid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cd["code"], 200, "{cd}");
    let (_, gd) = call(
        &app,
        Method::DELETE,
        &format!("/business/task/{tid}/goals/{gid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(gd["code"], 200, "{gd}");

    // 6) 任务级 LLM 绑定与解析
    // 种子已移除 mock 通道，测试自行创建离线通道
    let (_, lp) = call(
        &app,
        Method::POST,
        "/business/llm/profile",
        Some(&token),
        Some(json!({
            "profileName": "测试离线通道", "baseUrl": "", "apiKey": "",
            "model": "mock-ruoyi-agent", "status": "0", "isDefault": true, "remark": "workbench test"
        })),
    )
    .await;
    assert_eq!(lp["code"], 200, "{lp}");
    let (_, llm0) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/llm"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(llm0["code"], 200, "{llm0}");
    assert!(llm0["data"]["profiles"].as_array().unwrap().len() >= 1);
    let pid = llm0["data"]["profiles"][0]["profileId"].as_i64().unwrap();
    let (_, llm1) = call(
        &app,
        Method::PUT,
        &format!("/business/task/{tid}/llm"),
        Some(&token),
        Some(json!({"profileId": pid})),
    )
    .await;
    assert_eq!(llm1["data"]["boundProfileId"], pid, "{llm1}");
    assert_eq!(llm1["data"]["bound"]["profileId"], pid, "{llm1}");
    assert_eq!(
        llm1["data"]["resolution"]["worker"]["profileId"], pid,
        "{llm1}"
    );

    // 7) 意图控制 / 消息 / 批量重跑
    let intent_id = state
        .db
        .create_intent(&ruoyi_domain::Intent {
            task_id: tid,
            summary: "测试意图".to_string(),
            state: "blocked".into(),
            ..Default::default()
        })
        .unwrap();
    let (_, im) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/intents/{intent_id}/messages"),
        Some(&token),
        Some(json!({"content": "优先验证越权"})),
    )
    .await;
    assert_eq!(im["code"], 200, "{im}");
    let (_, ims) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/intents/{intent_id}/messages"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        ims["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["content"].as_str().unwrap_or("").contains("优先验证越权")),
        "{ims}"
    );
    let (_, ic) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/intents/{intent_id}/control"),
        Some(&token),
        Some(json!({"action": "rerun"})),
    )
    .await;
    assert_eq!(ic["code"], 200, "{ic}");
    let (_, ir) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/intents/rerun-blocked"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ir["code"], 200, "{ir}");
    let (_, il) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/intents"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        il["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["intentId"] == intent_id),
        "{il}"
    );

    // 8) 覆盖图
    let (_, a2) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/assets"),
        Some(&token),
        Some(json!({"host": "127.0.0.1", "port": 443, "protocol": "https"})),
    )
    .await;
    assert_eq!(a2["code"], 200, "{a2}");
    let (_, cg) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/coverage-graph"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cg["code"], 200, "{cg}");
    assert!(cg["data"]["nodes"].as_array().unwrap().len() >= 2, "{cg}");
    assert!(cg["data"]["stats"]["assets"].as_i64().unwrap() >= 1, "{cg}");

    // 9) 批量控制：归档/恢复/删除（使用批量创建的新任务）
    let (_, batch) = call(
        &app,
        Method::POST,
        "/business/task/batch",
        Some(&token),
        Some(json!({"taskName": "控制测试", "targets": [target, target], "goal": "资产盘点"})),
    )
    .await;
    let ids: Vec<i64> = batch["data"]["taskIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_i64().unwrap())
        .collect();
    let (_, ctl) = call(
        &app,
        Method::POST,
        "/business/task/control/batch",
        Some(&token),
        Some(json!({"action": "archive", "taskIds": ids})),
    )
    .await;
    assert_eq!(ctl["code"], 200, "{ctl}");
    assert!(
        ctl["data"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["ok"] == true),
        "{ctl}"
    );
    let (_, wb_arch) = call(
        &app,
        Method::GET,
        &format!("/business/task/{}/workbench", ids[0]),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(wb_arch["data"]["task"]["archived"], 1, "{wb_arch}");
    let (_, ctl2) = call(
        &app,
        Method::POST,
        "/business/task/control/batch",
        Some(&token),
        Some(json!({"action": "restore", "taskIds": ids})),
    )
    .await;
    assert!(
        ctl2["data"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["ok"] == true),
        "{ctl2}"
    );
    let (_, ctl3) = call(
        &app,
        Method::POST,
        "/business/task/control/batch",
        Some(&token),
        Some(json!({"action": "delete", "taskIds": [ids[1]]})),
    )
    .await;
    assert!(
        ctl3["data"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["ok"] == true),
        "{ctl3}"
    );
    let (_, gone) = call(
        &app,
        Method::GET,
        &format!("/business/task/{}", ids[1]),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(gone["code"], 404, "{gone}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn findings_assets_traffic_settings_and_chat_workbench() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let target = spawn_target().await;

    // 建任务 + 范围
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "工作台二", "target": target, "goal": "验证越权", "mode": "mock"
        })),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();
    call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/scope"),
        Some(&token),
        Some(json!({"target": "127.0.0.1", "scopeType": "host"})),
    )
    .await;

    // 流量（经原生 HTTP 工具）
    let (_, http) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({"taskId": tid, "method": "GET", "url": format!("{target}/api/users")})),
    )
    .await;
    assert_eq!(http["code"], 200, "{http}");
    let traffic_id = http["data"]["trafficId"].as_i64().unwrap();
    let (_, ex) = call(
        &app,
        Method::GET,
        &format!("/business/traffic/exchange?trafficId={traffic_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ex["code"], 200, "{ex}");
    assert!(
        ex["data"]["exchange"]["respBody"]
            .as_str()
            .unwrap()
            .contains("15888888888"),
        "{ex}"
    );
    assert!(
        ex["data"]["exchange"]["reqHeaders"].is_object()
            || ex["data"]["exchange"]["reqHeaders"].is_array(),
        "{ex}"
    );
    let (st, blob, _) = call_raw(
        &app,
        Method::GET,
        &format!("/business/traffic/blob?trafficId={traffic_id}&side=resp"),
        Some(&token),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8_lossy(&blob).contains("15888888888"));
    let (st, exp, ct) = call_raw(
        &app,
        Method::GET,
        &format!("/business/traffic/export?taskId={tid}"),
        Some(&token),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("json"));
    let exp_v: Value = serde_json::from_slice(&exp).unwrap();
    assert_eq!(exp_v["count"], 1, "{exp_v}");
    let (_, dh) = call(
        &app,
        Method::DELETE,
        &format!("/business/traffic/hosts?taskId={tid}&host=127.0.0.1"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dh["code"], 200, "{dh}");
    let (_, tl) = call(
        &app,
        Method::GET,
        &format!("/business/traffic/list?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(tl["data"].as_array().unwrap().len(), 0, "{tl}");

    // 清理日志与重试
    let (_, cl) = call(
        &app,
        Method::POST,
        "/business/traffic/retention/cleanup",
        Some(&token),
        Some(json!({"days": 1, "dryRun": true})),
    )
    .await;
    assert_eq!(cl["code"], 200, "{cl}");
    let (_, jobs) = call(
        &app,
        Method::GET,
        "/business/cleanup/jobs",
        Some(&token),
        None,
    )
    .await;
    assert!(jobs["data"].as_array().unwrap().len() >= 1, "{jobs}");
    let cjid = jobs["data"][0]["cleanupId"].as_i64().unwrap();
    let (_, retry) = call(
        &app,
        Method::POST,
        &format!("/business/cleanup/jobs/{cjid}/retry"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(retry["code"], 200, "{retry}");

    // 漏洞工作台：分组 / 深入 / 活跃复测 / 资产树 / 导出 zip（用种子任务 1 的漏洞）
    let (_, groups) = call(
        &app,
        Method::GET,
        "/business/finding/groups?taskId=1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(groups["code"], 200, "{groups}");
    assert!(groups["data"]["total"].as_i64().unwrap() >= 1, "{groups}");
    let (_, deep) = call(
        &app,
        Method::POST,
        "/business/finding/1/deepen",
        Some(&token),
        Some(json!({"note": "补充复现"})),
    )
    .await;
    assert_eq!(deep["code"], 200, "{deep}");
    assert!(deep["data"]["intentId"].as_i64().unwrap() > 0, "{deep}");
    let (_, ra) = call(
        &app,
        Method::GET,
        "/business/finding/retests/active",
        Some(&token),
        None,
    )
    .await;
    assert!(ra["data"].is_array(), "{ra}");
    let (_, tree) = call(
        &app,
        Method::GET,
        "/business/finding/asset-tree?taskId=1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(tree["code"], 200, "{tree}");
    assert!(
        tree["data"]["hosts"].as_array().unwrap().len() >= 1,
        "{tree}"
    );
    let (st, zip, ct) = call_raw(
        &app,
        Method::GET,
        "/business/finding/export-zip?taskId=1",
        Some(&token),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "finding export zip");
    assert!(ct.contains("zip"));
    assert_eq!(&zip[..2], b"PK");

    // 资产 DSL 搜索 / 统计
    let (_, asr) = call(
        &app,
        Method::GET,
        "/business/asset/search?q=host~127.0.0.1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(asr["code"], 200, "{asr}");
    assert!(asr["data"]["total"].as_i64().unwrap() >= 1, "{asr}");
    let (_, asr2) = call(
        &app,
        Method::GET,
        "/business/asset/search?q=domain~127%20AND%20port%3E%3D0",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(asr2["code"], 200, "{asr2}");
    let (_, asr3) = call(
        &app,
        Method::GET,
        "/business/asset/search?q=badfield%3D1",
        Some(&token),
        None,
    )
    .await;
    assert_ne!(asr3["code"], 200, "invalid DSL field should fail: {asr3}");
    let (_, ac) = call(
        &app,
        Method::GET,
        "/business/asset/counts",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ac["code"], 200, "{ac}");
    assert!(ac["data"]["total"].as_i64().unwrap() >= 1, "{ac}");

    // 设置：读取 / 批量保存 / 安全加固 / 搜索测试
    let (_, sf) = call(
        &app,
        Method::GET,
        "/business/settings/full",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sf["code"], 200, "{sf}");
    assert!(
        sf["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["key"] == "biz.scope.auto_approve"),
        "{sf}"
    );
    let (_, sp) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({
            "items": {
                "biz.scope.auto_approve": "covered",
                "biz.traffic.retention_days": "7",
                "biz.search.provider": "generic",
                "biz.search.base_url": format!("{target}/search"),
                "biz.search.api_key": "test-key",
                "unknown.key": "x"
            }
        })),
    )
    .await;
    assert_eq!(sp["code"], 200, "{sp}");
    assert!(
        sp["data"]["saved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == "biz.scope.auto_approve"),
        "{sp}"
    );
    assert!(
        sp["data"]["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == "unknown.key"),
        "{sp}"
    );
    let (_, sf2) = call(
        &app,
        Method::GET,
        "/business/settings/full",
        Some(&token),
        None,
    )
    .await;
    let item = sf2["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["key"] == "biz.scope.auto_approve")
        .cloned()
        .unwrap();
    assert_eq!(item["value"], "covered", "{sf2}");
    let (_, sec) = call(
        &app,
        Method::PUT,
        "/business/settings/security",
        Some(&token),
        Some(json!({"hostAllow": ""})),
    )
    .await;
    assert_eq!(sec["code"], 200, "{sec}");
    let (_, wt) = call(
        &app,
        Method::POST,
        "/business/settings/web-search/test",
        Some(&token),
        Some(json!({"query": "ruoyi"})),
    )
    .await;
    assert_eq!(wt["code"], 200, "{wt}");
    assert_eq!(wt["data"]["ok"], true, "{wt}");
    assert_eq!(wt["data"]["provider"], "generic", "{wt}");

    // 动态 Host 白名单：保存后即时生效（仅允许 example.com）
    let (_, sec2) = call(
        &app,
        Method::PUT,
        "/business/settings/security",
        Some(&token),
        Some(json!({"hostAllow": "example.com"})),
    )
    .await;
    assert_eq!(sec2["code"], 200, "{sec2}");
    let req = Request::builder()
        .method(Method::GET)
        .uri("/business/settings/full")
        .header("Authorization", format!("Bearer {token}"))
        .header("Host", "evil.test")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "host allowlist should apply at runtime"
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri("/business/settings/full")
        .header("Authorization", format!("Bearer {token}"))
        .header("Host", "example.com")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let req = Request::builder()
        .method(Method::PUT)
        .uri("/business/settings/security")
        .header("Authorization", format!("Bearer {token}"))
        .header("Host", "example.com")
        .header("Content-Type", "application/json")
        .body(Body::from(json!({"hostAllow": ""}).to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "reset host allow");

    // MFA 恢复码
    let (_, rg) = call(
        &app,
        Method::POST,
        "/business/mfa/recovery-codes/regenerate",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rg["code"], 200, "{rg}");
    assert_eq!(rg["data"]["codes"].as_array().unwrap().len(), 8, "{rg}");
    let (_, rgs) = call(
        &app,
        Method::GET,
        "/business/mfa/recovery-codes",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rgs["data"]["remaining"], 8, "{rgs}");

    // 对话工作台：提及 / 会话列表 / 流式 SSE / 会话详情 / 置顶 / 批量删除 / 附件上传
    let (_, mentions) = call(
        &app,
        Method::GET,
        "/business/chat/mentions",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(mentions["code"], 200, "{mentions}");
    assert!(
        mentions["data"]["agents"].as_array().unwrap().len() >= 4,
        "{mentions}"
    );
    assert!(
        mentions["data"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "http_request"),
        "{mentions}"
    );
    // SSE 流式对话
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/business/task/{tid}/chat/stream"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({"message": "@worker 请优先复核 /profile 越权证据"}).to_string(),
        ))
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
    let sse =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
    assert!(sse.contains("event: meta"), "sse={sse}");
    assert!(sse.contains("event: delta"), "sse={sse}");
    assert!(sse.contains("event: done"), "sse={sse}");
    assert!(sse.contains("conversationId"), "sse={sse}");
    let (_, convs) = call(
        &app,
        Method::GET,
        &format!("/business/conversations?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(convs["code"], 200, "{convs}");
    let conv = &convs["data"][0];
    let cid = conv["conversationId"].as_i64().unwrap();
    assert!(conv["messageCount"].as_i64().unwrap() >= 2, "{convs}");
    let (_, msgs) = call(
        &app,
        Method::GET,
        &format!("/business/conversations/{cid}/messages"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        msgs["data"]["messages"].as_array().unwrap().len() >= 2,
        "{msgs}"
    );
    let (_, pin) = call(
        &app,
        Method::PATCH,
        &format!("/business/conversations/{cid}"),
        Some(&token),
        Some(json!({"pinned": true, "title": "工作台对话"})),
    )
    .await;
    assert_eq!(pin["code"], 200, "{pin}");
    let (_, convs2) = call(
        &app,
        Method::GET,
        &format!("/business/conversations?taskId={tid}&pinned=1"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        convs2["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["conversationId"] == cid && c["pinned"] == true),
        "{convs2}"
    );
    // 对话附件上传
    let boundary = "WBBOUNDARY";
    let mp = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"proof.txt\"\r\nContent-Type: text/plain\r\n\r\nchat-proof-content\r\n--{boundary}--\r\n"
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/business/conversations/{cid}/upload"))
        .header("Authorization", format!("Bearer {token}"))
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(mp))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let up: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(up["code"], 200, "{up}");
    assert!(
        up["data"]["url"]
            .as_str()
            .unwrap()
            .starts_with("/business/chat-uploads/"),
        "{up}"
    );
    let upload_url = up["data"]["url"].as_str().unwrap().to_string();
    let (_, up_bytes, _) = call_raw(&app, Method::GET, &upload_url, Some(&token)).await;
    assert_eq!(String::from_utf8_lossy(&up_bytes), "chat-proof-content");
    // 停止接口（当前无生成 → stopped=false）
    let (_, stop) = call(
        &app,
        Method::POST,
        &format!("/business/task/{tid}/chat/stop"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(stop["code"], 200, "{stop}");
    // 批量删除会话
    let (_, bd) = call(
        &app,
        Method::POST,
        "/business/conversations/batch-delete",
        Some(&token),
        Some(json!({"ids": [cid]})),
    )
    .await;
    assert_eq!(bd["code"], 200, "{bd}");
    let (_, convs3) = call(
        &app,
        Method::GET,
        &format!("/business/conversations?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(convs3["data"].as_array().unwrap().len(), 0, "{convs3}");

    // 全局搜索 / 侧边栏 / 活跃任务 / 统计
    let (_, sr) = call(
        &app,
        Method::GET,
        "/business/search?q=127.0.0.1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sr["code"], 200, "{sr}");
    assert!(sr["data"]["tasks"].as_array().unwrap().len() >= 1, "{sr}");
    let (_, sb) = call(
        &app,
        Method::GET,
        "/business/sidebar-status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(sb["code"], 200, "{sb}");
    assert!(sb["data"]["tasksTotal"].as_i64().unwrap() >= 1, "{sb}");
    let (_, ac2) = call(
        &app,
        Method::GET,
        "/business/tasks/active",
        Some(&token),
        None,
    )
    .await;
    assert!(ac2["data"].is_array(), "{ac2}");
    let (_, st) = call(&app, Method::GET, "/business/stats", Some(&token), None).await;
    assert_eq!(st["code"], 200, "{st}");
    assert!(st["data"]["tasks"]["total"].as_i64().unwrap() >= 1, "{st}");

    let _ = std::fs::remove_dir_all(&dir);
}
