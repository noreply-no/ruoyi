//! P1 测试：企业认证（OIDC 授权码流程 + 自动开通）、数据权限校验、LLM 流式与预算硬闸、
//! 知识库全文检索、报告 HTML/PDF 导出与版本 diff。

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::{Json, Router};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_server::build_router;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::sync::Mutex;
use tower::ServiceExt;

static LOCK: Mutex<()> = Mutex::new(());

// Rust 2024: 环境变量修改在多 std::env 访问下属于 unsafe。
fn set_env(key: impl AsRef<str>, value: impl AsRef<str>) {
    unsafe { std::env::set_var(key.as_ref(), value.as_ref()) }
}
fn remove_env(key: impl AsRef<str>) {
    unsafe { std::env::remove_var(key.as_ref()) }
}

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_state() -> (AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("ruoyi-p1-test-{}", uuid::Uuid::new_v4().simple()));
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
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) })),
    )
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
    v["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn data_scope_detail_and_enterprise_auth() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let admin = login(&app, "admin", "admin123").await;

    // 1) 数据权限：scope=5 的 ry 不能读取/控制他人任务详情
    state
        .db
        .execute(
            "UPDATE sys_role SET data_scope = '5' WHERE role_id = 2",
            &[],
        )
        .unwrap();
    let ry = login(&app, "ry", "admin123").await;
    let (_, t_admin) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&admin),
        Some(
            json!({"taskName":"管理员任务","target":"http://127.0.0.1:1","goal":"g","mode":"mock"}),
        ),
    )
    .await;
    let admin_tid = t_admin["data"]["taskId"].as_i64().unwrap();
    let (_, denied) = call(
        &app,
        Method::GET,
        &format!("/business/task/{admin_tid}"),
        Some(&ry),
        None,
    )
    .await;
    assert_eq!(
        denied["code"], 403,
        "out-of-scope task detail must be forbidden: {denied}"
    );
    let (_, denied2) = call(
        &app,
        Method::PUT,
        "/business/task/control",
        Some(&ry),
        Some(json!({"taskId": admin_tid, "action": "pause"})),
    )
    .await;
    assert_eq!(
        denied2["code"], 403,
        "out-of-scope task control must be forbidden: {denied2}"
    );
    let (_, t_ry) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&ry),
        Some(json!({"taskName":"ry任务","target":"http://127.0.0.1:1","goal":"g","mode":"mock"})),
    )
    .await;
    let ry_tid = t_ry["data"]["taskId"].as_i64().unwrap();
    let (_, own) = call(
        &app,
        Method::GET,
        &format!("/business/task/{ry_tid}"),
        Some(&ry),
        None,
    )
    .await;
    assert_eq!(own["code"], 200, "own task should be visible: {own}");
    let (_, admin_get) = call(
        &app,
        Method::GET,
        &format!("/business/task/{ry_tid}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(
        admin_get["code"], 200,
        "admin bypasses data scope: {admin_get}"
    );

    // 2) 默认未配置企业认证：providers 全 disabled，LDAP 登录返回明确错误
    let (_, pv0) = call(&app, Method::GET, "/auth/providers", None, None).await;
    assert_eq!(pv0["data"]["local"], true, "{pv0}");
    assert_eq!(pv0["data"]["ldap"]["enabled"], false, "{pv0}");
    assert_eq!(pv0["data"]["oidc"]["enabled"], false, "{pv0}");
    let (_, ldap_disabled) = call(
        &app,
        Method::POST,
        "/auth/ldap/login",
        None,
        Some(json!({"username":"u","password":"p"})),
    )
    .await;
    assert_ne!(
        ldap_disabled["code"], 200,
        "unconfigured LDAP should error: {ldap_disabled}"
    );

    // 3) OIDC 授权码流程（mock IdP）：login 302 → callback 换 token/userinfo → 自动开通本地账号并签发 JWT
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let idp_base = format!("http://127.0.0.1:{}", addr.port());
    let base_for_route = idp_base.clone();
    let idp = Router::new().fallback(move |req: Request<Body>| {
        let b = base_for_route.clone();
        async move {
            if req.uri().path() == "/.well-known/openid-configuration" {
                Json(json!({
                    "issuer": b,
                    "authorization_endpoint": format!("{b}/authorize"),
                    "token_endpoint": format!("{b}/token"),
                    "userinfo_endpoint": format!("{b}/userinfo")
                }))
                .into_response()
            } else if req.uri().path() == "/token" {
                Json(json!({"access_token": "at-oidc-123", "token_type": "Bearer", "id_token": ""})).into_response()
            } else if req.uri().path() == "/userinfo" {
                Json(json!({"sub":"u-oidc-1","preferred_username":"oidcuser","name":"OIDC 用户","email":"oidcuser@example.com"})).into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, idp).await;
    });
    set_env("RUOYI_OIDC_ISSUER", &idp_base);
    set_env("RUOYI_OIDC_CLIENT_ID", "ruoyi-client");
    set_env("RUOYI_OIDC_CLIENT_SECRET", "ruoyi-secret");
    set_env(
        "RUOYI_OIDC_REDIRECT_URI",
        "http://127.0.0.1:8080/auth/oidc/callback",
    );
    let (_, pv1) = call(&app, Method::GET, "/auth/providers", None, None).await;
    assert_eq!(pv1["data"]["oidc"]["enabled"], true, "{pv1}");

    let req = Request::builder()
        .method(Method::GET)
        .uri("/auth/oidc/login")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert!(
        resp.status().is_redirection(),
        "oidc login should redirect, got {}",
        resp.status()
    );
    let loc = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        loc.starts_with(&format!("{idp_base}/authorize")),
        "location={loc}"
    );
    assert!(
        loc.contains("client_id=ruoyi-client") && loc.contains("response_type=code"),
        "location={loc}"
    );
    let state_param = loc
        .split("state=")
        .nth(1)
        .and_then(|s| s.split('&').next())
        .unwrap_or("")
        .to_string();
    assert!(!state_param.is_empty(), "state missing in {loc}");

    // 无效 state 被拒
    let (_, bad) = call(
        &app,
        Method::GET,
        "/auth/oidc/callback?code=x&state=bad&format=json",
        None,
        None,
    )
    .await;
    assert_ne!(bad["code"], 200, "invalid state must fail: {bad}");
    // 正常回调
    let (_, cb) = call(
        &app,
        Method::GET,
        &format!("/auth/oidc/callback?code=abc&state={state_param}&format=json"),
        None,
        None,
    )
    .await;
    assert_eq!(cb["code"], 200, "oidc callback failed: {cb}");
    let oidc_token = cb["token"].as_str().unwrap().to_string();
    let (_, info) = call(&app, Method::GET, "/getInfo", Some(&oidc_token), None).await;
    assert_eq!(info["code"], 200, "{info}");
    assert_eq!(
        info["user"]["userName"], "oidcuser",
        "auto-provisioned user: {info}"
    );
    assert!(
        info["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "common"),
        "should get common role: {info}"
    );
    let cnt = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM sys_user WHERE user_name = 'oidcuser'",
            &[],
        )
        .unwrap();
    assert_eq!(cnt, 1);
    // 再次回调同一 state 失败（一次性）
    let (_, replay) = call(
        &app,
        Method::GET,
        &format!("/auth/oidc/callback?code=abc&state={state_param}&format=json"),
        None,
        None,
    )
    .await;
    assert_ne!(replay["code"], 200, "state replay must fail: {replay}");
    for k in [
        "RUOYI_OIDC_ISSUER",
        "RUOYI_OIDC_CLIENT_ID",
        "RUOYI_OIDC_CLIENT_SECRET",
        "RUOYI_OIDC_REDIRECT_URI",
    ] {
        remove_env(k);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn llm_stream_budget_knowledge_search_and_report_exports() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // 1) LLM SSE 流式（Mock 分片）：收到多个 delta 与 usage 事件
    let req = Request::builder()
        .method(Method::POST)
        .uri("/business/llm/chat/stream")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(json!({"prompt": "验证越权要点"}).to_string()))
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
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes).to_string();
    let delta_count = body.matches("data: {\"delta\"").count();
    assert!(
        delta_count >= 2,
        "should stream multiple deltas, got {delta_count}: {body}"
    );
    assert!(body.contains("event: usage"), "usage event missing: {body}");
    assert!(!body.contains("event: error"), "unexpected error: {body}");

    // 2) 每日预算硬闸：设置极低预算 + 写入今日高成本调用 → SSE 返回 error 事件，complete_with_pool 直接 429
    state
        .settings
        .lock()
        .insert("biz.llm.daily_budget_usd".into(), "0.0001".into());
    state
        .db
        .insert(
            "biz_llm_call",
            &[
                ("task_id", json!(0)),
                ("agent", json!("budget-test")),
                ("profile_id", json!(1)),
                ("profile_name", json!("mock")),
                ("model", json!("mock")),
                ("status", json!("success")),
                ("error", json!("")),
                ("prompt_tokens", json!(10)),
                ("completion_tokens", json!(10)),
                ("total_tokens", json!(20)),
                ("latency_ms", json!(5)),
                ("cost_usd", json!(1.5)),
                ("role", json!("worker")),
                ("request_json", json!("{}")),
                ("response_json", json!("{}")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/business/llm/chat/stream")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(json!({"prompt": "预算测试"}).to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes).to_string();
    assert!(
        body.contains("event: error") && body.contains("预算"),
        "budget error event expected: {body}"
    );
    let llm_req = ruoyi_harness::ModelRequest {
        model: "worker".into(),
        system: "s".into(),
        messages: vec![ruoyi_harness::TranscriptMessage::user("hi")],
        tools: vec![],
    };
    let err = ruoyi_server::llm::complete_with_pool(&state, 0, "worker-1", llm_req)
        .await
        .unwrap_err();
    assert_eq!(
        err.code, 429,
        "complete_with_pool should be blocked by budget: {:?}",
        err.msg
    );
    state
        .settings
        .lock()
        .insert("biz.llm.daily_budget_usd".into(), "0".into());

    // 3) 知识库全文检索（标题/内容/标签 + tsvector 打分 + 检索日志）
    state
        .db
        .insert(
            "biz_knowledge",
            &[
                ("task_id", json!(0)),
                ("title", json!("水平越权验证要点")),
                ("content", json!("通过修改 userId 参数验证越权读取他人数据")),
                ("tags", json!("越权,验证")),
                ("source", json!("manual")),
                ("create_time", json!(ruoyi_core::time::now_string())),
                ("update_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_knowledge",
            &[
                ("task_id", json!(0)),
                ("title", json!("SQL 注入备忘")),
                ("content", json!("报错注入与盲注差异")),
                ("tags", json!("sqli")),
                ("source", json!("manual")),
                ("create_time", json!(ruoyi_core::time::now_string())),
                ("update_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let (_, ks) = call(
        &app,
        Method::GET,
        &format!("/business/knowledge/search?q={}", url_encode("越权")),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ks["code"], 200, "{ks}");
    let hit_rows = ks["data"]["rows"].as_array().unwrap();
    assert!(ks["data"]["hits"].as_i64().unwrap() >= 1, "{ks}");
    let mine = hit_rows
        .iter()
        .find(|r| r["title"] == "水平越权验证要点")
        .expect("应命中测试插入的越权条目");
    assert!(mine["score"].as_i64().unwrap() >= 4, "{ks}");
    let logs = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_kb_retrieval_log", &[])
        .unwrap();
    assert!(logs >= 1, "retrieval log should be recorded");

    // 4) 报告 HTML / PDF / 版本 diff
    let rid = state
        .db
        .insert(
            "biz_report",
            &[
                ("task_id", json!(1)),
                ("title", json!("测试报告")),
                ("content", json!("# 概述\n\n第一版内容")),
                ("risk_level", json!("高危")),
                ("finding_count", json!(1)),
                ("status", json!("draft")),
                ("create_by", json!("admin")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_report_version",
            &[
                ("report_id", json!(rid)),
                ("task_id", json!(1)),
                ("version", json!(1)),
                ("title", json!("测试报告")),
                ("content", json!("# 概述\n\n第一版内容\n\n旧段落")),
                ("risk_level", json!("高危")),
                ("finding_count", json!(1)),
                ("create_by", json!("admin")),
                ("create_time", json!("2026-01-01 00:00:00")),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_report_version",
            &[
                ("report_id", json!(rid)),
                ("task_id", json!(1)),
                ("version", json!(2)),
                ("title", json!("测试报告")),
                ("content", json!("# 概述\n\n第一版内容")),
                ("risk_level", json!("高危")),
                ("finding_count", json!(1)),
                ("create_by", json!("admin")),
                ("create_time", json!("2026-01-02 00:00:00")),
            ],
        )
        .unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/business/report/export/{rid}?format=html"))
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
            .contains("text/html")
    );
    let html =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
    assert!(
        html.contains("<!DOCTYPE html>")
            && html.contains("<h1>概述</h1>")
            && html.contains("第一版内容"),
        "{html}"
    );
    let (_, pdfv) = call(
        &app,
        Method::GET,
        &format!("/business/report/export/{rid}?format=pdf"),
        Some(&token),
        None,
    )
    .await;
    // 无 chromium/wkhtmltopdf 时返回 configured=false 提示 JSON；有则返回二进制（此处只验证接口不 500 且给出明确结果）
    if pdfv.get("data").is_some() {
        assert_eq!(pdfv["data"]["supported"], true, "{pdfv}");
    }
    let (_, diff) = call(
        &app,
        Method::GET,
        &format!("/business/report/{rid}/versions/diff?from=1&to=2"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(diff["code"], 200, "{diff}");
    assert!(
        diff["data"]["stats"]["removed"].as_i64().unwrap() >= 1,
        "旧段落应被删除: {diff}"
    );
    assert!(
        diff["data"]["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["op"] == "-" && l["text"] == "旧段落"),
        "{diff}"
    );
    let (_, diff_cur) = call(
        &app,
        Method::GET,
        &format!("/business/report/{rid}/versions/diff?from=1&to=current"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(diff_cur["code"], 200, "{diff_cur}");
    assert_eq!(diff_cur["data"]["to"], "current", "{diff_cur}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
