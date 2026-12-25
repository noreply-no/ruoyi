//! 低可见横向 OPSEC 集成测试（真实 PostgreSQL）：守卫判定、事件留痕、HTTP 接口与策略保存。

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_server::build_router;
use ruoyi_server::lateral_opsec as lo;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::path::PathBuf;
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

fn test_state() -> (AppState, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-lateral-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db =
        Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败（请设置 RUOYI_TEST_PG_DSN）");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    db.execute(
        "UPDATE sys_config SET config_value = 'false' WHERE config_key = 'sys.account.captchaEnabled'",
        &[],
    )
    .unwrap();
    // 本测试验证严格模式下的范围拦截与策略：默认开放授权（biz.scope.enforce=false）下
    // 任意目标都视为已授权，需显式开启强制校验。
    db.execute(
        "UPDATE sys_config SET config_value = 'true' WHERE config_key = 'biz.scope.enforce'",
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
    let req = if let Some(v) = body {
        b.header("Content-Type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap()
    } else {
        b.body(Body::empty()).unwrap()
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

/// 建一个带已批准 scope（10.9.9.0/24）的任务，返回 task_id。
fn seed_task(state: &AppState) -> i64 {
    let now = ruoyi_core::time::now_string();
    let tid = state
        .db
        .insert(
            "biz_task",
            &[
                ("task_name", json!("lateral-opsec-test")),
                ("target", json!("10.9.9.0/24")),
                ("status", json!("running")),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
        .expect("insert task");
    state
        .db
        .insert(
            "biz_scope",
            &[
                ("task_id", json!(tid)),
                ("target", json!("10.9.9.0/24")),
                ("scope_type", json!("cidr")),
                ("state", json!("approved")),
                ("source", json!("manual")),
                ("create_time", json!(now)),
            ],
        )
        .expect("insert scope");
    tid
}

#[tokio::test]
async fn guard_enforces_scope_pacing_noise_and_records_events() {
    let _g = lock_tests();
    let (state, _dir) = test_state();
    let tid = seed_task(&state);

    // 低噪声 + 授权内 → 放行并记录 allowed
    match lo::guard(&state, tid, "ssh root@10.9.9.9").expect("hit") {
        lo::GuardOutcome::Allow { hint, .. } => {
            assert!(hint.is_empty(), "low noise should not hint: {hint}")
        }
        _ => panic!("expected allow"),
    }
    // 间隔不足 → 拦截并记录 blocked
    match lo::guard(&state, tid, "ssh root@10.9.9.9").expect("hit") {
        lo::GuardOutcome::Block { message } => assert!(message.contains("间隔不足"), "{message}"),
        _ => panic!("expected pacing block"),
    }
    // 高噪声手法 → 拦截
    match lo::guard(&state, tid, "psexec.py a@10.9.9.8 cmd").expect("hit") {
        lo::GuardOutcome::Block { message } => assert!(message.contains("高噪声"), "{message}"),
        _ => panic!("expected high-noise block"),
    }
    // 授权范围外 → 拦截
    match lo::guard(&state, tid, "ssh root@10.8.8.8").expect("hit") {
        lo::GuardOutcome::Block { message } => assert!(message.contains("scope"), "{message}"),
        _ => panic!("expected scope block"),
    }
    // 中噪声 + 授权内 → 放行并给出低噪声替代提示
    match lo::guard(&state, tid, "wmiexec.py user@10.9.9.7 whoami").expect("hit") {
        lo::GuardOutcome::Allow { hint, .. } => assert!(hint.contains("ssh"), "{hint}"),
        _ => panic!("expected allow with hint"),
    }
    // 非横向命令不干预、不落记录
    assert!(lo::guard(&state, tid, "curl -s http://10.9.9.9/").is_none());

    let s = lo::stats(&state, tid);
    assert_eq!(s["total"], json!(5), "{s}");
    assert_eq!(s["allowed"], json!(1));
    assert_eq!(s["warned"], json!(1));
    assert_eq!(s["blocked"], json!(3));

    let ev = lo::recent_events(&state, tid, 10);
    let arr = ev.as_array().unwrap();
    assert_eq!(arr.len(), 5);
    // 最新一条是 wmiexec 放行提示
    assert_eq!(arr[0]["action"], "warned");
    assert_eq!(arr[0]["host"], "10.9.9.7");
    assert_eq!(arr[0]["technique"], "wmiexec");
    assert_eq!(arr[0]["taskId"], json!(tid));
    // 记录里没有演示/合成数据标记
    assert!(!ev.to_string().contains("note.md"));
}

#[tokio::test]
async fn lateral_routes_use_real_policy_scope_and_events() {
    let _g = lock_tests();
    let (state, _dir) = test_state();
    let tid = seed_task(&state);
    let _ = lo::guard(&state, tid, "ssh root@10.9.9.9").expect("hit");

    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // 概览：策略 + 12 种手法 + 今日真实统计 + 真实事件
    let (st, v) = call(
        &app,
        Method::GET,
        "/business/lateral/overview",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["code"], 200, "{v}");
    let data = &v["data"];
    assert_eq!(data["techniques"].as_array().map(|a| a.len()), Some(12));
    assert_eq!(data["policy"]["enabled"], true);
    assert_eq!(data["stats"]["allowed"], json!(1));
    assert_eq!(data["events"].as_array().map(|a| a.len()), Some(1));
    assert!(data.get("windows").is_none(), "演示窗口数据应已移除");

    // 保存策略：真实写入 sys_config 并即时影响 policy
    let (st, v) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({
            "items": {
                "biz.opsec.lateral_min_interval_sec": "45",
                "biz.opsec.lateral_jitter_pct": "0"
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["code"], 200, "{v}");

    // 计划：按新策略与今日真实用量计算等待时间；范围外目标标记 inScope=false
    let (st, v) = call(
        &app,
        Method::POST,
        "/business/lateral/plan",
        Some(&token),
        Some(json!({
            "taskId": tid,
            "targets": ["10.9.9.9", "10.8.8.8"],
            "technique": "wmiexec"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["code"], 200, "{v}");
    let plan = &v["data"];
    assert_eq!(plan["policy"]["minIntervalSec"], 45);
    assert_eq!(plan["policy"]["jitterPct"], 0);
    let steps = plan["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0]["target"], "10.9.9.9");
    assert_eq!(steps[0]["inScope"], true);
    assert_eq!(steps[0]["usedToday"], 1);
    let w0 = steps[0]["waitBeforeSec"].as_i64().unwrap();
    assert!((1..=45).contains(&w0), "waitBeforeSec={w0}");
    assert_eq!(steps[1]["target"], "10.8.8.8");
    assert_eq!(steps[1]["inScope"], false);
    assert_eq!(steps[1]["waitBeforeSec"], 45);

    // 事件接口按任务过滤
    let (st, v) = call(
        &app,
        Method::GET,
        &format!("/business/lateral/events?taskId={tid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["data"]["events"].as_array().map(|a| a.len()), Some(1));
    assert_eq!(v["data"]["events"][0]["host"], "10.9.9.9");
    assert_eq!(v["data"]["stats"]["allowed"], json!(1));
}
