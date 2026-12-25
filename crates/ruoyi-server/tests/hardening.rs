//! P0 加固测试：调度选主、日志落库、登录锁定与口令策略、敏感配置加密/脱敏、
//! 统一审计、对象存储（S3 兼容）、意图检查点续跑、租约续期/丢失检测。

use axum::Router;
use axum::body::Body;
use axum::extract::State as AxState;
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_harness::{ModelProvider, ModelRequest, ModelResponse, RunOptions, ToolExecutor};
use ruoyi_server::build_router;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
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
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-harden-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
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

async fn login(app: &Router, username: &str, password: &str) -> (u16, Value) {
    let (_, v) = call(
        app,
        Method::POST,
        "/login",
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    let code = v["code"].as_i64().unwrap_or(0) as u16;
    (code, v)
}

#[tokio::test]
async fn scheduler_leader_logs_and_lease() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await.1["token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1) 调度选主：他人持有未过期租约时本实例拿不到；过期后可抢占；同实例可续期
    let now = ruoyi_core::time::now_ts();
    state
        .db
        .execute(
            "INSERT INTO biz_scheduler_leader (name, owner, expires_at, update_time) VALUES ('scheduler', 'inst-other', ?, '')",
            &[json!(now + 300)],
        )
        .unwrap();
    assert!(
        !ruoyi_server::scheduler::try_acquire_leader(&state),
        "other live leader should block"
    );
    let info = ruoyi_server::scheduler::leader_info(&state);
    assert_eq!(info["owner"], "inst-other");
    assert_eq!(info["isLeader"], false);
    state
        .db
        .execute(
            "UPDATE biz_scheduler_leader SET expires_at = ? WHERE name = 'scheduler'",
            &[json!(now - 1)],
        )
        .unwrap();
    assert!(
        ruoyi_server::scheduler::try_acquire_leader(&state),
        "expired lease should be taken over"
    );
    assert!(
        ruoyi_server::scheduler::try_acquire_leader(&state),
        "same owner should renew"
    );
    let info2 = ruoyi_server::scheduler::leader_info(&state);
    assert_eq!(info2["owner"], state.instance_id);
    assert_eq!(info2["isLeader"], true);
    assert!(info2["expiresAt"].as_i64().unwrap() > now);

    // 2) 日志持久化：内存日志经 flush_logs 落库，可由 /monitor/logs/list 查询
    state.logs.push("info", "harden-test", "persist-me-1");
    state.logs.push("warn", "harden-test", "persist-me-2");
    let n = ruoyi_server::scheduler::flush_logs(&state);
    assert!(n >= 2, "flush_logs should persist entries, got {n}");
    let (_, logs) = call(
        &app,
        Method::GET,
        "/monitor/logs/list?limit=50",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(logs["code"], 200, "{logs}");
    let rows = logs["data"]["rows"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r["message"] == "persist-me-1" && r["target"] == "harden-test"),
        "{logs}"
    );
    assert_eq!(rows[0]["logId"].as_i64().unwrap() > 0, true);

    // 3) 租约续期与丢失检测
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({"taskName":"租约任务","target":"http://127.0.0.1:1","goal":"g","mode":"mock"})),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();
    let handle = state.engine.try_start(tid).unwrap();
    state
        .db
        .execute(
            "UPDATE biz_task SET status = 'running', lease_owner = ? WHERE task_id = ?",
            &[json!(state.instance_id), json!(tid)],
        )
        .unwrap();
    ruoyi_server::scheduler::lease_renew_once(&state);
    let hb = state
        .db
        .query_i64(
            "SELECT heartbeat_at FROM biz_task WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    assert!(hb > 0, "own lease heartbeat should be refreshed");
    state
        .db
        .execute(
            "UPDATE biz_task SET lease_owner = 'inst-other' WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    ruoyi_server::scheduler::lease_renew_once(&state);
    assert!(
        handle.stop.load(std::sync::atomic::Ordering::SeqCst),
        "engine should stop when lease is taken by another instance"
    );
    state.engine.remove(tid);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn login_lockout_password_policy_and_secret_encryption() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let (_, v) = login(&app, "admin", "admin123").await;
    let token = v["token"].as_str().unwrap().to_string();
    // 本用例断言敏感字段掩码：关闭默认明文备份模式以恢复脱敏（仅内存态）
    state
        .settings
        .lock()
        .insert("biz.backup.plaintext".to_string(), "false".to_string());

    // 1) 口令策略：弱口令创建/重置被拒绝
    let (_, weak) = call(
        &app,
        Method::POST,
        "/system/user",
        Some(&token),
        Some(json!({"userName":"weakuser","nickName":"w","password":"123456"})),
    )
    .await;
    assert_ne!(weak["code"], 200, "weak password must be rejected: {weak}");
    let (_, ok) = call(
        &app,
        Method::POST,
        "/system/user",
        Some(&token),
        Some(json!({"userName":"lockuser","nickName":"l","password":"Lock@12345"})),
    )
    .await;
    assert_eq!(ok["code"], 200, "{ok}");
    let uid = ok["data"]["userId"].as_i64().unwrap();
    let (_, weak_reset) = call(
        &app,
        Method::PUT,
        "/system/user/resetPwd",
        Some(&token),
        Some(json!({"userId": uid, "password": "abc"})),
    )
    .await;
    assert_ne!(weak_reset["code"], 200, "{weak_reset}");

    // 2) 登录锁定：连续 5 次密码错误 → 第 5 次返回 429 并锁定；正确密码也返回 429；解锁后可登录
    for i in 0..4 {
        let (code, v) = login(&app, "lockuser", "wrongpass1").await;
        assert_eq!(code, 500, "attempt {i}: {v}");
        assert!(v["msg"].as_str().unwrap_or("").contains("密码错误"), "{v}");
    }
    let (code5, v5) = login(&app, "lockuser", "wrongpass1").await;
    assert_eq!(code5, 429, "5th failure should lock: {v5}");
    let (code_locked, v_locked) = login(&app, "lockuser", "Lock@12345").await;
    assert_eq!(
        code_locked, 429,
        "locked account must reject correct password: {v_locked}"
    );
    assert!(
        v_locked["msg"].as_str().unwrap_or("").contains("锁定"),
        "{v_locked}"
    );
    // 解锁后正确密码可登录
    state
        .db
        .execute(
            "DELETE FROM sys_login_lock WHERE user_name = 'lockuser'",
            &[],
        )
        .unwrap();
    let (code_ok, v_ok) = login(&app, "lockuser", "Lock@12345").await;
    assert_eq!(code_ok, 200, "{v_ok}");

    // 3) 敏感配置加密落库 + 脱敏返回 + 脱敏占位符回传保持原值
    let (_, sp) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.search.api_key": "sk-search-1234567890"}})),
    )
    .await;
    assert_eq!(sp["code"], 200, "{sp}");
    let stored = state
        .db
        .query_one(
            "SELECT config_value AS v FROM sys_config WHERE config_key = 'biz.search.api_key'",
            &[],
        )
        .unwrap()
        .unwrap();
    let stored_s = stored["v"].as_str().unwrap();
    assert!(
        stored_s.starts_with("enc:v1:"),
        "api key must be encrypted at rest: {stored_s}"
    );
    assert!(
        !stored_s.contains("sk-search"),
        "plaintext must not be stored"
    );
    let (_, full) = call(
        &app,
        Method::GET,
        "/business/settings/full",
        Some(&token),
        None,
    )
    .await;
    let item = full["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["key"] == "biz.search.api_key")
        .unwrap()
        .clone();
    assert!(
        item["value"].as_str().unwrap().starts_with("******"),
        "sensitive value must be masked: {item}"
    );
    assert!(
        !item["value"].as_str().unwrap().contains("1234567890"),
        "{item}"
    );
    // 回传脱敏占位符不覆盖原值
    let (_, sp2) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.search.api_key": item["value"]}})),
    )
    .await;
    assert_eq!(sp2["code"], 200, "{sp2}");
    let stored2 = state
        .db
        .query_one(
            "SELECT config_value AS v FROM sys_config WHERE config_key = 'biz.search.api_key'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        stored2["v"].as_str().unwrap(),
        stored_s,
        "masked placeholder must keep existing secret"
    );
    // 内存快照保持明文可供业务使用
    assert_eq!(
        state
            .settings
            .lock()
            .get("biz.search.api_key")
            .cloned()
            .unwrap(),
        "sk-search-1234567890"
    );

    // 4) LLM 通道 api_key 加密 + 列表脱敏；通知渠道配置加密 + 列表脱敏
    let (_, lp) = call(&app, Method::POST, "/business/llm/profile", Some(&token), Some(json!({"profileName":"加密通道","baseUrl":"http://127.0.0.1:1","apiKey":"sk-llm-secret-abcdef","model":"m1","status":"0"}))).await;
    assert_eq!(lp["code"], 200, "{lp}");
    let pid = lp["data"]["profileId"].as_i64().unwrap();
    let prow = state
        .db
        .query_one(
            "SELECT api_key AS k FROM biz_llm_profile WHERE profile_id = ?",
            &[json!(pid)],
        )
        .unwrap()
        .unwrap();
    assert!(prow["k"].as_str().unwrap().starts_with("enc:v1:"), "{prow}");
    let (_, llist) = call(
        &app,
        Method::GET,
        "/business/llm/profile/list",
        Some(&token),
        None,
    )
    .await;
    let found = llist["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["profileId"] == pid)
        .unwrap()
        .clone();
    assert!(
        !found["apiKey"].as_str().unwrap_or("").contains("secret"),
        "llm list must mask api key: {found}"
    );

    let (_, ch) = call(&app, Method::POST, "/business/notify/channel", Some(&token), Some(json!({"name":"加密渠道","kind":"telegram","config":{"botToken":"tg-secret-token-123","chatId":"12345"},"minIntervalS":0}))).await;
    assert_eq!(ch["code"], 200, "{ch}");
    let cid = ch["data"]["channelId"].as_i64().unwrap();
    let crow = state
        .db
        .query_one(
            "SELECT config FROM biz_notify_channel WHERE channel_id = ?",
            &[json!(cid)],
        )
        .unwrap()
        .unwrap();
    assert!(
        crow["config"].as_str().unwrap().contains("enc:v1:"),
        "notify config secret must be encrypted: {crow}"
    );
    assert!(
        !crow["config"]
            .as_str()
            .unwrap()
            .contains("tg-secret-token-123"),
        "{crow}"
    );
    let (_, clist) = call(
        &app,
        Method::GET,
        "/business/notify/channel/list",
        Some(&token),
        None,
    )
    .await;
    let cfound = clist["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["channelId"] == cid)
        .unwrap()
        .clone();
    assert!(
        cfound["config"]["botToken"]
            .as_str()
            .unwrap_or("")
            .starts_with("******"),
        "notify list must mask secret: {cfound}"
    );
    assert_eq!(cfound["config"]["chatId"], "12345");

    // 5) 统一审计：设置修改 / 用户新增 / 登录失败均有记录，且密码等敏感字段脱敏
    let (_, audit) = call(
        &app,
        Method::GET,
        "/monitor/audit/list?limit=100",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(audit["code"], 200, "{audit}");
    let rows = audit["data"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r["action"] == "settings_update" && r["actor"] == "admin"),
        "{audit}"
    );
    assert!(
        rows.iter().any(
            |r| r["action"] == "user_add" && r["detail"].as_str().unwrap().contains("lockuser")
        ),
        "{audit}"
    );
    assert!(
        rows.iter()
            .any(|r| r["action"] == "login_fail" && r["actor"] == "lockuser"),
        "{audit}"
    );
    assert!(
        rows.iter().any(|r| r["action"] == "login_success"),
        "{audit}"
    );
    assert!(
        rows.iter()
            .filter(|r| r["action"] == "user_add")
            .all(|r| !r["detail"].as_str().unwrap().contains("Lock@12345")),
        "password must not appear in audit detail"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

async fn s3_mock(
    ax: AxState<Arc<Mutex<HashMap<String, Vec<u8>>>>>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
    match method.as_str() {
        "PUT" => {
            ax.lock().unwrap().insert(path, body);
            StatusCode::OK.into_response()
        }
        "GET" => match ax.lock().unwrap().get(&path) {
            Some(b) => (StatusCode::OK, b.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        "DELETE" => {
            ax.lock().unwrap().remove(&path);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

#[tokio::test]
async fn object_storage_roundtrip_and_checkpoint_resume() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await.1["token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1) 启动 mock S3 服务并注入环境变量
    let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let s3_app = Router::new().fallback(s3_mock).with_state(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, s3_app).await;
    });
    set_env(
        "RUOYI_S3_ENDPOINT",
        format!("http://127.0.0.1:{}", addr.port()),
    );
    set_env("RUOYI_S3_BUCKET", "ruoyi");
    set_env("RUOYI_S3_ACCESS_KEY", "ak-test");
    set_env("RUOYI_S3_SECRET_KEY", "sk-test");
    set_env("RUOYI_S3_PREFIX", "ruoyi/");
    set_env("RUOYI_S3_PATH_STYLE", "true");

    let (_, st) = call(
        &app,
        Method::GET,
        "/business/storage/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st["data"]["mode"], "s3", "{st}");
    assert_eq!(st["data"]["bucket"], "ruoyi", "{st}");

    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({"taskName":"S3任务","target":"http://127.0.0.1:1","goal":"g","mode":"mock"})),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();
    let png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 9, 8, 7, 6];
    let boundary = "----ruoyiBoundary123";
    let mut mp = Vec::new();
    mp.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"s3.png\"\r\nContent-Type: image/png\r\n\r\n").as_bytes());
    mp.extend_from_slice(&png);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/business/task/{tid}/artifacts"))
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
    let aid = up["data"]["artifactId"].as_i64().unwrap();
    let row = state
        .db
        .query_one(
            "SELECT stored_path AS p FROM biz_artifact WHERE artifact_id = ?",
            &[json!(aid)],
        )
        .unwrap()
        .unwrap();
    let rel = row["p"].as_str().unwrap().to_string();
    let s3_path = format!("/ruoyi/ruoyi/{rel}");
    assert!(
        store.lock().unwrap().contains_key(&s3_path),
        "object should be uploaded to mock S3: {:?}",
        store.lock().unwrap().keys().collect::<Vec<_>>()
    );

    // 删除本地副本，验证下载与预览从 S3 回源
    let local = state.config.data_dir.join(&rel);
    assert!(local.is_file(), "local copy should exist");
    std::fs::remove_file(&local).unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/business/artifact/{aid}/download"))
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let dl = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&dl[..], &png[..], "download should read bytes from S3");
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/business/artifact/{aid}/preview"))
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let pv = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&pv[..], &png[..], "preview should read bytes from S3");

    // 删除附件 → S3 对象同步删除
    let (_, del) = call(
        &app,
        Method::DELETE,
        &format!("/business/artifact/{aid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(del["code"], 200, "{del}");
    assert!(
        !store.lock().unwrap().contains_key(&s3_path),
        "S3 object should be deleted"
    );

    for k in [
        "RUOYI_S3_ENDPOINT",
        "RUOYI_S3_BUCKET",
        "RUOYI_S3_ACCESS_KEY",
        "RUOYI_S3_SECRET_KEY",
        "RUOYI_S3_PREFIX",
        "RUOYI_S3_PATH_STYLE",
    ] {
        remove_env(k);
    }

    // 2) Harness 断点续跑：transcript 已存在且 resume=true 时从上次回合继续，不覆盖历史消息
    struct OneShot;
    #[async_trait::async_trait]
    impl ModelProvider for OneShot {
        async fn complete(&self, _req: ModelRequest) -> Result<ModelResponse, String> {
            Ok(ModelResponse {
                content: "完成".into(),
                tool_calls: vec![],
                usage: Default::default(),
                finish_reason: "stop".into(),
            })
        }
        fn name(&self) -> &str {
            "one-shot"
        }
    }
    struct NoopExec;
    #[async_trait::async_trait]
    impl ToolExecutor for NoopExec {
        async fn execute(
            &self,
            _call_id: &str,
            _tool: &str,
            _args: &Value,
        ) -> ruoyi_harness::Receipt {
            ruoyi_harness::Receipt::new(_call_id, _tool, _args, 0, "", "", 0)
        }
    }
    let wd = dir.join("resume-task");
    std::fs::create_dir_all(&wd).unwrap();
    let tpath = wd.join("intent-1.transcript.json");
    let mut opts = RunOptions::new(77, "目标", &wd).with_max_turns(3);
    opts.transcript_path = tpath.clone();
    let r1 = ruoyi_harness::HarnessRuntime::run(&OneShot, &NoopExec, &opts)
        .await
        .unwrap();
    assert_eq!(r1.turns, 1, "{:?}", r1.status);
    let mut opts2 = opts.clone();
    opts2.resume = true;
    let r2 = ruoyi_harness::HarnessRuntime::run(&OneShot, &NoopExec, &opts2)
        .await
        .unwrap();
    assert_eq!(
        r2.turns, 2,
        "resume should continue turn counter from saved transcript: {}",
        r2.turns
    );
    let loaded = ruoyi_harness::Transcript::load(&tpath).unwrap();
    assert!(
        loaded.messages.len() >= 4,
        "resume should preserve prior messages, got {}",
        loaded.messages.len()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn plaintext_full_backup_exports_all_tables_and_files() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await.1["token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1) 敏感配置（密文落库）与封装的凭据（seal_secret）
    let (sc, sv) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.search.api_key": "sk-backup-plain-123456"}})),
    )
    .await;
    assert_eq!(sc, StatusCode::OK, "{sv}");
    assert_eq!(sv["code"], 200, "{sv}");
    let sealed =
        ruoyi_core::crypto::seal_secret(state.config.jwt_secret.as_bytes(), "cred-plain-secret");
    state
        .db
        .insert(
            "biz_credential",
            &[
                ("task_id", json!(0)),
                ("name", json!("backup-demo")),
                ("role", json!("user")),
                ("username", json!("demo")),
                ("secret", json!(sealed)),
                ("login_url", json!("http://example.test/login")),
                ("status", json!("valid")),
                ("create_time", json!("2026-01-01 00:00:00")),
                ("update_time", json!("2026-01-01 00:00:00")),
            ],
        )
        .unwrap();

    // 2) 数据目录用户文件
    let art = state.config.data_dir.join("artifacts/t1/demo.txt");
    std::fs::create_dir_all(art.parent().unwrap()).unwrap();
    std::fs::write(&art, "artifact-plain-body").unwrap();

    // 3) 全量明文备份：所有表 + 文件，解密且不脱敏
    let req = Request::builder()
        .method(Method::GET)
        .uri("/system/backup/export")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(ct.contains("application/zip"), "content-type={ct}");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let raw = String::from_utf8_lossy(&bytes);
    assert!(raw.contains("db/sys_config.json"), "missing table dump");
    assert!(
        raw.contains("db/biz_credential.json"),
        "missing credential dump"
    );
    assert!(
        raw.contains("sk-backup-plain-123456"),
        "sensitive config must be exported in plaintext"
    );
    assert!(
        raw.contains("cred-plain-secret"),
        "sealed credential must be exported in plaintext"
    );
    assert!(
        raw.contains("artifact-plain-body"),
        "data dir artifact must be included"
    );
    assert!(
        !raw.contains("enc:v1:"),
        "ciphertext must not remain in backup"
    );
    // 审计流水（biz_audit）中的敏感字段本身以 ****** 脱敏落库，全量备份按原样导出，
    // 因此不能对整包断言不含 ******；这里只检查 sys_config 表导出内容未被脱敏。
    let cfg_start = raw
        .find("db/sys_config.json")
        .expect("sys_config dump missing");
    let cfg_tail = &raw[cfg_start + "db/sys_config.json".len()..];
    let cfg_end = cfg_tail.find("PK\u{3}\u{4}").unwrap_or(cfg_tail.len());
    let cfg_dump = &cfg_tail[..cfg_end];
    assert!(
        cfg_dump.contains("sk-backup-plain-123456"),
        "sensitive config must be plaintext in sys_config dump"
    );
    assert!(
        !cfg_dump.contains("******3456"),
        "sensitive config value must not be masked in backup"
    );

    // 4) 关闭明文模式后：全量备份接口仍必须成功，且内容继续为明文、不抽样
    state
        .settings
        .lock()
        .insert("biz.backup.plaintext".to_string(), "false".to_string());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/system/backup/export")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "backup must never be refused when plaintext toggle is off"
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let raw = String::from_utf8_lossy(&bytes);
    assert!(raw.contains("db/sys_config.json"), "missing table dump");
    assert!(
        raw.contains("db/biz_credential.json"),
        "missing credential dump"
    );
    assert!(
        raw.contains("sk-backup-plain-123456"),
        "backup must stay plaintext even when biz.backup.plaintext=false"
    );
    assert!(
        raw.contains("cred-plain-secret"),
        "sealed credential must stay plaintext even when biz.backup.plaintext=false"
    );
    assert!(
        raw.contains("artifact-plain-body"),
        "data dir artifact must stay included even when biz.backup.plaintext=false"
    );
    assert!(
        !raw.contains("enc:v1:"),
        "ciphertext must not remain in backup"
    );
    // 审计流水（biz_audit）中的敏感字段本身以 ****** 脱敏落库，全量备份按原样导出，
    // 因此不能对整包断言不含 ******；这里只检查 sys_config 表导出内容未被脱敏。
    let cfg_start = raw
        .find("db/sys_config.json")
        .expect("sys_config dump missing");
    let cfg_tail = &raw[cfg_start + "db/sys_config.json".len()..];
    let cfg_end = cfg_tail.find("PK\u{3}\u{4}").unwrap_or(cfg_tail.len());
    let cfg_dump = &cfg_tail[..cfg_end];
    assert!(
        cfg_dump.contains("sk-backup-plain-123456"),
        "sensitive config must be plaintext in sys_config dump"
    );
    assert!(
        !cfg_dump.contains("******3456"),
        "sensitive config value must not be masked in backup"
    );

    state
        .settings
        .lock()
        .insert("biz.backup.plaintext".to_string(), "true".to_string());
    let _ = std::fs::remove_dir_all(&dir);
}
