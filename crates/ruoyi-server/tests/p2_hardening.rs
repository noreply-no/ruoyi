//! P2 加固测试：MCP SSE / Streamable HTTP / stdio 成功路径、cron 触发器、任务优先级队列、
//! SMTP 邮件通知、漏洞自动复测、Prometheus 指标/就绪探针/告警、WebSocket 行模式终端。

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_server::build_router;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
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
    let dir =
        std::env::temp_dir().join(format!("ruoyi-p2h-test-{}", uuid::Uuid::new_v4().simple()));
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

async fn spawn_http_router(app: Router) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr.port(), h)
}

#[tokio::test]
async fn mcp_sse_streamable_stdio_and_cron_priority_alerts() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // 1) MCP 传输：SSE / Streamable HTTP / stdio 成功路径
    let sse_tx: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<String>>>> =
        Arc::new(Mutex::new(None));
    let sse_app =
        Router::new()
            .route(
                "/sse",
                get({
                    let store = sse_tx.clone();
                    move || {
                        let store = store.clone();
                        async move {
                            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
                            *store.lock().unwrap() = Some(tx);
                            let first = "event: endpoint\ndata: /messages\n\n".to_string();
                            let s = futures_util::stream::once(async move {
                                Ok::<_, std::convert::Infallible>(first)
                            })
                            .chain(futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv()
                                    .await
                                    .map(|m| (Ok::<_, std::convert::Infallible>(m), rx))
                            }));
                            Response::builder()
                                .header("content-type", "text/event-stream")
                                .body(Body::from_stream(s))
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/messages",
                post({
                    let store = sse_tx.clone();
                    move |Json(body): Json<Value>| {
                        let store = store.clone();
                        async move {
                            let id = body["id"].as_i64().unwrap_or(1);
                            let method = body["method"].as_str().unwrap_or("");
                            let result = if method == "tools/list" {
                                json!({"tools":[{"name":"sse-tool","description":"sse mock"}]})
                            } else if method == "tools/call" {
                                json!({"content":[{"type":"text","text":"sse-echo-ok"}]})
                            } else {
                                json!({})
                            };
                            let line = format!(
                                "event: message\ndata: {}\n\n",
                                json!({"jsonrpc":"2.0","id":id,"result":result})
                            );
                            if let Some(tx) = store.lock().unwrap().as_ref() {
                                let _ = tx.send(line);
                            }
                            StatusCode::ACCEPTED
                        }
                    }
                }),
            )
            .route(
                "/mcp",
                post(|Json(body): Json<Value>| async move {
                    let id = body["id"].as_i64().unwrap_or(1);
                    let method = body["method"].as_str().unwrap_or("");
                    let result = if method == "tools/call" {
                        json!({"content":[{"type":"text","text":"streamable-ok"}]})
                    } else {
                        json!({"tools":[{"name":"stream-tool","description":"streamable mock"}]})
                    };
                    let sse = format!(
                        "event: message\ndata: {}\n\n",
                        json!({"jsonrpc":"2.0","id":id,"result":result})
                    );
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        sse,
                    )
                }),
            );
    let (mport, _mh) = spawn_http_router(sse_app).await;
    let mbase = format!("http://127.0.0.1:{mport}");

    let (_, m1) = call(
        &app,
        Method::POST,
        "/business/mcp",
        Some(&token),
        Some(json!({"name":"sse-mcp","transport":"sse","url":format!("{mbase}/sse")})),
    )
    .await;
    assert_eq!(m1["code"], 200, "{m1}");
    let sse_id = m1["data"]["serverId"].as_i64().unwrap();
    let (_, r1) = call(
        &app,
        Method::POST,
        &format!("/business/mcp/{sse_id}/refresh"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(r1["data"]["status"], "ok", "sse refresh failed: {r1}");
    assert_eq!(r1["data"]["toolCount"], 1, "{r1}");
    let (_, c1) = call(
        &app,
        Method::POST,
        &format!("/business/mcp/{sse_id}/call"),
        Some(&token),
        Some(json!({"tool":"sse-tool","arguments":{}})),
    )
    .await;
    assert_eq!(c1["data"]["ok"], true, "sse call failed: {c1}");
    assert!(
        c1["data"]["result"].to_string().contains("sse-echo-ok"),
        "{c1}"
    );

    let (_, m2) = call(
        &app,
        Method::POST,
        "/business/mcp",
        Some(&token),
        Some(
            json!({"name":"stream-mcp","transport":"streamable-http","url":format!("{mbase}/mcp")}),
        ),
    )
    .await;
    let st_id = m2["data"]["serverId"].as_i64().unwrap();
    let (_, r2) = call(
        &app,
        Method::POST,
        &format!("/business/mcp/{st_id}/refresh"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(
        r2["data"]["status"], "ok",
        "streamable refresh failed: {r2}"
    );
    assert_eq!(r2["data"]["toolCount"], 1, "{r2}");
    let (_, c2) = call(
        &app,
        Method::POST,
        &format!("/business/mcp/{st_id}/call"),
        Some(&token),
        Some(json!({"tool":"stream-tool","arguments":{}})),
    )
    .await;
    assert_eq!(c2["data"]["ok"], true, "streamable call failed: {c2}");
    assert!(
        c2["data"]["result"].to_string().contains("streamable-ok"),
        "{c2}"
    );

    // stdio 成功路径（依赖 node；不存在则跳过）
    if std::process::Command::new("node")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let script = dir.join("mcp_mock.js");
        std::fs::write(
            &script,
            r#"const readline = require('readline');
const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let msg; try { msg = JSON.parse(line); } catch (e) { return; }
  if (msg.id === undefined) return;
  let result = {};
  if (msg.method === 'initialize') result = { protocolVersion: '2024-11-05', capabilities: {}, serverInfo: { name: 'mock', version: '1' } };
  else if (msg.method === 'tools/list') result = { tools: [{ name: 'echo', description: 'echo' }] };
  else if (msg.method === 'tools/call') result = { content: [{ type: 'text', text: 'stdio-echo:' + (msg.params && msg.params.arguments ? msg.params.arguments.msg : '') }] };
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }) + '\n');
});
"#,
        )
        .unwrap();
        let args_json = json!([script.to_string_lossy().to_string()]).to_string();
        let (_, m3) = call(
            &app,
            Method::POST,
            "/business/mcp",
            Some(&token),
            Some(json!({"name":"stdio-mcp","transport":"stdio","command":"node","args":args_json})),
        )
        .await;
        assert_eq!(m3["code"], 200, "{m3}");
        let sid = m3["data"]["serverId"].as_i64().unwrap();
        let (_, r3) = call(
            &app,
            Method::POST,
            &format!("/business/mcp/{sid}/refresh"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(r3["data"]["status"], "ok", "stdio refresh failed: {r3}");
        assert_eq!(r3["data"]["toolCount"], 1, "{r3}");
        let (_, c3) = call(
            &app,
            Method::POST,
            &format!("/business/mcp/{sid}/call"),
            Some(&token),
            Some(json!({"tool":"echo","arguments":{"msg":"hi"}})),
        )
        .await;
        assert_eq!(c3["data"]["ok"], true, "stdio call failed: {c3}");
        assert!(
            c3["data"]["result"].to_string().contains("stdio-echo:hi"),
            "{c3}"
        );
    } else {
        eprintln!("skip stdio MCP success path: node not found");
    }

    // 2) cron 触发器：`cron:* * * * *` 同分钟只触发一次
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({"taskName":"cron任务","target":"http://127.0.0.1:1","goal":"g","mode":"mock"})),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();
    let (_, trig) = call(&app, Method::POST, "/business/agents/worker/triggers", Some(&token), Some(json!({
        "name": "每分钟巡检", "kind": "schedule", "conditionExpr": "cron:* * * * *", "actionTemplate": "cron 巡检 {task_name}"
    }))).await;
    assert_eq!(trig["code"], 200, "{trig}");
    state
        .db
        .execute(
            "UPDATE biz_task SET status = 'running' WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    let f1 = ruoyi_server::scheduler::run_scheduled_triggers(&state);
    assert!(f1 >= 1, "cron trigger should fire in matching minute");
    let hints1 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND kind = 'trigger'",
            &[json!(tid)],
        )
        .unwrap();
    assert_eq!(hints1, 1);
    let f2 = ruoyi_server::scheduler::run_scheduled_triggers(&state);
    assert_eq!(f2, 0, "cron trigger must not refire in the same minute");
    // 明确不匹配的 cron 不触发
    let dt = chrono::Local::now();
    assert!(
        !ruoyi_server::routes::p1::cron_matches("0 0 1 1 *", &dt)
            || (chrono::Timelike::hour(&dt) == 0
                && chrono::Datelike::day(&dt) == 1
                && chrono::Datelike::month(&dt) == 1)
    );
    assert!(ruoyi_server::routes::p1::cron_matches("* * * * *", &dt));
    state
        .db
        .execute(
            "UPDATE biz_task SET status = 'paused' WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();

    // 3) 任务优先级队列：高优先级排前
    let (_, t_a) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({"taskName":"低优先级","target":"http://127.0.0.1:1","goal":"g","mode":"mock"})),
    )
    .await;
    let (_, t_b) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({"taskName":"高优先级","target":"http://127.0.0.1:1","goal":"g","mode":"mock"})),
    )
    .await;
    let id_a = t_a["data"]["taskId"].as_i64().unwrap();
    let id_b = t_b["data"]["taskId"].as_i64().unwrap();
    let (_, p_a) = call(
        &app,
        Method::PUT,
        &format!("/business/task/{id_a}/priority"),
        Some(&token),
        Some(json!({"priority": 1})),
    )
    .await;
    assert_eq!(p_a["code"], 200, "{p_a}");
    let (_, p_b) = call(
        &app,
        Method::PUT,
        &format!("/business/task/{id_b}/priority"),
        Some(&token),
        Some(json!({"priority": 90})),
    )
    .await;
    assert_eq!(p_b["code"], 200, "{p_b}");
    state
        .settings
        .lock()
        .insert("biz.resource.concurrency_enabled".into(), "true".into());
    state
        .settings
        .lock()
        .insert("biz.resource.workers".into(), "1".into());
    let blocker = state.engine.try_start(999_999).unwrap();
    let (_, s_a) = call(
        &app,
        Method::POST,
        &format!("/business/task/{id_a}/start"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(s_a["data"]["status"], "queued", "{s_a}");
    let (_, s_b) = call(
        &app,
        Method::POST,
        &format!("/business/task/{id_b}/start"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(s_b["data"]["status"], "queued", "{s_b}");
    {
        let q = state.engine_queue.lock();
        assert_eq!(
            q.first().copied(),
            Some(id_b),
            "high priority task should jump queue: {:?}",
            *q
        );
        assert_eq!(q.get(1).copied(), Some(id_a), "{:?}", *q);
    }
    state.engine_queue.lock().clear();
    state.engine.remove(999_999);
    drop(blocker);
    state
        .settings
        .lock()
        .insert("biz.resource.concurrency_enabled".into(), "false".into());
    let _ = state.db.set_task_status(id_a, "pending", None);
    let _ = state.db.set_task_status(id_b, "pending", None);

    // 4) 运行告警：队列积压超过阈值 → 写告警记录并节流
    state
        .settings
        .lock()
        .insert("biz.alert.queue_threshold".into(), "1".into());
    state.engine_queue.lock().push(424242);
    ruoyi_server::scheduler::check_alerts(&state);
    let alerts = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_cleanup_log WHERE kind = 'alert'",
            &[],
        )
        .unwrap();
    assert_eq!(alerts, 1, "alert should be recorded");
    ruoyi_server::scheduler::check_alerts(&state);
    let alerts2 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_cleanup_log WHERE kind = 'alert'",
            &[],
        )
        .unwrap();
    assert_eq!(alerts2, 1, "alert should be throttled within 5 minutes");
    state.engine_queue.lock().clear();
    state
        .settings
        .lock()
        .insert("biz.alert.queue_threshold".into(), "0".into());

    let _ = std::fs::remove_dir_all(&dir);
}

async fn smtp_mock(listener: tokio::net::TcpListener, captured: Arc<Mutex<String>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            break;
        };
        let cap = captured.clone();
        tokio::spawn(async move {
            let (r, mut w) = sock.split();
            let mut reader = BufReader::new(r).lines();
            let _ = w.write_all(b"220 mock ESMTP\r\n").await;
            let mut in_data = false;
            while let Ok(Some(line)) = reader.next_line().await {
                let upper = line.to_uppercase();
                if in_data {
                    if line == "." {
                        in_data = false;
                        let _ = w.write_all(b"250 OK queued\r\n").await;
                    } else {
                        cap.lock().unwrap().push_str(&line);
                        cap.lock().unwrap().push('\n');
                    }
                    continue;
                }
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    let _ = w.write_all(b"250-mock\r\n250 OK\r\n").await;
                } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                    let _ = w.write_all(b"250 OK\r\n").await;
                } else if upper.starts_with("DATA") {
                    in_data = true;
                    let _ = w
                        .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .await;
                } else if upper.starts_with("QUIT") {
                    let _ = w.write_all(b"221 Bye\r\n").await;
                    break;
                } else {
                    let _ = w.write_all(b"250 OK\r\n").await;
                }
            }
            let _ = w.flush().await;
        });
    }
}

#[tokio::test]
async fn smtp_email_retest_metrics_and_terminal_ws() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // 1) SMTP 邮件通知：本地 mock SMTP（非 TLS）
    let captured: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_port = listener.local_addr().unwrap().port();
    let cap2 = captured.clone();
    tokio::spawn(async move {
        smtp_mock(listener, cap2).await;
    });
    let (_, ch) = call(&app, Method::POST, "/business/notify/channel", Some(&token), Some(json!({
        "name": "邮件通知", "kind": "email",
        "config": {"smtpHost":"127.0.0.1","smtpPort":smtp_port,"tls":false,"from":"ruoyi@example.com","to":"sec@example.com","username":"","password":""},
        "minIntervalS": 0
    }))).await;
    assert_eq!(ch["code"], 200, "{ch}");
    let cid = ch["data"]["channelId"].as_i64().unwrap();
    let (_, nt) = call(
        &app,
        Method::POST,
        &format!("/business/notify/channel/{cid}/test"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(nt["code"], 200, "{nt}");
    assert_eq!(
        nt["data"]["status"], "sent",
        "SMTP send should succeed: {nt}"
    );
    let raw_mail = captured.lock().unwrap().clone();
    assert!(
        raw_mail.contains("Subject:") && raw_mail.len() > 80,
        "mock SMTP should receive message: {raw_mail}"
    );

    // 2) 漏洞自动复测：回放绑定流量并比对状态码
    let target = Router::new().route("/x", get(|| async { (StatusCode::OK, "retest-ok") }));
    let (tport, _th) = spawn_http_router(target).await;
    let (_, created) = call(&app, Method::POST, "/business/task", Some(&token), Some(json!({"taskName":"复测任务","target":format!("http://127.0.0.1:{tport}"),"goal":"g","mode":"mock"}))).await;
    let tid = created["data"]["taskId"].as_i64().unwrap();
    let fid = state
        .db
        .insert(
            "biz_finding",
            &[
                ("task_id", json!(tid)),
                ("title", json!("越权读取")),
                ("severity", json!("high")),
                ("status", json!("draft")),
                ("evidence_level", json!("L3")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let trid = state
        .db
        .insert(
            "biz_traffic",
            &[
                ("task_id", json!(tid)),
                ("method", json!("GET")),
                ("url", json!(format!("http://127.0.0.1:{tport}/x"))),
                ("host", json!("127.0.0.1")),
                ("path", json!("/x")),
                ("status_code", json!(200)),
                ("req_headers", json!("{}")),
                ("req_body", json!("")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_finding_traffic",
            &[
                ("finding_id", json!(fid)),
                ("task_id", json!(tid)),
                ("traffic_id", json!(trid)),
                ("note", json!("")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let (_, rt) = call(
        &app,
        Method::POST,
        &format!("/business/finding/{fid}/auto-retest"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(rt["code"], 200, "{rt}");
    assert_eq!(
        rt["data"]["status"], "verified",
        "status code match should mark verified: {rt}"
    );
    assert_eq!(rt["data"]["httpStatus"], 200, "{rt}");
    let (_, hist) = call(
        &app,
        Method::GET,
        &format!("/business/finding/{fid}/auto-retests"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(hist["code"], 200, "{hist}");
    assert_eq!(hist["data"].as_array().unwrap().len(), 1, "{hist}");
    // 未绑定流量 → no_traffic
    let fid2 = state
        .db
        .insert(
            "biz_finding",
            &[
                ("task_id", json!(tid)),
                ("title", json!("无流量漏洞")),
                ("severity", json!("low")),
                ("status", json!("draft")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    let (_, rt2) = call(
        &app,
        Method::POST,
        &format!("/business/finding/{fid2}/auto-retest"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(rt2["data"]["status"], "no_traffic", "{rt2}");

    // 3) /readyz 与 /metrics（含可选 token 保护）
    let (_, ready) = call(&app, Method::GET, "/readyz", None, None).await;
    assert_eq!(ready["code"], 200, "{ready}");
    assert_eq!(ready["data"]["db"], true, "{ready}");
    assert_eq!(ready["data"]["status"], "ready", "{ready}");
    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
    assert!(body.contains("ruoyi_up 1"), "{body}");
    assert!(body.contains("ruoyi_db_ok 1"), "{body}");
    assert!(body.contains("ruoyi_engine_queue_length"), "{body}");
    assert!(body.contains("ruoyi_llm_cost_today_usd"), "{body}");
    set_env("RUOYI_METRICS_TOKEN", "m-token-123");
    let (_, unauth) = call(&app, Method::GET, "/metrics", None, None).await;
    assert_eq!(
        unauth["code"], 401,
        "metrics token should be enforced: {unauth}"
    );
    let (st_auth, auth_body) =
        call(&app, Method::GET, "/metrics?token=m-token-123", None, None).await;
    assert_eq!(st_auth, StatusCode::OK);
    assert!(
        auth_body
            .get("raw")
            .and_then(|v| v.as_str())
            .map(|s| s.contains("ruoyi_up 1"))
            .unwrap_or(false),
        "{auth_body}"
    );
    remove_env("RUOYI_METRICS_TOKEN");

    // 4) WebSocket 行模式终端：真实监听 + 客户端连接
    let app_ws = build_router(state.clone());
    let (wport, _wh) = spawn_http_router(app_ws).await;
    let ws_url = format!("ws://127.0.0.1:{wport}/business/task/{tid}/terminal/ws?token={token}");
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url)
        .await
        .expect("ws connect");
    // 读取初始欢迎消息
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
        .await
        .expect("welcome timeout")
        .unwrap()
        .unwrap();
    let first_text = first.into_text().unwrap_or_default();
    assert!(
        first_text.contains("terminal"),
        "welcome message expected: {first_text}"
    );
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        "echo ruoyi-term-ok".into(),
    ))
    .await
    .unwrap();
    let mut all = String::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, ws.next()).await {
            Ok(Some(Ok(m))) => {
                if let Ok(t) = m.into_text() {
                    all.push_str(&t);
                    if all.contains("ruoyi-term-ok") {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    assert!(
        all.contains("ruoyi-term-ok"),
        "terminal should echo command output, got: {all}"
    );
    let _ = ws.close(None).await;

    let _ = std::fs::remove_dir_all(&dir);
}
