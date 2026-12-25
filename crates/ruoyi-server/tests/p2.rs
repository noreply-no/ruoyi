//! P2 基础设施端到端测试：代理池/MITM 记录代理/SSH 出口回执、listener/C2/Payload Lab/OAST、
//! TLS 自签/导入/ACME、hostenv 作业、自更新、i18n、遥测（含 OTLP 导出）、漏洞情报外网同步。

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
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    let dir = std::env::temp_dir().join(format!("ruoyi-p2-test-{}", uuid::Uuid::new_v4().simple()));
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

async fn spawn_mock() -> (String, Arc<AtomicUsize>) {
    let trace_count = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let tc1 = trace_count.clone();
    let tc2 = trace_count.clone();
    let base_for_release = base.clone();
    let app = Router::new()
        .route("/ping", get(|| async { Json(json!({"pong": true})) }))
        .route("/echo", post(|body: String| async move { Json(json!({"echo": body})) }))
        .route(
            "/sub",
            get(|| async { "http://127.0.0.1:7891\nsocks5://127.0.0.1:1081\n# comment\nbadline\n" }),
        )
        .route(
            "/kev",
            get(|| async {
                Json(json!({"vulnerabilities":[{"cveID":"CVE-2024-9999","vulnerabilityName":"测试 KEV 漏洞","shortDescription":"desc","dateAdded":"2026-01-01"}]}))
            }),
        )
        .route(
            "/nvd",
            get(|| async {
                Json(json!({"vulnerabilities":[{"cve":{"id":"CVE-2024-8888","published":"2026-02-02T00:00:00","descriptions":[{"lang":"en","value":"NVD test vulnerability summary"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]}}}]}))
            }),
        )
        .route(
            "/release",
            get(move || {
                let b = base_for_release.clone();
                async move { Json(json!({"version": "9.9.9", "url": format!("{b}/bin"), "notes": "test release"})) }
            }),
        )
        .route("/bin", get(|| async { "ruoyi-update-binary-bytes" }))
        .route(
            "/otlp/v1/traces",
            post(move |_b: String| {
                let tc = tc1.clone();
                async move {
                    tc.fetch_add(1, Ordering::SeqCst);
                    Json(json!({}))
                }
            }),
        )
        .route(
            "/traces/count",
            get(move || {
                let tc = tc2.clone();
                async move { Json(json!({"count": tc.load(Ordering::SeqCst)})) }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, trace_count)
}

/// 本地 HTTPS 目标（自签证书，用于验证 MITM 代理解密与流量落库）。
async fn spawn_tls_target() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let priv_key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .unwrap()
        .unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, priv_key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(std::time::Duration::from_secs(3), tls.read(&mut buf))
                    .await;
                let body = r#"{"code":200,"data":{"secret":"mitm-ok"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    format!("https://127.0.0.1:{port}")
}

#[tokio::test]
async fn proxy_pool_mitm_egress_and_receipt() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let (mock, _) = spawn_mock().await;
    let https_target = spawn_tls_target().await;

    // ---------- 代理池 CRUD / 批量 / 订阅 / 检测 ----------
    let (_, dead) = call(
        &app,
        Method::POST,
        "/business/proxypool",
        Some(&token),
        Some(json!({"url": "http://127.0.0.1:1", "remark": "dead"})),
    )
    .await;
    assert_eq!(dead["code"], 200, "{dead}");
    let dead_id = dead["data"]["proxyId"].as_i64().unwrap();
    let (_, bulk) = call(
        &app,
        Method::POST,
        "/business/proxypool/bulk",
        Some(&token),
        Some(
            json!({"text": "http://127.0.0.1:7890\nsocks5://127.0.0.1:1080\n# comment\nbadline\n"}),
        ),
    )
    .await;
    assert_eq!(bulk["data"]["added"], 2, "{bulk}");
    let (_, sub) = call(
        &app,
        Method::POST,
        "/business/proxypool/subscription/fetch",
        Some(&token),
        Some(json!({"url": format!("{mock}/sub")})),
    )
    .await;
    assert_eq!(sub["data"]["added"], 2, "{sub}");
    let (_, plist) = call(
        &app,
        Method::GET,
        "/business/proxypool/list",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(plist["data"].as_array().unwrap().len(), 5);
    let (_, chk) = call(
        &app,
        Method::POST,
        "/business/proxypool/check",
        Some(&token),
        Some(json!({"proxyId": dead_id})),
    )
    .await;
    assert_eq!(chk["data"][0]["status"], "failed", "{chk}");
    let (_, local) = call(
        &app,
        Method::POST,
        "/business/proxypool/detect-local",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert!(local["data"].is_array());
    let (_, mh) = call(
        &app,
        Method::GET,
        "/business/proxypool/mihomo/status",
        Some(&token),
        None,
    )
    .await;
    assert!(mh["data"]["installed"].is_boolean());
    let (_, mcfg) = call(
        &app,
        Method::GET,
        "/business/proxypool/mihomo/config",
        Some(&token),
        None,
    )
    .await;
    assert!(mcfg["data"]["yaml"].as_str().unwrap().contains("proxies:"));
    assert!(mcfg["data"]["yaml"].as_str().unwrap().contains("ruoyi-1"));

    // 代理池全部停用 → 原生 HTTP 工具失败关闭（fail-closed）
    state
        .db
        .execute("UPDATE biz_proxy SET enabled = 0", &[])
        .unwrap();
    let (_, blocked) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({"taskId": 1, "method": "GET", "url": format!("{mock}/ping")})),
    )
    .await;
    assert_eq!(blocked["code"], 500, "{blocked}");
    assert!(
        blocked["msg"].as_str().unwrap().contains("egress_blocked"),
        "{blocked}"
    );
    state.db.execute("DELETE FROM biz_proxy", &[]).unwrap();

    // ---------- MITM 记录代理：HTTPS 中间人解密 + HTTP 代理 + 流量落库 ----------
    let (_, started) = call(
        &app,
        Method::POST,
        "/business/proxypool/mitm/start",
        Some(&token),
        Some(json!({"port": 0})),
    )
    .await;
    assert_eq!(started["code"], 200, "{started}");
    let proxy_url = started["data"]["proxyUrl"].as_str().unwrap().to_string();
    let (st, ca_bytes, _ct) =
        call_bytes(&app, Method::GET, "/business/tls/ca.pem", Some(&token)).await;
    assert_eq!(st, StatusCode::OK);
    let ca_pem = String::from_utf8(ca_bytes).unwrap();
    assert!(ca_pem.contains("BEGIN CERTIFICATE"));

    // HTTPS 请求经 MITM 代理（客户端信任 ruoyi MITM CA）
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    let resp = client
        .get(format!("{https_target}/profile"))
        .send()
        .await
        .expect("HTTPS through MITM proxy");
    assert_eq!(resp.status().as_u16(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("mitm-ok"), "MITM response body={body}");

    // 普通 HTTP 经正向代理
    let http_client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .build()
        .unwrap();
    let resp2 = http_client
        .get(format!("{mock}/ping"))
        .send()
        .await
        .expect("HTTP through proxy");
    assert_eq!(resp2.status().as_u16(), 200);
    assert!(resp2.text().await.unwrap().contains("pong"));

    let (_, tl) = call(
        &app,
        Method::GET,
        "/business/traffic/list?taskId=1&limit=100",
        Some(&token),
        None,
    )
    .await;
    let rows = tl["data"].as_array().unwrap();
    assert!(
        rows.iter().any(|r| r["source"] == "mitm_https"
            && r["url"].as_str().unwrap().contains("/profile")
            && r["respBody"].as_str().unwrap().contains("mitm-ok")),
        "expected mitm_https traffic record: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|r| r["source"] == "mitm_http" && r["url"].as_str().unwrap().contains("/ping"))
    );
    let (_, ms) = call(
        &app,
        Method::GET,
        "/business/proxypool/mitm/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ms["data"]["running"], true);
    assert!(ms["data"]["leafCacheSize"].as_i64().unwrap() >= 1);
    let (_, stopped) = call(
        &app,
        Method::POST,
        "/business/proxypool/mitm/stop",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(stopped["code"], 200);
    let (_, ms2) = call(
        &app,
        Method::GET,
        "/business/proxypool/mitm/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ms2["data"]["running"], false);

    // ---------- SSH 跳板出口 + 任务出口回执 ----------
    let mock_port: u16 = mock.rsplit(':').next().unwrap().parse().unwrap();
    let (_, ssh) = call(&app, Method::POST, "/business/egress/ssh", Some(&token), Some(json!({
        "name": "jump-1", "host": "127.0.0.1", "port": mock_port, "username": "ops", "password": "secret-pass"
    }))).await;
    assert_eq!(ssh["code"], 200, "{ssh}");
    let eid = ssh["data"]["egressId"].as_i64().unwrap();
    let (_, el) = call(
        &app,
        Method::GET,
        "/business/egress/ssh",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(el["data"][0]["secret"], "********");
    let (_, et) = call(
        &app,
        Method::POST,
        &format!("/business/egress/ssh/{eid}/test"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(et["data"]["reachable"], true, "{et}");
    let (_, eu) = call(
        &app,
        Method::POST,
        &format!("/business/egress/ssh/{eid}/use"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(eu["code"], 200);
    let (_, el2) = call(
        &app,
        Method::GET,
        "/business/egress/ssh",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(el2["data"][0]["active"], true);

    let (_, rec) = call(
        &app,
        Method::GET,
        "/business/task/1/egress",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rec["code"], 200, "{rec}");
    assert_eq!(rec["data"]["sshEgress"]["name"], "jump-1");
    assert!(
        rec["data"]["capture"].as_str().unwrap().contains("mitm")
            || rec["data"]["capture"] == "native_http"
    );
    let frozen_at = rec["data"]["frozenAt"].as_str().unwrap().to_string();
    // 再次查询返回同一份冻结回执
    call(
        &app,
        Method::POST,
        &format!("/business/egress/ssh/{eid}/stop"),
        Some(&token),
        None,
    )
    .await;
    let (_, rec2) = call(
        &app,
        Method::GET,
        "/business/task/1/egress",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rec2["data"]["frozenAt"], frozen_at);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn listener_c2_payload_oast() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // ---------- 回连 listener ----------
    let (_, ls) = call(
        &app,
        Method::POST,
        "/business/listener/start",
        Some(&token),
        Some(json!({"name": "l1", "port": 0})),
    )
    .await;
    assert_eq!(ls["code"], 200, "{ls}");
    let lport = ls["data"]["port"].as_u64().unwrap() as u16;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", lport))
        .await
        .unwrap();
    stream.write_all(b"implant=hello-listener\n").await.unwrap();
    let mut buf = [0u8; 128];
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf)).await;
    let mut sessions = Vec::new();
    for _ in 0..30 {
        let (_, s) = call(
            &app,
            Method::GET,
            "/business/listener/l1/sessions",
            Some(&token),
            None,
        )
        .await;
        sessions = s["data"].as_array().cloned().unwrap_or_default();
        if !sessions.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(!sessions.is_empty(), "listener session should be recorded");
    assert!(
        sessions[0]["preview"]
            .as_str()
            .unwrap()
            .contains("hello-listener")
    );
    let (_, ll) = call(
        &app,
        Method::GET,
        "/business/listener/list",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ll["data"].as_array().unwrap().len(), 1);
    let (_, lstop) = call(
        &app,
        Method::POST,
        "/business/listener/l1/stop",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(lstop["code"], 200);

    // ---------- 原生 C2：注册审批 → 任务审批 → 轮询下发 → 结果回传 ----------
    let (_, c2) = call(
        &app,
        Method::POST,
        "/business/c2n/listeners",
        Some(&token),
        Some(json!({"name": "c2-test"})),
    )
    .await;
    assert_eq!(c2["code"], 200, "{c2}");
    let beacon_token = c2["data"]["token"].as_str().unwrap().to_string();
    let c2_lid = c2["data"]["listenerId"].as_i64().unwrap();
    let beacon_path = format!("/c2/beacon/{beacon_token}");

    // 未审批前：注册为 pending，poll 无任务
    let (_, reg) = call(
        &app,
        Method::POST,
        &beacon_path,
        None,
        Some(json!({"action": "register", "implantId": "imp-1"})),
    )
    .await;
    assert_eq!(reg["data"]["status"], "pending", "{reg}");
    let sid = reg["data"]["sessionId"].as_i64().unwrap();
    let (_, poll0) = call(
        &app,
        Method::POST,
        &beacon_path,
        None,
        Some(json!({"action": "poll", "implantId": "imp-1"})),
    )
    .await;
    assert_eq!(poll0["data"]["status"], "pending");
    assert!(poll0["data"]["taskId"].is_null());

    // 运营者批准植入体会话
    let (_, appr) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/sessions/{sid}/decide"),
        Some(&token),
        Some(json!({"status": "approved"})),
    )
    .await;
    assert_eq!(appr["code"], 200, "{appr}");
    // 创建任务（待审批）→ 批准前 poll 不下发
    let (_, tadd) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/sessions/{sid}/tasks"),
        Some(&token),
        Some(json!({"command": "id"})),
    )
    .await;
    assert_eq!(tadd["code"], 200, "{tadd}");
    let tid = tadd["data"]["taskId"].as_i64().unwrap();
    let (_, poll1) = call(
        &app,
        Method::POST,
        &beacon_path,
        None,
        Some(json!({"action": "poll", "implantId": "imp-1"})),
    )
    .await;
    assert!(
        poll1["data"]["taskId"].is_null(),
        "pending task must not be delivered: {poll1}"
    );
    let (_, tappr) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/tasks/{tid}/action"),
        Some(&token),
        Some(json!({"action": "approve"})),
    )
    .await;
    assert_eq!(tappr["code"], 200, "{tappr}");
    let (_, poll2) = call(
        &app,
        Method::POST,
        &beacon_path,
        None,
        Some(json!({"action": "poll", "implantId": "imp-1"})),
    )
    .await;
    assert_eq!(poll2["data"]["taskId"], tid, "{poll2}");
    assert_eq!(poll2["data"]["command"], "id");
    // 回传结果
    let (_, res) = call(&app, Method::POST, &beacon_path, None, Some(json!({"action": "result", "implantId": "imp-1", "taskId": tid, "output": "uid=0(root)"}))).await;
    assert_eq!(res["data"]["updated"], 1, "{res}");
    let (_, tasks) = call(
        &app,
        Method::GET,
        &format!("/business/c2n/sessions/{sid}/tasks"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(tasks["data"][0]["status"], "done");
    assert_eq!(tasks["data"][0]["output"], "uid=0(root)");
    let (_, events) = call(
        &app,
        Method::GET,
        "/business/c2n/events",
        Some(&token),
        None,
    )
    .await;
    assert!(events["data"]["tasks"].as_array().unwrap().len() >= 1);
    // 拒绝会话后注册返回 403
    let (_, reg2) = call(
        &app,
        Method::POST,
        &beacon_path,
        None,
        Some(json!({"action": "register", "implantId": "imp-2"})),
    )
    .await;
    let sid2 = reg2["data"]["sessionId"].as_i64().unwrap();
    call(
        &app,
        Method::POST,
        &format!("/business/c2n/sessions/{sid2}/decide"),
        Some(&token),
        Some(json!({"status": "rejected"})),
    )
    .await;
    let (_, rej) = call(
        &app,
        Method::POST,
        &beacon_path,
        None,
        Some(json!({"action": "register", "implantId": "imp-2"})),
    )
    .await;
    assert_eq!(rej["code"], 403, "{rej}");
    let (_, lstop2) = call(
        &app,
        Method::POST,
        &format!("/business/c2n/listeners/{c2_lid}/status"),
        Some(&token),
        Some(json!({"status": "stopped"})),
    )
    .await;
    assert_eq!(lstop2["code"], 200);
    let (_, stopped_beacon) = call(
        &app,
        Method::POST,
        &beacon_path,
        None,
        Some(json!({"action": "poll", "implantId": "imp-1"})),
    )
    .await;
    assert_eq!(stopped_beacon["code"], 403);

    // ---------- Payload Lab ----------
    let (_, tpls) = call(
        &app,
        Method::GET,
        "/business/payload-lab/templates",
        Some(&token),
        None,
    )
    .await;
    // 12 个内置模板：7 个 webshell/loader 模板 + ruoyi 5 个回连探测模板
    assert_eq!(tpls["data"].as_array().unwrap().len(), 12);
    for want in [
        "php-eval",
        "php-assert",
        "jsp-runtime",
        "aspx-process",
        "py-exec",
        "ps1-iex",
        "sh-exec",
        "http_beacon_bash",
        "oast_ping",
    ] {
        assert!(
            tpls["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == want),
            "缺少模板 {want}"
        );
    }
    let (_, built) = call(
        &app,
        Method::POST,
        "/business/payload-lab/build",
        Some(&token),
        Some(json!({"template": "oast_ping", "token": "tok123", "implant": "imp-1"})),
    )
    .await;
    assert_eq!(built["code"], 200, "{built}");
    assert!(
        built["data"]["content"]
            .as_str()
            .unwrap()
            .contains("/oast/tok123")
    );
    assert_eq!(built["data"]["scan"]["risk"], "low");
    let bid = built["data"]["buildId"].as_i64().unwrap();
    let (st, dl, ct) = call_bytes(
        &app,
        Method::GET,
        &format!("/business/payload-lab/builds/{bid}/download"),
        Some(&token),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("text/plain"));
    assert!(String::from_utf8_lossy(&dl).contains("oast/tok123"));
    let (_, scan) = call(
        &app,
        Method::POST,
        "/business/payload-lab/scan",
        Some(&token),
        Some(json!({"content": "password=123456\nrm -rf /"})),
    )
    .await;
    assert_eq!(scan["data"]["risk"], "high");
    assert!(scan["data"]["findings"].as_array().unwrap().len() >= 1);

    // ---------- OAST 带外回连 ----------
    let (_, oast) = call(
        &app,
        Method::POST,
        "/business/oast/generate",
        Some(&token),
        Some(json!({"taskId": 1})),
    )
    .await;
    assert_eq!(oast["code"], 200, "{oast}");
    let otoken = oast["data"]["token"].as_str().unwrap().to_string();
    let (_, h1) = call(
        &app,
        Method::GET,
        &format!("/oast/{otoken}?a=1"),
        None,
        None,
    )
    .await;
    assert_eq!(h1["ok"], true, "{h1}");
    let (_, h2) = call(
        &app,
        Method::POST,
        &format!("/oast/{otoken}"),
        None,
        Some(json!({"ping": true})),
    )
    .await;
    assert_eq!(h2["ok"], true);
    let (_, h3) = call(
        &app,
        Method::GET,
        &format!("/oast/{otoken}/sub/path"),
        None,
        None,
    )
    .await;
    assert_eq!(h3["ok"], true);
    let (_, hits) = call(
        &app,
        Method::GET,
        &format!("/business/oast/hits?token={otoken}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(hits["data"].as_array().unwrap().len(), 3, "{hits}");
    let (_, olist) = call(
        &app,
        Method::GET,
        "/business/oast/list?taskId=1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(olist["data"][0]["hits"], 3);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tls_hostenv_update_i18n_telemetry_intel() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let (mock, trace_count) = spawn_mock().await;

    // ---------- TLS：自签 / 导入 / ACME 订单 / CA / 设置 ----------
    let (_, ss) = call(
        &app,
        Method::POST,
        "/business/tls/selfsigned",
        Some(&token),
        Some(json!({"domain": "example.test"})),
    )
    .await;
    assert_eq!(ss["code"], 200, "{ss}");
    let cert_pem = ss["data"]["certPem"].as_str().unwrap().to_string();
    let key_pem = ss["data"]["keyPem"].as_str().unwrap().to_string();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(!ss["data"]["notAfter"].as_str().unwrap().is_empty());
    let (_, imp) = call(&app, Method::POST, "/business/tls/import", Some(&token), Some(json!({"name": "imported", "domain": "example.test", "certPem": cert_pem, "keyPem": key_pem}))).await;
    assert_eq!(imp["code"], 200, "{imp}");
    let (_, acme) = call(
        &app,
        Method::POST,
        "/business/tls/acme",
        Some(&token),
        Some(json!({"domain": "acme.example.test"})),
    )
    .await;
    assert_eq!(acme["code"], 200, "{acme}");
    assert_eq!(
        acme["data"]["dnsRecord"],
        "_acme-challenge.acme.example.test"
    );
    assert_eq!(acme["data"]["status"], "pending_validation");
    let order_id = acme["data"]["orderId"].as_i64().unwrap();
    let (_, done) = call(
        &app,
        Method::POST,
        &format!("/business/tls/acme/{order_id}/complete"),
        Some(&token),
        Some(json!({"certPem": cert_pem, "keyPem": key_pem})),
    )
    .await;
    assert_eq!(done["code"], 200, "{done}");
    let (_, certs) = call(&app, Method::GET, "/business/tls/certs", Some(&token), None).await;
    assert_eq!(certs["data"].as_array().unwrap().len(), 3);
    let (st, ca, _) = call_bytes(&app, Method::GET, "/business/tls/ca.pem", Some(&token)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8_lossy(&ca).contains("BEGIN CERTIFICATE"));
    let (_, stt) = call(
        &app,
        Method::GET,
        "/business/tls/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(stt["data"]["certificates"], 3);
    let (_, setp) = call(
        &app,
        Method::PUT,
        "/business/tls/settings",
        Some(&token),
        Some(json!({"enabled": true, "domain": "example.test"})),
    )
    .await;
    assert_eq!(setp["code"], 200);
    let (_, setg) = call(
        &app,
        Method::GET,
        "/business/tls/settings",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(setg["data"]["domain"], "example.test");

    // ---------- 宿主环境安装作业 / 修复 / hostd ----------
    let (_, job1) = call(
        &app,
        Method::POST,
        "/business/hostenv/install",
        Some(&token),
        Some(json!({"tool": "git"})),
    )
    .await;
    assert_eq!(job1["code"], 200, "{job1}");
    let jid = job1["data"]["jobId"].as_i64().unwrap();
    let mut j1 = Value::Null;
    for _ in 0..80 {
        let (_, j) = call(
            &app,
            Method::GET,
            &format!("/business/hostenv/jobs/{jid}"),
            Some(&token),
            None,
        )
        .await;
        j1 = j["data"].clone();
        if j1["status"] == "done" || j1["status"] == "failed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        j1["status"], "done",
        "git should be detected as installed: {j1}"
    );
    assert!(j1["log"].as_str().unwrap().contains("git"));
    let (_, job2) = call(
        &app,
        Method::POST,
        "/business/hostenv/install",
        Some(&token),
        Some(json!({"tool": "no-such-tool-xyz"})),
    )
    .await;
    let jid2 = job2["data"]["jobId"].as_i64().unwrap();
    let mut j2 = Value::Null;
    for _ in 0..80 {
        let (_, j) = call(
            &app,
            Method::GET,
            &format!("/business/hostenv/jobs/{jid2}"),
            Some(&token),
            None,
        )
        .await;
        j2 = j["data"].clone();
        if j2["status"] == "failed" || j2["status"] == "done" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(j2["status"], "failed", "{j2}");
    let (_, fixg) = call(
        &app,
        Method::GET,
        "/business/hostenv/fix",
        Some(&token),
        None,
    )
    .await;
    assert!(fixg["data"]["missing"].is_array());
    let (_, fixc) = call(
        &app,
        Method::POST,
        "/business/hostenv/fix",
        Some(&token),
        Some(json!({"tools": ["no-such-tool-abc"]})),
    )
    .await;
    assert_eq!(fixc["code"], 200, "{fixc}");
    let (_, hd) = call(
        &app,
        Method::GET,
        "/business/hostd/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(hd["data"]["mode"], "embedded");
    assert!(hd["data"]["jobs"]["total"].as_i64().unwrap() >= 3);
    let mock_port: u16 = mock.rsplit(':').next().unwrap().parse().unwrap();
    let (_, pc) = call(
        &app,
        Method::POST,
        "/business/hostenv/proxy-check",
        Some(&token),
        Some(json!({"proxyUrl": format!("http://127.0.0.1:{mock_port}")})),
    )
    .await;
    assert_eq!(pc["data"]["ok"], true);

    // 宿主环境：部署模式 / 装机代理 / 安装源 / 批量安装
    let (_, cat) = call(
        &app,
        Method::GET,
        "/business/hostenv/catalog?refresh=1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cat["data"]["deployMode"], "host");
    assert!(cat["data"]["installer"]["sources"].is_object(), "{cat}");
    assert!(cat["data"]["installer"].get("available").is_some());
    let (_, bad_src) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.install.apt": "evil"}})),
    )
    .await;
    assert_ne!(bad_src["code"], 200, "{bad_src}");
    let (_, good_src) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {
            "biz.install.apt": "tuna",
            "biz.install.pypi": "tencent",
            "biz.install.proxy": "http://127.0.0.1:7890"
        }})),
    )
    .await;
    assert_eq!(good_src["code"], 200, "{good_src}");
    let (_, full) = call(
        &app,
        Method::GET,
        "/business/settings/full",
        Some(&token),
        None,
    )
    .await;
    let items = full["data"]["items"].as_array().unwrap();
    let getv = |k: &str| {
        items
            .iter()
            .find(|i| i["key"] == k)
            .map(|i| i["value"].as_str().unwrap_or("").to_string())
            .unwrap_or_default()
    };
    assert_eq!(getv("biz.install.apt"), "tuna");
    assert_eq!(getv("biz.install.pypi"), "tencent");
    let (_, cat2) = call(
        &app,
        Method::GET,
        "/business/hostenv/catalog?refresh=1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cat2["data"]["installer"]["proxy"], "http://127.0.0.1:7890");
    let (_, batch) = call(
        &app,
        Method::POST,
        "/business/hostenv/install-batch",
        Some(&token),
        Some(json!({"tools": ["git", "bad name!"]})),
    )
    .await;
    assert_eq!(batch["code"], 200, "{batch}");
    assert_eq!(batch["data"]["started"].as_array().unwrap().len(), 1);
    assert_eq!(batch["data"]["skipped"].as_array().unwrap().len(), 1);

    // ---------- 自更新 ----------
    let (_, chk) = call(
        &app,
        Method::GET,
        &format!("/business/update/check?url={mock}/release"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(chk["code"], 200, "{chk}");
    assert_eq!(chk["data"]["latestVersion"], "9.9.9");
    assert_eq!(chk["data"]["updateAvailable"], true);
    let (_, ap) = call(
        &app,
        Method::POST,
        "/business/update/apply",
        Some(&token),
        Some(json!({"url": format!("{mock}/bin"), "version": "9.9.9"})),
    )
    .await;
    assert_eq!(ap["code"], 200, "{ap}");
    assert_eq!(ap["data"]["status"], "downloaded");
    assert_eq!(ap["data"]["bytes"], 25);
    let (_, rb) = call(
        &app,
        Method::POST,
        "/business/update/rollback",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(rb["code"], 200);
    assert_eq!(rb["data"]["rolledBack"], false);
    let (_, pt) = call(
        &app,
        Method::POST,
        "/business/update/proxy-test",
        Some(&token),
        Some(json!({"proxyUrl": format!("http://127.0.0.1:{mock_port}")})),
    )
    .await;
    assert_eq!(pt["data"]["ok"], true);

    // ---------- i18n ----------
    let (_, locs) = call(&app, Method::GET, "/i18n/locales", None, None).await;
    assert_eq!(locs["data"]["locales"].as_array().unwrap().len(), 5);
    let (_, en) = call(&app, Method::GET, "/i18n/messages?lang=en-US", None, None).await;
    assert_eq!(en["data"]["messages"]["nav.dashboard"], "Dashboard");
    let (_, ja) = call(&app, Method::GET, "/i18n/messages?lang=ja-JP", None, None).await;
    assert_eq!(ja["data"]["messages"]["nav.dashboard"], "ダッシュボード");

    // ---------- 遥测指标 + OTLP 导出 ----------
    let (_, tm) = call(
        &app,
        Method::GET,
        "/business/telemetry/metrics",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(tm["code"], 200, "{tm}");
    assert!(tm["data"]["requestsTotal"].as_u64().unwrap() > 0);
    assert!(tm["data"]["byPath"].as_object().unwrap().len() > 0);
    assert_eq!(tm["data"]["otel"]["enabled"], false);

    let db2 = Db::connect(&test_dsn()).unwrap();
    let cfg2 = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data2"),
        captcha_enabled: false,
        allow_mock_execution: true,
        otel_endpoint: format!("{mock}/otlp"),
        ..Default::default()
    };
    let app2 = build_router(AppState::new(db2, cfg2));
    let (_, h) = call(&app2, Method::GET, "/health", None, None).await;
    assert_eq!(h["code"], 200);
    let mut exported = 0usize;
    let http = reqwest::Client::new();
    for _ in 0..40 {
        let c: Value = http
            .get(format!("{mock}/traces/count"))
            .send()
            .await
            .expect("poll trace count")
            .json()
            .await
            .unwrap();
        exported = c["count"].as_u64().unwrap_or(0) as usize;
        if exported > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        exported >= 1,
        "expected OTLP trace export, count={exported} ({trace_count:?})"
    );

    // ---------- 漏洞情报外网同步（KEV / NVD 格式） ----------
    let (_, kev) = call(
        &app,
        Method::POST,
        "/business/vulnintel/sync",
        Some(&token),
        Some(json!({"url": format!("{mock}/kev")})),
    )
    .await;
    assert_eq!(kev["code"], 200, "{kev}");
    assert_eq!(kev["data"]["upserted"], 1);
    let (_, kl) = call(
        &app,
        Method::GET,
        "/business/vulnintel/list?keyword=CVE-2024-9999",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(kl["data"][0]["source"], "CISA-KEV");
    assert_eq!(kl["data"][0]["pocAvailable"], true);
    let (_, nvd) = call(
        &app,
        Method::POST,
        "/business/vulnintel/sync",
        Some(&token),
        Some(json!({"source": "nvd", "url": format!("{mock}/nvd")})),
    )
    .await;
    assert_eq!(nvd["code"], 200, "{nvd}");
    let (_, nl) = call(
        &app,
        Method::GET,
        "/business/vulnintel/list?keyword=CVE-2024-8888",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(nl["data"][0]["source"], "NVD");
    assert_eq!(nl["data"][0]["severity"], "high");

    let _ = std::fs::remove_dir_all(&dir);
}
