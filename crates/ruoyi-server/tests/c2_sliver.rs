//! Sliver C2 集成桥、c2profile 流量画像、C2 出口配置与 TCP 回连接收器端到端测试。

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_harness::ToolExecutor;
use ruoyi_server::agent_tools::{AgentToolExecutor, domain_tool_specs};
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

fn test_state() -> (AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-c2sliver-test-{}",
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
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

async fn call_raw(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value, String) {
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
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let raw = String::from_utf8_lossy(&bytes).to_string();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({ "raw": raw }));
    (status, json, raw)
}

async fn login(app: &Router) -> String {
    let (_, v, _) = call_raw(
        app,
        Method::POST,
        "/login",
        None,
        Some(json!({"username": "admin", "password": "admin123"})),
    )
    .await;
    v["token"]
        .as_str()
        .or_else(|| v["data"]["token"].as_str())
        .expect("登录返回 token")
        .to_string()
}

fn tool_ok(r: &ruoyi_harness::Receipt) -> Value {
    assert_eq!(
        r.return_code, 0,
        "tool failed: stderr={} stdout={}",
        r.stderr, r.stdout
    );
    for line in r.stdout.lines() {
        let t = line.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return v;
            }
        }
    }
    serde_json::from_str(&r.stdout).unwrap_or_else(|_| json!({ "text": r.stdout }))
}

#[tokio::test]
async fn sliver_bridge_and_c2_config_http() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, _dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app).await;

    // 未授权访问拒绝
    let (_, unauth, _) = call_raw(&app, Method::GET, "/business/sliver/status", None, None).await;
    assert_ne!(unauth["code"], 200);

    // 状态 + 配方
    let (_, st, _) = call_raw(
        &app,
        Method::GET,
        "/business/sliver/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st["code"], 200, "{st}");
    assert_eq!(st["data"]["client"]["name"], "sliver-client");
    assert_eq!(st["data"]["server"]["name"], "sliver-server");
    assert_eq!(st["data"]["client"]["kind"], "github");
    assert!(st["data"]["client"]["available"].is_boolean());
    assert!(
        st["data"]["recipe"]
            .as_str()
            .unwrap_or("")
            .contains("c2profile import -f <name>.json -n <name>")
    );

    // 参数校验：缺 UA / 非法 nonce_mode / 非法 chrome_base_version
    for bad in [
        json!({"name": "p1", "paths": ["/a"], "files": ["a.js"], "extensions": [".js"]}),
        json!({"name": "p1", "user_agent": "UA/1.0", "paths": ["/a"], "files": ["a.js"], "extensions": [".js"], "nonce_mode": "header"}),
        json!({"name": "p1", "user_agent": "UA/1.0", "paths": ["/a"], "files": ["a.js"], "extensions": [".js"], "chrome_base_version": 1000}),
    ] {
        let (_, resp, _) = call_raw(
            &app,
            Method::POST,
            "/business/sliver/profile",
            Some(&token),
            Some(bad),
        )
        .await;
        assert_ne!(resp["code"], 200, "应拒绝非法画像: {resp}");
    }

    // 合法画像：HTTP 传 JSON 数组与映射，兼容 c2profile import
    let (_, ok, _) = call_raw(
        &app,
        Method::POST,
        "/business/sliver/profile",
        Some(&token),
        Some(json!({
            "name": "wp-assets",
            "user_agent": "Mozilla/5.0 Chrome/126.0.0.0",
            "paths": ["/static/js/app.js", "/assets/main.css"],
            "files": ["app.js", "style.css"],
            "extensions": [".js", ".css"],
            "headers": {"Referer": "https://example.com/"},
            "cookies": ["sid=1"],
            "url_parameters": {"v": "1"},
            "random_version_headers": true,
            "nonce_mode": "query",
            "http_domain": "c2.example.com",
            "os": "windows",
            "arch": "amd64"
        })),
    )
    .await;
    assert_eq!(ok["code"], 200, "{ok}");
    assert_eq!(ok["data"]["name"], "wp-assets");
    assert_eq!(
        ok["data"]["profile"]["implant_config"]["user_agent"],
        "Mozilla/5.0 Chrome/126.0.0.0"
    );
    assert_eq!(
        ok["data"]["profile"]["implant_config"]["headers"][0]["probability"],
        100
    );
    assert_eq!(
        ok["data"]["profile"]["server_config"]["random_version_headers"],
        true
    );
    assert_eq!(
        ok["data"]["commands"][0],
        "c2profile import -f wp-assets.json -n wp-assets"
    );
    assert_eq!(
        ok["data"]["commands"][2],
        "generate --http c2.example.com --os windows --arch amd64 --c2profile wp-assets"
    );
    let parsed_json: Value = serde_json::from_str(ok["data"]["json"].as_str().unwrap_or(""))
        .expect("json 字段可反序列化");
    assert_eq!(
        parsed_json["implant_config"]["paths"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // C2 出口配置：密码脱敏、省略不变、空串清空、非法 mode 拒绝
    let (_, cfg0, _) = call_raw(&app, Method::GET, "/business/c2/config", Some(&token), None).await;
    assert_eq!(cfg0["code"], 200);
    assert_eq!(cfg0["data"]["mode"], "direct");
    assert_eq!(cfg0["data"]["has_pass"], false);

    let (_, cfg1, _) = call_raw(
        &app,
        Method::PUT,
        "/business/c2/config",
        Some(&token),
        Some(json!({"mode": "manual", "host": "1.2.3.4"})),
    )
    .await;
    assert_eq!(cfg1["code"], 200, "{cfg1}");
    assert_eq!(cfg1["data"]["host"], "1.2.3.4");
    assert_eq!(cfg1["data"]["mode"], "manual");

    let (_, cfg2, raw2) = call_raw(
        &app,
        Method::PUT,
        "/business/c2/config",
        Some(&token),
        Some(json!({"mode": "ssh", "ssh": "root@5.6.7.8:22", "password": "super-secret-c2-pass"})),
    )
    .await;
    assert_eq!(cfg2["code"], 200, "{cfg2}");
    assert_eq!(cfg2["data"]["has_pass"], true);
    assert!(
        cfg2["data"].get("password").is_none(),
        "不得返回 password 字段: {cfg2}"
    );
    assert!(
        !raw2.contains("super-secret-c2-pass"),
        "原始响应不得泄露密码明文"
    );

    // 省略 password = 不变
    let (_, cfg3, _) = call_raw(
        &app,
        Method::PUT,
        "/business/c2/config",
        Some(&token),
        Some(json!({"ssh": "ops@9.9.9.9"})),
    )
    .await;
    assert_eq!(cfg3["data"]["has_pass"], true);
    assert_eq!(cfg3["data"]["ssh"], "ops@9.9.9.9");

    // 空串 password = 清空
    let (_, cfg4, _) = call_raw(
        &app,
        Method::PUT,
        "/business/c2/config",
        Some(&token),
        Some(json!({"password": ""})),
    )
    .await;
    assert_eq!(cfg4["data"]["has_pass"], false);

    let (_, bad_cfg, _) = call_raw(
        &app,
        Method::PUT,
        "/business/c2/config",
        Some(&token),
        Some(json!({"mode": "carrier-pigeon"})),
    )
    .await;
    assert_ne!(bad_cfg["code"], 200);

    // 出口配置影响后续 listener_start 的 direct/manual 解析（这里恢复 manual 并检查 manual 回连地址）
    call_raw(
        &app,
        Method::PUT,
        "/business/c2/config",
        Some(&token),
        Some(json!({"mode": "manual", "host": "203.0.113.10"})),
    )
    .await;
    let (_, ls, _) = call_raw(
        &app,
        Method::POST,
        "/business/listener/start",
        Some(&token),
        Some(json!({"name": "relay-check", "port": 0})),
    )
    .await;
    assert_eq!(ls["code"], 200, "{ls}");
    assert_eq!(ls["data"]["connect_back"]["mode"], "manual");
    assert_eq!(ls["data"]["connect_back"]["lhost"], "203.0.113.10");
    assert_eq!(
        ls["data"]["connect_back"]["lport"].as_u64(),
        ls["data"]["port"].as_u64()
    );
    let _ = call_raw(
        &app,
        Method::POST,
        "/business/listener/relay-check/stop",
        Some(&token),
        Some(json!({})),
    )
    .await;
}

#[tokio::test]
async fn callback_listener_capture_and_agent_tools() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app).await;

    // 非法名称与低端口拒绝
    let (_, bad_name, _) = call_raw(
        &app,
        Method::POST,
        "/business/listener/start",
        Some(&token),
        Some(json!({"name": "bad name;rm", "port": 0})),
    )
    .await;
    assert_ne!(bad_name["code"], 200);
    let (_, low_port, _) = call_raw(
        &app,
        Method::POST,
        "/business/listener/start",
        Some(&token),
        Some(json!({"name": "low-port-test", "port": 80})),
    )
    .await;
    assert_ne!(low_port["code"], 200);

    // 启动 0.0.0.0 监听器
    let (_, ls, _) = call_raw(
        &app,
        Method::POST,
        "/business/listener/start",
        Some(&token),
        Some(json!({"name": "sliver-relay", "port": 0, "mode": "direct"})),
    )
    .await;
    assert_eq!(ls["code"], 200, "{ls}");
    let port = ls["data"]["port"].as_u64().unwrap() as u16;
    assert!(port >= 1024);
    assert!(
        ls["data"]["bindAddr"]
            .as_str()
            .unwrap_or("")
            .starts_with("0.0.0.0:")
    );

    // 重复名称拒绝
    let (_, dup, _) = call_raw(
        &app,
        Method::POST,
        "/business/listener/start",
        Some(&token),
        Some(json!({"name": "sliver-relay", "port": 0})),
    )
    .await;
    assert_ne!(dup["code"], 200);

    // 连接 1：保持打开并发送 >64KB 数据，验证会话在线与 64KB 捕获上限
    let payload_marker = b"SLIVER-C2-CALLBACK-MARKER:";
    let mut payload = payload_marker.to_vec();
    payload.resize(payload.len() + 70 * 1024, b'A');
    let mut s1 = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s1.write_all(&payload).await.unwrap();

    let mut found_open = false;
    for _ in 0..40 {
        let (_, sess, _) = call_raw(
            &app,
            Method::GET,
            "/business/listener/sliver-relay/sessions",
            Some(&token),
            None,
        )
        .await;
        let arr = sess["data"].as_array().cloned().unwrap_or_default();
        if let Some(first) = arr.first() {
            if first["bytes_in"].as_u64().unwrap_or(0) >= payload.len() as u64 {
                assert_eq!(first["open"], true, "连接未关闭时应为在线状态: {first}");
                assert!(
                    first["preview"]
                        .as_str()
                        .unwrap_or("")
                        .contains("SLIVER-C2-CALLBACK-MARKER")
                );
                assert!(
                    first["preview"].as_str().unwrap().len() <= 65536 + 8,
                    "预览不得超过 64KB 捕获上限: len={}",
                    first["preview"].as_str().unwrap().len()
                );
                found_open = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(found_open, "监听器应捕获完整字节数并在线保持连接");

    // 监听器摘要含结构化 connect_back
    let (_, ll, _) = call_raw(
        &app,
        Method::GET,
        "/business/listener/list",
        Some(&token),
        None,
    )
    .await;
    let list_arr = ll["data"].as_array().unwrap();
    assert_eq!(list_arr.len(), 1);
    assert_eq!(list_arr[0]["name"], "sliver-relay");
    assert_eq!(list_arr[0]["sessions"], 1);
    assert!(list_arr[0]["connectBack"]["lhost"].is_string());

    // 关闭客户端 socket -> 会话转为离线但数据保留
    s1.shutdown().await.ok();
    drop(s1);
    // 客户端关闭后再等 50ms 检测 EOF 也能工作（不阻塞读取循环）
    let mut s2 = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s2.write_all(b"second-conn").await.unwrap();
    drop(s2);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // 停止监听器：端口关闭、返回最终会话快照
    let (_, stop, _) = call_raw(
        &app,
        Method::POST,
        "/business/listener/sliver-relay/stop",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(stop["code"], 200, "{stop}");
    assert_eq!(stop["data"]["stopped"], "sliver-relay");
    let stop_sessions = stop["data"]["sessions"].as_array().expect("sessions array");
    assert_eq!(stop_sessions.len(), 2);
    assert!(stop_sessions.iter().all(|s| s["open"] == false));

    // 端口已释放，重连应失败
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
    );

    // 停止后仍可从数据库回读历史会话
    let (_, hist, _) = call_raw(
        &app,
        Method::GET,
        "/business/listener/sliver-relay/sessions",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(hist["code"], 200);
    assert!(
        hist["data"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    );

    // ---------------- Agent 工具与契约守卫（Contract-1） ----------------
    // sliver_* 属于 FORCED_READONLY_TOOLS：即使 Agent 配置了受限 enabled_tools 白名单也应在 Schema 与运行期允许。
    state
        .db
        .insert(
            "biz_agent",
            &[
                ("agent_key", json!("sliver-test-agent")),
                ("agent_name", json!("sliver-test-agent")),
                ("enabled_tools", json!("[\"http_request\"]")),
                ("enabled", json!(1)),
            ],
        )
        .expect("insert biz_agent");
    let restricted_specs = ruoyi_server::routes::p1::agent_tool_specs(&state, "sliver-test-agent");
    for t in ["sliver_status", "sliver_recipe", "sliver_profile"] {
        assert!(
            restricted_specs
                .iter()
                .any(|s| s.pointer("/function/name").and_then(|v| v.as_str()) == Some(t)),
            "受限白名单 Agent 仍应看到强制只读工具 {t}"
        );
    }
    let specs = ruoyi_server::routes::p1::agent_tool_specs(&state, "worker");
    let names: Vec<&str> = specs
        .iter()
        .filter_map(|s| s.pointer("/function/name").and_then(|v| v.as_str()))
        .collect();
    for t in ["sliver_status", "sliver_recipe", "sliver_profile"] {
        assert!(names.contains(&t), "agent_tool_specs 缺少强制只读工具 {t}");
        assert!(
            domain_tool_specs()
                .iter()
                .any(|s| s.pointer("/function/name").and_then(|v| v.as_str()) == Some(t)),
            "domain_tool_specs 缺少 {t}"
        );
    }

    let workdir = dir.join("work");
    std::fs::create_dir_all(&workdir).unwrap();
    let ex = AgentToolExecutor::new(state.clone(), 0, workdir, "sliver-tester".into(), 0, false)
        .with_agent_key("worker");

    let st_r = ex.execute("c1", "sliver_status", &json!({})).await;
    let st_v = tool_ok(&st_r);
    assert_eq!(st_v["client"]["name"], "sliver-client");
    assert!(st_v["recipe"].is_string());

    let rc_r = ex.execute("c2", "sliver_recipe", &json!({})).await;
    assert_eq!(rc_r.return_code, 0);
    assert!(rc_r.stdout.contains("Sliver C2 集成配方"));
    assert!(rc_r.stdout.contains("sliver-client"));

    let pf_r = ex
        .execute(
            "c3",
            "sliver_profile",
            &json!({
                "name": "agent-prof",
                "user_agent": "CustomAgent/2.0",
                "paths": "/static/a.js\n/static/b.css",
                "files": "a.js, b.css",
                "extensions": ".js,.css",
                "headers": "Referer: https://example.com\nX-Trace: 1",
                "url_parameters": "v=9",
                "http_domain": "agent.example.com"
            }),
        )
        .await;
    let pf_v = tool_ok(&pf_r);
    assert_eq!(pf_v["name"], "agent-prof");
    let pj: Value = serde_json::from_str(pf_v["json"].as_str().unwrap()).unwrap();
    assert_eq!(
        pj["implant_config"]["nonce_query_args"]
            .as_str()
            .unwrap()
            .len(),
        62
    );
    assert_eq!(pj["implant_config"]["headers"].as_array().unwrap().len(), 2);
    assert_eq!(
        pf_v["commands"][2],
        "generate --http agent.example.com --os linux --arch amd64 --c2profile agent-prof"
    );

    // Agent listener_start / listener_sessions / listener_stop 全链路
    let ls_r = ex
        .execute(
            "c4",
            "listener_start",
            &json!({"name": "agent-ls", "port": 0}),
        )
        .await;
    let ls_v = tool_ok(&ls_r);
    let agent_port = ls_v["port"].as_u64().unwrap() as u16;
    assert!(agent_port >= 1024);
    assert!(ls_v["connect_back"]["lhost"].is_string());

    let mut ac = tokio::net::TcpStream::connect(("127.0.0.1", agent_port))
        .await
        .unwrap();
    ac.write_all(b"from-agent-tool-test").await.unwrap();
    ac.flush().await.unwrap();
    // 让连接保持打开时也校验非空 JSON 返回，再关闭连接读取完整数据
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    drop(ac);

    let mut sess_v = Value::Null;
    for _ in 0..30 {
        let ss_r = ex
            .execute("c5", "listener_sessions", &json!({"name": "agent-ls"}))
            .await;
        sess_v = tool_ok(&ss_r);
        if sess_v["total"].as_i64().unwrap_or(0) >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(sess_v["total"].as_i64().unwrap_or(0) >= 1, "{sess_v}");

    let stop_r = ex
        .execute("c6", "listener_stop", &json!({"name": "agent-ls"}))
        .await;
    let stop_v = tool_ok(&stop_r);
    assert_eq!(stop_v["stopped"], true, "{stop_v}");

    // 校验 assistant 非交互工具时读取空闲连接的防护（read timeout 不导致任务退出，会话保持 open）
    let ls2 = ex
        .execute(
            "c7",
            "listener_start",
            &json!({"name": "idle-ls", "port": 0}),
        )
        .await;
    let ls2_v = tool_ok(&ls2);
    let idle_port = ls2_v["port"].as_u64().unwrap() as u16;
    let mut idle_conn = tokio::net::TcpStream::connect(("127.0.0.1", idle_port))
        .await
        .unwrap();
    // 读端挂 2s 超时，期间监听器不应主动断开空闲连接
    let mut tmp = [0u8; 16];
    let r = tokio::time::timeout(
        std::time::Duration::from_millis(1800),
        idle_conn.read(&mut tmp),
    )
    .await;
    assert!(
        r.is_err(),
        "监听器不应主动向空闲连接写入数据或提前关闭触发 EOF"
    );
    drop(idle_conn);
    let _ = ex
        .execute("c8", "listener_stop", &json!({"name": "idle-ls"}))
        .await;
}
