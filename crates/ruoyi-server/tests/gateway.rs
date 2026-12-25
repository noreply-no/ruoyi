//! 模型网关端到端测试：聚合渠道 CRUD/探测、网关密钥、/v1 三协议（Chat / Messages / Responses）、
//! 组合降级链、省 Token（工具输出压缩 + 提示词瘦身 + 本地应答）、用量看板与账本。

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_server::build_router;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_state() -> (AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("ruoyi-gw-test-{}", uuid::Uuid::new_v4().simple()));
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

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes, _) = call_raw(app, method, uri, token, body).await;
    let json: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, json)
}

async fn call_raw(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>, String) {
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

// ==================== Mock 上游 ====================

fn sse_chunks(content: &str, usage: bool) -> String {
    let mut out = String::new();
    let c1 = json!({"id":"mock-1","object":"chat.completion.chunk","created":1,"model":"mock","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]});
    out.push_str(&format!("data: {c1}\n\n"));
    let c2 = json!({"id":"mock-1","object":"chat.completion.chunk","created":1,"model":"mock","choices":[{"index":0,"delta":{"content":content},"finish_reason":null}]});
    out.push_str(&format!("data: {c2}\n\n"));
    let mut c3 = json!({"id":"mock-1","object":"chat.completion.chunk","created":1,"model":"mock","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]});
    if usage {
        c3["usage"] = json!({"prompt_tokens":11,"completion_tokens":7,"total_tokens":18});
    }
    out.push_str(&format!("data: {c3}\n\n"));
    out.push_str("data: [DONE]\n\n");
    out
}

fn last_tool_len(body: &Value) -> usize {
    body["messages"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .rev()
                .find(|m| m["role"].as_str() == Some("tool"))
                .and_then(|m| m["content"].as_str().map(|s| s.len()))
        })
        .unwrap_or(0)
}

async fn mock_chat(Json(body): Json<Value>) -> axum::response::Response {
    let model = body["model"].as_str().unwrap_or("").to_string();
    if model == "fail-model" {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error":{"message":"rate limit exceeded for fail-model","type":"rate_limit_error"}})),
        )
            .into_response();
    }
    let has_style = body["messages"]
        .as_array()
        .map(|arr| {
            arr.iter().any(|m| {
                m["role"].as_str() == Some("system")
                    && m["content"].as_str().unwrap_or("").contains("RUOYI_STYLE:")
            })
        })
        .unwrap_or(false);
    let content = format!(
        "pong toolLen={} sys={}",
        last_tool_len(&body),
        has_style as i64
    );
    if body["stream"].as_bool().unwrap_or(false) {
        let sse = sse_chunks(&content, true);
        return axum::response::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from(sse))
            .unwrap();
    }
    Json(json!({
        "id": "mock-1",
        "object": "chat.completion",
        "created": 1,
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    }))
    .into_response()
}

async fn mock_models() -> Json<Value> {
    Json(
        json!({"object":"list","data":[{"id":"good-model","name":"Good Model","context_length":128000},{"id":"fail-model","name":"Fail Model"}]}),
    )
}

async fn mock_anthropic_messages(Json(body): Json<Value>) -> axum::response::Response {
    let model = body["model"].as_str().unwrap_or("").to_string();
    if body["stream"].as_bool().unwrap_or(false) {
        let sse = format!(
            "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"msg_a\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"{model}\",\"content\":[],\"usage\":{{\"input_tokens\":5,\"output_tokens\":0}}}}}}\n\nevent: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\nevent: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"direct\"}}}}\n\nevent: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\nevent: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"end_turn\"}},\"usage\":{{\"output_tokens\":6}}}}\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
        );
        return axum::response::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(Body::from(sse))
            .unwrap();
    }
    Json(json!({
        "id": "msg_a", "type": "message", "role": "assistant", "model": model,
        "content": [{"type": "text", "text": "direct"}],
        "stop_reason": "end_turn", "stop_sequence": null,
        "usage": {"input_tokens": 5, "output_tokens": 6}
    }))
    .into_response()
}

async fn mock_responses(Json(body): Json<Value>) -> Json<Value> {
    let model = body["model"].as_str().unwrap_or("").to_string();
    Json(json!({
        "id": "resp_1", "object": "response", "model": model, "status": "completed",
        "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "resp-ok"}]}],
        "usage": {"input_tokens": 2, "output_tokens": 3, "total_tokens": 5}
    }))
}

async fn start_mock() -> String {
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_chat))
        .route("/v1/models", get(mock_models))
        .route("/v1/messages", post(mock_anthropic_messages))
        .route("/v1/responses", post(mock_responses))
        .with_state(Arc::new(()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/v1")
}

fn big_git_diff() -> String {
    let mut s = String::from(
        "diff --git a/src/main.rs b/src/main.rs\nindex 1111111..2222222 100644\n--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,5 +1,5 @@\n",
    );
    for i in 0..300 {
        s.push_str(&format!(
            "+let added_{i} = compute_value({i}, \"some long argument\");\n"
        ));
        s.push_str(&format!("-let removed_{i} = legacy_value({i});\n"));
        s.push_str(" context line that repeats in every hunk\n");
    }
    s
}

#[tokio::test]
async fn gateway_end_to_end() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, _dir) = test_state();
    let app = build_router(state.clone());
    let admin = login(&app, "admin", "admin123").await;
    // 本用例断言 LLM 通道 apiKey 脱敏：关闭默认明文备份模式以恢复掩码（仅内存态）
    state
        .settings
        .lock()
        .insert("biz.backup.plaintext".to_string(), "false".to_string());
    let mock_base = start_mock().await;

    // ---------- 1) 渠道保存 / 探测 / 发现 ----------
    let (s, v) = call(
        &app,
        Method::PUT,
        "/business/gateway/provider",
        Some(&admin),
        Some(json!({
            "id": "mock",
            "name": "Mock 上游",
            "category": "apikey",
            "baseUrl": mock_base,
            "format": "openai-chat",
            "apiKey": "sk-mock-1234",
            "enabled": true,
            "models": [{"id": "good-model", "name": "Good"}, {"id": "fail-model", "name": "Fail"}]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["hasKey"], true);
    assert_eq!(v["data"]["ready"], true);
    assert_eq!(v["data"]["apiKeyHint"], "…1234");

    let (_, v) = call(
        &app,
        Method::POST,
        "/business/gateway/provider/test",
        Some(&admin),
        Some(json!({"id": "mock"})),
    )
    .await;
    assert_eq!(v["data"]["ok"], true, "{v}");
    assert_eq!(v["data"]["modelsCount"], 2);

    let (_, v) = call(
        &app,
        Method::POST,
        "/business/gateway/provider/discover",
        Some(&admin),
        Some(json!({"id": "mock"})),
    )
    .await;
    assert_eq!(v["data"]["count"], 2, "{v}");
    let ids: Vec<&str> = v["data"]["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    assert!(ids.contains(&"good-model"));

    // anthropic 协议渠道（直通）
    let (_, v) = call(
        &app,
        Method::PUT,
        "/business/gateway/provider",
        Some(&admin),
        Some(json!({
            "id": "mock_anth",
            "name": "Mock Anthropic",
            "baseUrl": mock_base,
            "format": "anthropic-messages",
            "apiKey": "sk-ant-5678",
            "enabled": true,
            "models": [{"id": "claude-x"}]
        })),
    )
    .await;
    assert_eq!(v["data"]["ready"], true, "{v}");

    // responses 协议渠道
    let (_, v) = call(
        &app,
        Method::PUT,
        "/business/gateway/provider",
        Some(&admin),
        Some(json!({
            "id": "mock_resp",
            "name": "Mock Responses",
            "baseUrl": mock_base,
            "format": "openai-responses",
            "apiKey": "sk-resp-9999",
            "enabled": true,
            "models": [{"id": "gpt-x"}]
        })),
    )
    .await;
    assert_eq!(v["data"]["ready"], true, "{v}");

    // 密钥脱敏占位符回传保留原 Key；空串清除
    let (_, v) = call(
        &app,
        Method::PUT,
        "/business/gateway/provider",
        Some(&admin),
        Some(json!({"id": "mock", "apiKey": "******"})),
    )
    .await;
    assert_eq!(v["data"]["hasKey"], true);
    assert_eq!(v["data"]["apiKeyHint"], "…1234");

    // 渠道列表
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/providers?q=mock",
        Some(&admin),
        None,
    )
    .await;
    assert!(v["data"]["total"].as_i64().unwrap_or(0) >= 3, "{v}");
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/providers",
        Some(&admin),
        None,
    )
    .await;
    assert!(
        v["data"]["total"].as_i64().unwrap_or(0) >= 100,
        "registry should expose 122 providers"
    );

    // ---------- 2) 网关密钥 ----------
    let (_, v) = call(
        &app,
        Method::POST,
        "/business/gateway/key",
        Some(&admin),
        Some(json!({"name": "e2e"})),
    )
    .await;
    let gw_key = v["data"]["key"].as_str().expect("gateway key").to_string();
    assert!(gw_key.starts_with("rk-"), "{gw_key}");
    let key_id = v["data"]["keyId"].as_i64().unwrap_or(0);
    assert!(key_id > 0);
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/keys",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(v["data"]["rows"].as_array().unwrap().len(), 1);

    // 未带密钥 → 401
    let (s, _) = call(&app, Method::GET, "/v1/models", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // ---------- 3) /v1/models ----------
    let (s, v) = call(&app, Method::GET, "/v1/models", Some(&gw_key), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let model_ids: Vec<String> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["id"].as_str().map(String::from))
        .collect();
    assert!(
        model_ids.contains(&"mock/good-model".to_string()),
        "{model_ids:?}"
    );
    assert!(model_ids.contains(&"mock_anth/claude-x".to_string()));
    assert!(model_ids.contains(&"mock_resp/gpt-x".to_string()));

    // ---------- 4) /v1/chat/completions 非流式 ----------
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(&gw_key),
        Some(
            json!({"model": "mock/good-model", "messages": [{"role": "user", "content": "ping"}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or("")
            .contains("pong"),
        "{v}"
    );

    // ---------- 5) /v1/chat/completions 流式 ----------
    let (s, bytes, ct) = call_raw(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(&gw_key),
        Some(json!({"model": "mock/good-model", "stream": true, "messages": [{"role": "user", "content": "ping"}]})),
    )
    .await;
    let text = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(s, StatusCode::OK, "{text}");
    assert!(ct.contains("text/event-stream"), "{ct}");
    assert!(text.contains("pong"), "{text}");
    assert!(text.contains("[DONE]"), "{text}");

    // ---------- 6) 组合降级链 ----------
    let (_, v) = call(
        &app,
        Method::POST,
        "/business/gateway/combo",
        Some(&admin),
        Some(json!({"name": "c1", "members": ["mock/fail-model", "mock/good-model"], "strategy": "fallback", "stickyRounds": 3})),
    )
    .await;
    assert_eq!(v["code"], 200, "{v}");
    let (_, v) = call(&app, Method::GET, "/v1/models", Some(&gw_key), None).await;
    let has_combo = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["id"].as_str() == Some("combo:c1"));
    assert!(has_combo, "combo model should be listed");

    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(&gw_key),
        Some(json!({"model": "combo:c1", "messages": [{"role": "user", "content": "ping"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or("")
            .contains("pong"),
        "{v}"
    );

    // 流式组合降级（第一环 429，第二环出正文）
    let (s, bytes, _) = call_raw(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(&gw_key),
        Some(json!({"model": "combo:c1", "stream": true, "messages": [{"role": "user", "content": "ping"}]})),
    )
    .await;
    let text = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(s, StatusCode::OK, "{text}");
    assert!(text.contains("pong"), "{text}");

    // 单模型直接请求失败 → 429 透传为 upstream_error
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(&gw_key),
        Some(
            json!({"model": "mock/fail-model", "messages": [{"role": "user", "content": "ping"}]}),
        ),
    )
    .await;
    assert!(s.is_client_error() || s.is_server_error(), "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("rate limit"),
        "{v}"
    );

    // ---------- 7) 省 Token：工具输出压缩 ----------
    let diff = big_git_diff();
    let orig_len = diff.len();
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(&gw_key),
        Some(json!({
            "model": "mock/good-model",
            "messages": [
                {"role": "user", "content": "review this diff"},
                {"role": "tool", "tool_call_id": "call_1", "content": diff}
            ]
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let content = v["choices"][0]["message"]["content"].as_str().unwrap_or("");
    let sent_len: usize = content
        .split("toolLen=")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .and_then(|x| x.parse().ok())
        .unwrap_or(usize::MAX);
    assert!(
        sent_len < orig_len / 2,
        "tool output should shrink: {sent_len} vs {orig_len} ({content})"
    );

    // 账本记录压缩统计
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/requests?limit=5",
        Some(&admin),
        None,
    )
    .await;
    let rows = v["data"]["rows"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r["compressedBlocks"].as_i64().unwrap_or(0) > 0),
        "ledger should record compressed blocks: {v}"
    );

    // ---------- 8) 本地应答（quota） ----------
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(&gw_key),
        Some(json!({"model": "mock/good-model", "max_tokens": 1, "messages": [{"role": "user", "content": "check quota please"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["choices"][0]["message"]["content"], "Quota check passed.",
        "{v}"
    );
    assert_eq!(v["localAnswer"], "quota");
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/requests?limit=1",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(
        v["data"]["rows"][0]["localAnswer"].as_i64().unwrap_or(0),
        1,
        "{v}"
    );
    assert_eq!(v["data"]["rows"][0]["provider"], "local");

    // ---------- 9) Anthropic Messages（openai-chat 渠道转换） ----------
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/messages",
        Some(&gw_key),
        Some(json!({"model": "mock/good-model", "max_tokens": 64, "messages": [{"role": "user", "content": "ping"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["type"], "message");
    assert!(
        v["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("pong"),
        "{v}"
    );
    assert_eq!(v["usage"]["output_tokens"].as_i64().unwrap_or(0), 7);

    // Messages 流式（OpenAI SSE → Anthropic SSE 翻译）
    let (s, bytes, ct) = call_raw(
        &app,
        Method::POST,
        "/v1/messages",
        Some(&gw_key),
        Some(json!({"model": "mock/good-model", "max_tokens": 64, "stream": true, "messages": [{"role": "user", "content": "ping"}]})),
    )
    .await;
    let text = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(s, StatusCode::OK, "{text}");
    assert!(ct.contains("text/event-stream"), "{ct}");
    assert!(text.contains("event: message_start"), "{text}");
    assert!(text.contains("text_delta"), "{text}");
    assert!(text.contains("pong"), "{text}");
    assert!(text.contains("event: message_stop"), "{text}");

    // Messages 直通 anthropic-messages 渠道
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/messages",
        Some(&gw_key),
        Some(json!({"model": "mock_anth/claude-x", "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("direct"),
        "{v}"
    );
    let (s, bytes, _) = call_raw(
        &app,
        Method::POST,
        "/v1/messages",
        Some(&gw_key),
        Some(json!({"model": "mock_anth/claude-x", "max_tokens": 64, "stream": true, "messages": [{"role": "user", "content": "hi"}]})),
    )
    .await;
    let text = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(s, StatusCode::OK, "{text}");
    assert!(
        text.contains("direct") && text.contains("message_stop"),
        "{text}"
    );

    // count_tokens
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/messages/count_tokens",
        Some(&gw_key),
        Some(json!({"model": "mock/good-model", "messages": [{"role": "user", "content": "hello world"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["input_tokens"].as_i64().unwrap_or(0) > 0);

    // ---------- 10) Responses 直通 ----------
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/responses",
        Some(&gw_key),
        Some(json!({"model": "mock_resp/gpt-x", "input": "hi"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "completed", "{v}");

    // ---------- 11) 设置：提示词瘦身 + 本地应答开关 ----------
    let (s, v) = call(
        &app,
        Method::PUT,
        "/business/gateway/settings",
        Some(&admin),
        Some(json!({"promptStyle": "caveman-lite", "localAnswers": {"quota": false}, "tokenSaver": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(
        &app,
        Method::POST,
        "/v1/chat/completions",
        Some(&gw_key),
        Some(json!({"model": "mock/good-model", "max_tokens": 1, "messages": [{"role": "user", "content": "check quota please"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let content = v["choices"][0]["message"]["content"].as_str().unwrap_or("");
    assert!(
        content.contains("sys=1"),
        "prompt style should be injected: {content}"
    );
    assert_ne!(content, "Quota check passed.");

    // 还原设置
    let (_, v) = call(
        &app,
        Method::PUT,
        "/business/gateway/settings",
        Some(&admin),
        Some(json!({"promptStyle": "off", "localAnswers": {"quota": true}, "tokenSaver": true})),
    )
    .await;
    assert_eq!(v["code"], 200);
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/settings",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(v["data"]["promptStyle"], "off", "{v}");
    assert_eq!(v["data"]["tokenSaver"], true);

    // ---------- 12) 看板统计 / 账本 ----------
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/stats/overview?days=7",
        Some(&admin),
        None,
    )
    .await;
    let reqs = v["data"]["requests"].as_i64().unwrap_or(0);
    assert!(reqs >= 8, "overview requests: {v}");
    assert!(v["data"]["totalTokens"].as_i64().unwrap_or(0) > 0, "{v}");
    assert!(v["data"]["savedBytes"].as_i64().unwrap_or(0) > 0, "{v}");
    assert!(v["data"]["localAnswers"].as_i64().unwrap_or(0) >= 1, "{v}");

    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/stats/heatmap?weeks=4",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(v["data"]["cells"].as_array().unwrap().len(), 28);
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/stats/series?days=7&metric=tokens",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(v["data"]["points"].as_array().unwrap().len(), 7);
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/stats/models?days=7",
        Some(&admin),
        None,
    )
    .await;
    assert!(v["data"]["rows"].as_array().unwrap().len() >= 2, "{v}");

    // 账本：组合请求 attempts >= 2
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/requests?limit=200&status=success",
        Some(&admin),
        None,
    )
    .await;
    let rows = v["data"]["rows"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|r| r["combo"] == "c1" && r["attempts"].as_i64().unwrap_or(0) >= 2),
        "combo failover attempts should be recorded"
    );

    // ---------- 13) 一键生成任务用 LLM 配置 ----------
    let (s, v) = call(
        &app,
        Method::POST,
        "/business/gateway/llm-profile",
        Some(&admin),
        Some(json!({
            "model": "combo:c1",
            "name": "网关任务配置",
            "baseUrl": mock_base,
            "activate": true
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let pid = v["data"]["profileId"].as_i64().unwrap_or(0);
    assert!(pid > 0, "{v}");
    assert_eq!(v["data"]["model"], "combo:c1");
    assert!(
        v["data"]["keyHint"]
            .as_str()
            .unwrap_or("")
            .starts_with("rk-")
    );
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/llm/profile/list",
        Some(&admin),
        None,
    )
    .await;
    let list = v["data"].as_array().cloned().unwrap_or_default();
    let prof = list
        .iter()
        .find(|p| p["profileId"].as_i64() == Some(pid))
        .expect("profile should be listed");
    assert_eq!(prof["model"], "combo:c1");
    assert_eq!(prof["format"], "openai");
    assert_eq!(prof["baseUrl"], mock_base);
    assert_eq!(prof["isDefault"], true);
    let masked = prof["apiKey"].as_str().unwrap_or("");
    assert!(
        !masked.starts_with("rk-") || masked.contains('*') || masked.len() < 20,
        "api key must be masked: {masked}"
    );
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/keys",
        Some(&admin),
        None,
    )
    .await;
    assert!(
        v["data"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["name"] == "网关任务配置" || k["name"] == "LLM 配置 · combo:c1"),
        "gateway key for profile should exist: {v}"
    );
    let (_, v) = call(
        &app,
        Method::POST,
        "/business/gateway/llm-profile",
        Some(&admin),
        Some(json!({"model": "combo:not-exist", "baseUrl": mock_base})),
    )
    .await;
    assert_eq!(v["code"], 400, "{v}");

    // ---------- 14) 接入配方 / 组合删除 / 密钥更新 ----------
    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/recipes",
        Some(&admin),
        None,
    )
    .await;
    assert!(
        v["data"]["baseUrl"]
            .as_str()
            .unwrap_or("")
            .ends_with("/api/v1"),
        "{v}"
    );
    assert!(
        v["data"]["snippets"]["claudeCode"]
            .as_str()
            .unwrap_or("")
            .contains("ANTHROPIC_BASE_URL")
    );
    assert!(
        v["data"]["snippets"]["curl"]
            .as_str()
            .unwrap_or("")
            .contains("/chat/completions")
    );

    let (_, v) = call(
        &app,
        Method::GET,
        "/business/gateway/combos",
        Some(&admin),
        None,
    )
    .await;
    let combo_id = v["data"]["rows"][0]["comboId"].as_i64().unwrap_or(0);
    assert!(combo_id > 0);
    let (s, _) = call(
        &app,
        Method::DELETE,
        &format!("/business/gateway/combo/{combo_id}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(
        &app,
        Method::PUT,
        &format!("/business/gateway/key/{key_id}"),
        Some(&admin),
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, Method::GET, "/v1/models", Some(&gw_key), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "disabled key must be rejected");

    // 清除 mock Key
    let (_, v) = call(
        &app,
        Method::PUT,
        "/business/gateway/provider",
        Some(&admin),
        Some(json!({"id": "mock", "apiKey": ""})),
    )
    .await;
    assert_eq!(v["data"]["hasKey"], false, "{v}");
}
