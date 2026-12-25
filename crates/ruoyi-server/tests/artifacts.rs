//! 附件功能完善测试：可配置配额、整包 zip 下载（manifest + 重名去重）、结构化数据在线查看、
//! 多页预览元信息/分页/重新生成、向后兼容的图片预览。

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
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

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_state() -> (AppState, std::path::PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("ruoyi-art-test-{}", uuid::Uuid::new_v4().simple()));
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

async fn upload(
    app: &Router,
    token: &str,
    tid: i64,
    filename: &str,
    ct: &str,
    data: &[u8],
) -> Value {
    let boundary = "----ruoyiArtBoundary";
    let mut mp = Vec::new();
    mp.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {ct}\r\n\r\n").as_bytes());
    mp.extend_from_slice(data);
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
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }))
}

async fn raw_get(app: &Router, token: &str, uri: &str) -> (StatusCode, String, Vec<u8>) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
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
    (status, ct, bytes)
}

#[tokio::test]
async fn artifact_quota_configurable_and_export_zip() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({"taskName":"附件任务","target":"http://127.0.0.1:1","goal":"g","mode":"mock"})),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();

    // 设置项校验：负数/越界被拒
    let (_, bad1) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.artifact.max_count": "-1"}})),
    )
    .await;
    assert_ne!(bad1["code"], 200, "negative count must be rejected: {bad1}");
    let (_, bad2) = call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.docpreview.max_pages": "99"}})),
    )
    .await;
    assert_ne!(bad2["code"], 200, "max_pages > 10 must be rejected: {bad2}");

    // 后台可配置数量上限：max_count=1 → 第 2 个被拒
    let (_, sp) = call(&app, Method::PUT, "/business/settings", Some(&token), Some(json!({"items": {"biz.artifact.max_count": "1", "biz.artifact.max_bytes": "0", "biz.docpreview.max_pages": "3"}}))).await;
    assert_eq!(sp["code"], 200, "{sp}");
    let up1 = upload(&app, &token, tid, "a.txt", "text/plain", b"alpha-content").await;
    assert_eq!(up1["code"], 200, "{up1}");
    let up2 = upload(&app, &token, tid, "b.txt", "text/plain", b"beta-content").await;
    assert_ne!(
        up2["code"], 200,
        "second upload should exceed max_count=1: {up2}"
    );
    assert!(
        up2["msg"].as_str().unwrap_or("").contains("附件配额不足")
            && up2["msg"].as_str().unwrap().contains("max_count"),
        "{up2}"
    );

    // 调高数量上限到 3 → 可继续上传；同名文件用于验证 zip 去重
    call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.artifact.max_count": "3"}})),
    )
    .await;
    let up2 = upload(&app, &token, tid, "b.txt", "text/plain", b"beta-content").await;
    assert_eq!(up2["code"], 200, "{up2}");
    let up3 = upload(&app, &token, tid, "a.txt", "text/plain", b"alpha-second").await;
    assert_eq!(up3["code"], 200, "{up3}");

    // 列表返回配置后的配额
    let (_, list) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}/artifacts"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(list["code"], 200, "{list}");
    assert_eq!(list["data"]["quota"]["maxCount"], 3, "{list}");
    assert_eq!(list["data"]["quota"]["maxBytes"], 0, "{list}");
    assert_eq!(list["data"]["rows"].as_array().unwrap().len(), 3, "{list}");

    // 容量上限可配置：max_bytes=10，剩余配额充足但文件 20 字节 → 被拒
    call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.artifact.max_count": "0", "biz.artifact.max_bytes": "10"}})),
    )
    .await;
    let up4 = upload(
        &app,
        &token,
        tid,
        "c.bin",
        "application/octet-stream",
        &vec![1u8; 20],
    )
    .await;
    assert_ne!(up4["code"], 200, "bytes over quota must be rejected: {up4}");
    assert!(
        up4["msg"].as_str().unwrap_or("").contains("max_bytes"),
        "{up4}"
    );
    call(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"items": {"biz.artifact.max_bytes": "0"}})),
    )
    .await;

    // 整包下载：zip 含 artifacts/<name>（重名去重 a.txt / a-2.txt）+ manifest.json
    let (st, ct, zip) = raw_get(
        &app,
        &token,
        &format!("/business/task/{tid}/artifacts/export"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("application/zip"), "content-type={ct}");
    assert!(zip.len() > 4 && &zip[..2] == b"PK", "zip magic missing");
    let mf_bytes =
        ruoyi_domain::read_stored_entry(&zip, "manifest.json").expect("manifest.json in zip");
    let mf: Value = serde_json::from_slice(&mf_bytes).unwrap();
    assert_eq!(mf["taskId"], tid, "{mf}");
    assert_eq!(mf["artifactCount"], 3, "{mf}");
    let arts = mf["artifacts"].as_array().unwrap();
    let files: Vec<&str> = arts.iter().map(|a| a["file"].as_str().unwrap()).collect();
    assert!(
        files.contains(&"artifacts/a.txt")
            && files.contains(&"artifacts/a-2.txt")
            && files.contains(&"artifacts/b.txt"),
        "{files:?}"
    );
    assert_eq!(
        ruoyi_domain::read_stored_entry(&zip, "artifacts/a.txt").unwrap(),
        b"alpha-content"
    );
    assert_eq!(
        ruoyi_domain::read_stored_entry(&zip, "artifacts/a-2.txt").unwrap(),
        b"alpha-second"
    );
    // 审计记录
    let n = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_audit_log WHERE action = 'artifact_export_zip'",
            &[],
        )
        .unwrap();
    assert_eq!(n, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn artifact_data_preview_and_document_preview_pages() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({"taskName":"预览任务","target":"http://127.0.0.1:1","goal":"g","mode":"mock"})),
    )
    .await;
    let tid = created["data"]["taskId"].as_i64().unwrap();

    // 1) JSON（API 信封下钻）
    let json_body =
        br#"{"code":0,"msg":"ok","data":[{"id":1,"name":"alice"},{"id":2,"name":"bob"}]}"#;
    let up = upload(
        &app,
        &token,
        tid,
        "users.json",
        "application/json",
        json_body,
    )
    .await;
    let json_id = up["data"]["artifactId"].as_i64().unwrap();
    let (_, dp) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{json_id}/data-preview"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dp["code"], 200, "{dp}");
    let d = &dp["data"];
    assert_eq!(d["type"], "json", "{dp}");
    assert_eq!(d["envelope"], "data", "{dp}");
    assert_eq!(d["totalRows"], 2, "{dp}");
    assert_eq!(d["columns"], json!(["id", "name"]), "{dp}");
    assert_eq!(d["rows"][0], json!(["1", "alice"]), "{dp}");
    assert_eq!(d["name"], "users.json", "{dp}");
    assert!(d["totalSize"].as_i64().unwrap() > 0, "{dp}");

    // 2) CSV
    let up = upload(
        &app,
        &token,
        tid,
        "logs.csv",
        "text/csv",
        b"user,action\n\"alice\",\"login,ok\"\nbob,logout\n",
    )
    .await;
    let csv_id = up["data"]["artifactId"].as_i64().unwrap();
    let (_, dp) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{csv_id}/data-preview"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dp["data"]["type"], "csv", "{dp}");
    assert_eq!(dp["data"]["columns"], json!(["user", "action"]), "{dp}");
    assert_eq!(dp["data"]["rows"][0], json!(["alice", "login,ok"]), "{dp}");
    assert_eq!(dp["data"]["totalRows"], 2, "{dp}");

    // 3) JSONL
    let up = upload(
        &app,
        &token,
        tid,
        "events.jsonl",
        "application/x-ndjson",
        b"{\"a\":1}\n{\"a\":2,\"b\":\"x\"}\n",
    )
    .await;
    let jl_id = up["data"]["artifactId"].as_i64().unwrap();
    let (_, dp) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{jl_id}/data-preview"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dp["data"]["type"], "jsonl", "{dp}");
    assert_eq!(dp["data"]["totalRows"], 2, "{dp}");
    assert_eq!(dp["data"]["columns"], json!(["a", "b"]), "{dp}");

    // 4) ZIP 条目清单
    let zip_bytes =
        ruoyi_domain::build_stored_zip(&[("hello.txt", b"hello"), ("sub/data.json", b"{}")]);
    let up = upload(
        &app,
        &token,
        tid,
        "bundle.zip",
        "application/zip",
        &zip_bytes,
    )
    .await;
    let zip_id = up["data"]["artifactId"].as_i64().unwrap();
    let (_, dp) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{zip_id}/data-preview"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dp["data"]["type"], "zip", "{dp}");
    assert_eq!(dp["data"]["totalRows"], 2, "{dp}");
    assert_eq!(
        dp["data"]["columns"],
        json!(["文件名", "大小", "修改时间"]),
        "{dp}"
    );
    assert_eq!(dp["data"]["rows"][0][0], "hello.txt", "{dp}");

    // 5) 图片附件：meta ready + page/1 返回 PNG + 兼容 /preview 直出图片 + 数据查看回退文本
    let png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4];
    let up = upload(&app, &token, tid, "shot.png", "image/png", &png).await;
    let png_id = up["data"]["artifactId"].as_i64().unwrap();
    let (_, meta) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{png_id}/preview/meta"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(meta["code"], 200, "{meta}");
    assert_eq!(meta["data"]["state"], "ready", "{meta}");
    assert_eq!(meta["data"]["kind"], "image", "{meta}");
    assert_eq!(meta["data"]["pages"], 1, "{meta}");
    let (st, ct, bytes) = raw_get(
        &app,
        &token,
        &format!("/business/artifact/{png_id}/preview/page/1"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("image/png"));
    assert_eq!(bytes, png);
    let (_, p2) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{png_id}/preview/page/2"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(p2["code"], 404, "image has only 1 page: {p2}");
    let (st, ct, bytes) = raw_get(
        &app,
        &token,
        &format!("/business/artifact/{png_id}/preview"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.contains("image/png"));
    assert_eq!(bytes, png);
    let (_, pmeta) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{png_id}/preview/meta"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(pmeta["data"]["kind"], "image", "{pmeta}");
    // 图片重新生成：直接 ready（无需外部工具）
    let (_, regen_img) = call(
        &app,
        Method::POST,
        &format!("/business/artifact/{png_id}/preview/regenerate"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(regen_img["code"], 200, "{regen_img}");
    assert_eq!(regen_img["data"]["state"], "ready", "{regen_img}");

    // 6) 数据类附件 meta 指向数据查看
    let (_, dmeta) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{json_id}/preview/meta"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dmeta["data"]["state"], "data", "{dmeta}");
    assert_eq!(dmeta["data"]["supported"], false, "{dmeta}");

    // 7) PDF/Office 文档：meta 返回明确状态（无外部工具 unconfigured 带 hints；有工具则 ready/failed 且含 pages）
    let fake_pdf = b"%PDF-1.4\n%fake\n".to_vec();
    let up = upload(
        &app,
        &token,
        tid,
        "report.pdf",
        "application/pdf",
        &fake_pdf,
    )
    .await;
    let pdf_id = up["data"]["artifactId"].as_i64().unwrap();
    let (_, pm) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{pdf_id}/preview/meta"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(pm["code"], 200, "{pm}");
    let stt = pm["data"]["state"].as_str().unwrap_or("");
    assert!(
        matches!(stt, "ready" | "failed" | "unconfigured"),
        "unexpected doc meta: {pm}"
    );
    if stt == "unconfigured" {
        assert_eq!(pm["data"]["configured"], false, "{pm}");
        assert!(
            pm["data"]["hints"]
                .as_array()
                .map(|a| !a.is_empty())
                .unwrap_or(false),
            "{pm}"
        );
    }
    // 重新生成预览独立接口：返回 meta 且记录审计
    let (_, regen) = call(
        &app,
        Method::POST,
        &format!("/business/artifact/{pdf_id}/preview/regenerate"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(regen["code"], 200, "{regen}");
    assert!(regen["data"]["state"].is_string(), "{regen}");
    let n = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_audit_log WHERE action = 'artifact_preview_regenerate'",
            &[],
        )
        .unwrap();
    assert_eq!(n, 1);
    // 文档分页接口：超出页码/未就绪时返回明确错误或 meta，不 500
    if stt == "ready" {
        let pages = pm["data"]["pages"].as_i64().unwrap_or(1);
        let (st, ct, _) = raw_get(
            &app,
            &token,
            &format!("/business/artifact/{pdf_id}/preview/page/1"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(ct.contains("image/png"));
        let (_, over) = call(
            &app,
            Method::GET,
            &format!("/business/artifact/{pdf_id}/preview/page/{}", pages + 5),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(over["code"], 404, "{over}");
    }

    // 8) 删除后数据查看返回 404
    let (_, del) = call(
        &app,
        Method::DELETE,
        &format!("/business/artifact/{json_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(del["code"], 200, "{del}");
    let (_, gone) = call(
        &app,
        Method::GET,
        &format!("/business/artifact/{json_id}/data-preview"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(gone["code"], 404, "{gone}");

    let _ = std::fs::remove_dir_all(&dir);
}
