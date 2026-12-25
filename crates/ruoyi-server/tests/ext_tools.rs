//! 扩展 Agent 工具（对齐 114 工具目录新增的 88 个工具）真实实现验证：
//! 每个工具都通过 `AgentToolExecutor::execute` 真实执行，校验数据库/文件系统/运行时状态副作用。

use axum::routing::{get, post};
use axum::{Json, Router};
use ruoyi_core::config::AppConfig;
use ruoyi_core::crypto::seal_secret;
use ruoyi_core::time::now_string;
use ruoyi_domain::{ScopeEntry, Task};
use ruoyi_harness::ToolExecutor;
use ruoyi_server::agent_tools::{AgentToolExecutor, domain_tool_specs};
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_state() -> (AppState, std::path::PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("ruoyi-ext-test-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

fn unwrap_json(stdout: &str) -> Value {
    let trimmed = stdout.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return v;
    }
    for line in stdout.lines() {
        let t = line.trim();
        if (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']')) {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return v;
            }
        }
    }
    json!({})
}

async fn run(ex: &AgentToolExecutor, tool: &str, args: Value) -> Value {
    let r = ex.execute("ext-call", tool, &args).await;
    assert_eq!(
        r.return_code, 0,
        "工具 {tool} 执行失败: stdout={} stderr={}",
        r.stdout, r.stderr
    );
    let v = unwrap_json(&r.stdout);
    assert!(
        v.as_object().map(|o| !o.is_empty()).unwrap_or(false) || v.is_array(),
        "工具 {tool} 返回空输出: {}",
        r.stdout
    );
    v
}

async fn run_err(ex: &AgentToolExecutor, tool: &str, args: Value) -> String {
    let r = ex.execute("ext-call", tool, &args).await;
    assert_eq!(
        r.return_code, 1,
        "工具 {tool} 预期失败但成功了: {}",
        r.stdout
    );
    r.stderr
}

/// 解析 wrap_untrusted 包装输出（`<UNTRUSTED_TOOL_OUTPUT>` 内的 JSON 行）
fn wrapped_json(stdout: &str) -> Value {
    for line in stdout.lines() {
        let t = line.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return v;
            }
        }
    }
    json!({})
}

async fn run_wrapped(ex: &AgentToolExecutor, tool: &str, args: Value) -> (String, Value) {
    let r = ex.execute("ext-call", tool, &args).await;
    assert_eq!(
        r.return_code, 0,
        "工具 {tool} 执行失败: stdout={} stderr={}",
        r.stdout, r.stderr
    );
    let v = wrapped_json(&r.stdout);
    assert!(
        v.as_object().map(|o| !o.is_empty()).unwrap_or(false),
        "工具 {tool} 包装输出无法解析: {}",
        r.stdout
    );
    (r.stdout, v)
}

#[tokio::test]
async fn ext_tools_all_real_implementations() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state();

    // 本地目标服务（auth_request / http_request / nuclei 目标）
    let target_app = Router::new()
        .route(
            "/auth-check",
            get(|headers: axum::http::HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let cookie = headers
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Json(json!({"ok": true, "authorization": auth, "cookie": cookie}))
            }),
        )
        .route(
            "/echo",
            post(|body: String| async move { Json(json!({"echo": body})) }),
        )
        // OSINT 测试：Sherlock mock 站点（claimed / free / message / waf / response_url）
        .route(
            "/gh/{user}",
            get(|| async {
                (
                    axum::http::StatusCode::OK,
                    axum::response::Html(
                        "<html><head><title>alice_dev</title>\
                         <meta name=\"description\" content=\"Alice 的摄影与旅行博客，毕业于清华大学，现居北京\">\
                         </head><body><p>Alice 喜欢摄影、旅行和开源，联系邮箱 alice@example.com，\
                         手机 13800138000，2015 年加入 GitHub，任职于星河科技。</p></body></html>",
                    ),
                )
            }),
        )
        .route(
            "/free/{user}",
            get(|| async { (axum::http::StatusCode::NOT_FOUND, "not found") }),
        )
        .route(
            "/msg/{user}",
            get(|| async {
                (
                    axum::http::StatusCode::OK,
                    "{\"error\":\"User not found\"}",
                )
            }),
        )
        .route(
            "/waf/{user}",
            get(|| async {
                (
                    axum::http::StatusCode::FORBIDDEN,
                    "<html><body><span id=\"challenge-error-text\">challenge</span></body></html>",
                )
            }),
        )
        .route(
            "/redir/{user}",
            get(|| async { (axum::http::StatusCode::OK, "ok") }),
        )
        // OSINT 测试：弱口令登录 mock 接口
        .route(
            "/login",
            post(|body: String| async move {
                if body.contains("password=Alice1990") {
                    (
                        axum::http::StatusCode::OK,
                        Json(json!({"ok": true, "token": "mock-token", "msg": "登录成功"})),
                    )
                } else {
                    (
                        axum::http::StatusCode::UNAUTHORIZED,
                        Json(json!({"ok": false, "error": "invalid password"})),
                    )
                }
            }),
        )
        .route(
            "/login-lock",
            post(|| async {
                (
                    axum::http::StatusCode::OK,
                    Json(json!({"ok": false, "error": "账号已锁定，请稍后再试"})),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, target_app).await;
    });
    let target = format!("http://127.0.0.1:{}", addr.port());

    let tid = state
        .db
        .create_task(
            &Task {
                task_name: "扩展工具验证".into(),
                target: target.clone(),
                goal: "验证全部扩展工具真实实现".into(),
                status: "running".into(),
                mode: "mock".into(),
                ..Default::default()
            },
            "admin",
        )
        .unwrap();
    state
        .db
        .create_scope(&ScopeEntry {
            task_id: tid,
            target: "127.0.0.1".into(),
            scope_type: "host".into(),
            state: "approved".into(),
            source: "manual".into(),
            create_by: "admin".into(),
            create_time: now_string(),
            update_time: now_string(),
            ..Default::default()
        })
        .unwrap();
    let workdir = state.config.data_dir.join("tasks").join(tid.to_string());
    std::fs::create_dir_all(workdir.join("cmd-output")).unwrap();
    std::fs::write(
        workdir.join("cmd-output/out.txt"),
        "line1\nline2\nline3\nline4\n",
    )
    .unwrap();
    std::fs::write(
        workdir.join("app.py"),
        "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/search')\ndef search():\n    q = request.args.get('q')\n    return eval(q)\n\ndef handler():\n    eval(request.args['x'])\n",
    )
    .unwrap();
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "worker-1".into(),
        0,
        false,
    );

    // ---------- 任务 / 目标 / 意图 / 提示 / 约束 ----------
    let v = run(&ex, "list_tasks", json!({"keyword": "扩展工具验证"})).await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 1, "{v}");
    let v = run(&ex, "pause_task", json!({"reason": "验证暂停"})).await;
    assert_eq!(v["status"], "paused");
    state.db.set_task_status(tid, "running", None).unwrap();
    let v = run(
        &ex,
        "spawn_task",
        json!({"target": "127.0.0.1", "goal": "子任务目标", "task_name": "子任务"}),
    )
    .await;
    let child_id = v["taskId"].as_i64().unwrap();
    assert!(child_id > 0 && child_id != tid, "{v}");
    let v = run(
        &ex,
        "set_goals",
        json!({"goals": [{"title": "拿到高危漏洞", "acceptance": "标准1；标准2"}], "replace": true}),
    )
    .await;
    let goal_id = v["goals"][0]["goalId"].as_i64().unwrap();
    let v = run(&ex, "list_goals", json!({})).await;
    assert_eq!(v["total"].as_i64().unwrap_or(0), 1, "{v}");

    // 准备资产 / 漏洞 / 证据 / 流量 / 凭据
    let v = run(&ex, "insert_assets", json!({"assets": [target.clone()]})).await;
    assert_eq!(
        v["added"].as_array().map(|a| a.len()).unwrap_or(0),
        1,
        "{v}"
    );
    let v = run(
        &ex,
        "report_finding",
        json!({
            "title": "扩展工具验证-漏洞A", "severity": "high", "evidence_level": "L3",
            "asset": target, "summary": "摘要A", "detail": "详情A", "remediation": "修复A", "cwe": "CWE-94"
        }),
    )
    .await;
    let finding_a = v["findingId"].as_i64().unwrap();
    let v = run(
        &ex,
        "report_finding",
        json!({
            "title": "扩展工具验证-漏洞B", "severity": "critical", "evidence_level": "L3",
            "asset": target, "summary": "摘要B", "detail": "详情B", "remediation": "修复B", "cwe": "CWE-94"
        }),
    )
    .await;
    let finding_b = v["findingId"].as_i64().unwrap();
    let v = run(
        &ex,
        "record_fact",
        json!({"title": "接口暴露", "content": "发现 /search 接口", "asset": target}),
    )
    .await;
    let fact_node = v["nodeId"].as_i64().unwrap();
    assert!(fact_node > 0);
    let v = run(
        &ex,
        "http_request",
        json!({"method": "GET", "url": format!("{target}/auth-check")}),
    )
    .await;
    let traffic_id = v["trafficId"].as_i64().unwrap();
    assert!(traffic_id > 0, "{v}");
    // 证据
    let v = run(
        &ex,
        "save_evidence",
        json!({"kind": "http", "title": "验证证据", "content": "proof content", "finding_id": finding_a}),
    )
    .await;
    assert!(v["evidenceId"].as_i64().unwrap_or(0) > 0);

    // prove_goal：两条验收标准分别由 A/B 两个高危漏洞证明
    let node_a = state
        .db
        .query_i64(
            "SELECT node_id FROM biz_graph_node WHERE task_id = ? AND kind = 'finding' AND node_key = ?",
            &[json!(tid), json!(format!("finding-{finding_a}"))],
        )
        .unwrap();
    let node_b = state
        .db
        .query_i64(
            "SELECT node_id FROM biz_graph_node WHERE task_id = ? AND kind = 'finding' AND node_key = ?",
            &[json!(tid), json!(format!("finding-{finding_b}"))],
        )
        .unwrap();
    let err = run_err(
        &ex,
        "prove_goal",
        json!({"goal_id": goal_id, "proofs": [{"criterion": "标准1", "evidence_id": node_a}]}),
    )
    .await;
    assert!(err.contains("验收标准"), "{err}");
    let v = run(
        &ex,
        "prove_goal",
        json!({"goal_id": goal_id, "reason": "两个高危漏洞已证明", "proofs": [
            {"criterion": "标准1", "evidence_id": node_a},
            {"criterion": "标准2", "evidence_id": node_b}
        ]}),
    )
    .await;
    assert_eq!(v["status"], "met", "{v}");
    assert_eq!(v["allGoalsMet"], true, "{v}");
    let v = run(&ex, "goal_met", json!({"reason": "全部目标已证明达成"})).await;
    assert_eq!(v["status"], "completed", "{v}");
    state.db.set_task_status(tid, "running", None).unwrap();

    // 意图：add_intent 已有工具，配合 retire/kill/steer
    let v = run(&ex, "add_intent", json!({"summary": "意图-待退役"})).await;
    let intent_retire = v["intentId"].as_i64().unwrap();
    let v = run(&ex, "add_intent", json!({"summary": "意图-待终止"})).await;
    let intent_kill = v["intentId"].as_i64().unwrap();
    let v = run(&ex, "add_intent", json!({"summary": "意图-待纠偏"})).await;
    let intent_steer = v["intentId"].as_i64().unwrap();
    let v = run(
        &ex,
        "retire_intent",
        json!({"ids": [intent_retire], "reason": "前提已被事实 #1 否定"}),
    )
    .await;
    assert_eq!(v["retiredCount"].as_i64().unwrap_or(0), 1, "{v}");
    let v = run(
        &ex,
        "kill_work",
        json!({"intent_id": intent_kill, "reason": "方向跑偏"}),
    )
    .await;
    assert_eq!(v["state"], "stopped", "{v}");
    let v = run(
        &ex,
        "steer_work",
        json!({"intent_id": intent_steer, "message": "别再走 X，聚焦 Y"}),
    )
    .await;
    assert_eq!(v["queued"], true, "{v}");
    let v = run(&ex, "add_hint", json!({"content": "优先测试 /search"})).await;
    assert!(v["hintId"].as_i64().unwrap_or(0) > 0);
    let v = run(&ex, "add_task_hint", json!({"content": "注意速率限制"})).await;
    assert!(v["hintId"].as_i64().unwrap_or(0) > 0);
    let v = run(
        &ex,
        "set_constraints",
        json!({"constraints": [{"kind": "policy", "content": "禁止破坏性操作"}, "只做只读验证"]}),
    )
    .await;
    assert_eq!(
        v["constraints"].as_array().map(|a| a.len()).unwrap_or(0),
        2,
        "{v}"
    );

    // ---------- 漏洞工作流 ----------
    let v = run(&ex, "list_findings", json!({})).await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 2, "{v}");
    let v = run(&ex, "list_task_findings", json!({"severity": "critical"})).await;
    assert_eq!(v["total"].as_i64().unwrap_or(0), 1, "{v}");
    let v = run(&ex, "list_facts", json!({})).await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 1, "{v}");
    let v = run(&ex, "bind_finding_traffic", json!({"finding_id": finding_a, "traffic_id": traffic_id, "role": "proof", "note": "证明流量"})).await;
    assert!(v["bindingId"].as_i64().unwrap_or(0) > 0, "{v}");
    let v = run(&ex, "get_finding_traffic", json!({"finding_id": finding_a})).await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 1, "{v}");
    let v = run(&ex, "audit_finding", json!({"finding_id": finding_a})).await;
    assert_eq!(v["verdict"], "pass", "{v}");
    let v = run(
        &ex,
        "triage_finding",
        json!({"finding_id": finding_b, "status": "confirmed", "note": "确认可利用"}),
    )
    .await;
    assert_eq!(v["status"], "confirmed", "{v}");
    let v = run(&ex, "evidence_check", json!({"finding_id": finding_a})).await;
    assert_eq!(v["ok"], true, "{v}");
    let v = run(&ex, "validate_finding", json!({"finding_id": finding_a})).await;
    assert_eq!(v["valid"], true, "{v}");
    let v = run(
        &ex,
        "record_finding_retest_result",
        json!({"finding_id": finding_a, "status": "retested", "evidence_level": "L4", "note": "复测通过"}),
    )
    .await;
    assert_eq!(v["findingStatus"], "retested", "{v}");
    let v = run(
        &ex,
        "get_finding_retest_context",
        json!({"finding_id": finding_a}),
    )
    .await;
    assert!(
        v["finding"]["findingId"].as_i64().unwrap_or(0) == finding_a,
        "{v}"
    );
    assert!(
        v["retests"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "{v}"
    );
    let v = run(
        &ex,
        "update_finding_report",
        json!({"finding_id": finding_a, "summary": "更新后的摘要", "remediation": "更新后的修复建议", "cvss": 8.1}),
    )
    .await;
    assert_eq!(v["cvss"].as_f64().unwrap_or(0.0), 8.1, "{v}");

    // ---------- 图谱 / 摘要 / 输出 / 附件 ----------
    let v = run(&ex, "node_detail", json!({"node_id": node_a})).await;
    assert_eq!(v["node"]["kind"], "finding", "{v}");
    let v = run(&ex, "get_task_node_detail", json!({"node_id": fact_node})).await;
    assert_eq!(v["node"]["kind"], "fact", "{v}");
    let v = run(&ex, "get_task_graph", json!({"view": "summary"})).await;
    assert!(
        v["graph"].as_str().unwrap_or("").contains("GRAPH SUMMARY"),
        "{v}"
    );
    let v = run(&ex, "expand_digest", json!({"limit": 10})).await;
    assert!(
        v["recent_facts"].is_array() && v["recent_done_intents"].is_array(),
        "{v}"
    );
    let v = run(
        &ex,
        "read_output",
        json!({"path": "cmd-output/out.txt", "offset": 1, "limit": 2}),
    )
    .await;
    assert_eq!(v["content"], "line2\nline3", "{v}");
    let err = run_err(&ex, "read_output", json!({"path": "../outside.txt"})).await;
    assert!(err.contains("不存在") || err.contains("工作目录"), "{err}");
    let v = run(&ex, "list_artifacts", json!({})).await;
    assert!(v["quota"]["max"].as_i64().unwrap_or(0) > 0, "{v}");

    // ---------- 资产 / 公司 ----------
    let v = run(&ex, "list_untested_assets", json!({})).await;
    assert!(v["assets"].is_array(), "{v}");
    let v = run(
        &ex,
        "add_company_scope",
        json!({"company_name": "测试公司", "target": "example.com", "scope_type": "domain"}),
    )
    .await;
    assert!(v["scopeId"].as_i64().unwrap_or(0) > 0, "{v}");
    let v = run(&ex, "list_companies", json!({"keyword": "测试公司"})).await;
    assert_eq!(v["total"].as_i64().unwrap_or(0), 1, "{v}");
    assert_eq!(
        v["companies"][0]["scopeCount"].as_i64().unwrap_or(0),
        1,
        "{v}"
    );
    let v = run(&ex, "delete_assets_by_host", json!({"host": "127.0.0.1"})).await;
    assert!(v["deleted"].as_i64().unwrap_or(0) >= 1, "{v}");

    // ---------- Worker 轨迹 ----------
    let v = run(&ex, "list_worker_traces", json!({"limit": 20})).await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 3, "{v}");
    let v = run(
        &ex,
        "list_task_worker_traces",
        json!({"task_id": tid, "limit": 5}),
    )
    .await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 1, "{v}");
    let v = run(
        &ex,
        "get_worker_trace",
        json!({"intent_id": intent_steer, "limit": 50}),
    )
    .await;
    assert_eq!(
        v["intent"]["intentId"].as_i64().unwrap_or(0),
        intent_steer,
        "{v}"
    );
    let v = run(
        &ex,
        "get_task_worker_trace",
        json!({"intent_id": intent_steer, "task_id": tid}),
    )
    .await;
    assert!(v["activity"].is_array(), "{v}");
    let v = run(&ex, "get_worker_output", json!({"intent_id": intent_steer})).await;
    assert!(v["activity"].is_array(), "{v}");
    let v = run(&ex, "search_all_worker_traces", json!({"query": "意图"})).await;
    assert!(
        v["intents"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "{v}"
    );
    let v = run(&ex, "search_task_worker_traces", json!({"query": "漏洞"})).await;
    assert!(v["activities"].is_array(), "{v}");

    // ---------- 漏洞情报 ----------
    state
        .db
        .insert(
            "biz_vuln_intel",
            &[
                ("cve", json!("CVE-2026-99999")),
                ("title", json!("测试严重漏洞")),
                ("severity", json!("critical")),
                ("source", json!("test")),
                ("published", json!("2026-12-01")),
                ("summary", json!("测试漏洞摘要")),
                ("poc_available", json!(1)),
                ("create_time", json!(now_string())),
                ("version_start", json!("1.0")),
                ("version_end", json!("2.0")),
                ("cpe", json!("cpe:/a:test:app")),
                ("cvss", json!(9.8)),
                ("matched_assets", json!(0)),
                ("epss", json!(0.91)),
                ("ghsa", json!("GHSA-test-0001")),
                ("poc_url", json!("https://example.com/poc")),
                (
                    "references_json",
                    json!("[\"https://example.com/advisory\"]"),
                ),
                ("nuclei_template", json!("")),
            ],
        )
        .unwrap();
    let v = run(&ex, "get_vuln", json!({"cve": "CVE-2026-99999"})).await;
    assert_eq!(v["cve"], "CVE-2026-99999", "{v}");
    assert!(v["references"].is_array(), "{v}");
    assert_eq!(v["pocAvailable"], true, "{v}");
    let v = run(
        &ex,
        "search_recent_critical",
        json!({"limit": 10, "days": 30}),
    )
    .await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 1, "{v}");
    let v = run(
        &ex,
        "scan_with_nuclei",
        json!({"target": format!("{target}/auth-check")}),
    )
    .await;
    assert!(
        v["returnCode"].is_number() || v["stdout"].is_string(),
        "{v}"
    );

    // ---------- 知识库 / 经验 ----------
    let kid = state
        .db
        .insert(
            "biz_knowledge",
            &[
                ("task_id", json!(tid)),
                ("title", json!("经验：越权测试方法")),
                ("description", json!("越权测试经验")),
                ("content", json!("越权测试经验正文 content")),
                ("commands", json!("[]")),
                ("tags", json!("经验,越权")),
                ("layer", json!("experience")),
                ("origin", json!("experience")),
                ("status", json!("approved")),
                ("confidence", json!(0.9)),
                ("quality_score", json!(90)),
                ("uses", json!(0)),
                ("source", json!("experience")),
                ("created_by", json!("admin")),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let v = run(&ex, "kb_search", json!({"query": "越权"})).await;
    assert!(v["hits"].as_i64().unwrap_or(0) >= 1, "{v}");
    let v = run(&ex, "kb_get", json!({"knowledge_id": kid})).await;
    assert_eq!(v["knowledgeId"].as_i64().unwrap_or(0), kid, "{v}");
    let v = run(
        &ex,
        "kb_mark_used",
        json!({"knowledge_id": kid, "note": "验证"}),
    )
    .await;
    assert_eq!(v["uses"].as_i64().unwrap_or(0), 1, "{v}");
    let v = run(&ex, "search_experience", json!({"query": "越权"})).await;
    assert!(
        v["knowledge"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "{v}"
    );

    // ---------- 原生 C2 ----------
    let v = run(
        &ex,
        "c2_listener_create",
        json!({"name": "test-c2", "mode": "manual", "callback_addr": "http://127.0.0.1:9999"}),
    )
    .await;
    let c2_lid = v["listenerId"].as_i64().unwrap();
    assert!(
        c2_lid > 0 && !v["token"].as_str().unwrap_or("").is_empty(),
        "{v}"
    );
    let v = run(&ex, "c2_listener_start", json!({"listener_id": c2_lid})).await;
    assert_eq!(v["status"], "active", "{v}");
    let v = run(&ex, "c2_listener_stop", json!({"listener_id": c2_lid})).await;
    assert_eq!(v["status"], "stopped", "{v}");
    let v = run(
        &ex,
        "c2_payload",
        json!({"listener_id": c2_lid, "template": "http_beacon_bash"}),
    )
    .await;
    assert!(v["content"].as_str().unwrap_or("").contains("curl"), "{v}");
    assert!(v["scan"]["risk"].is_string(), "{v}");
    let c2_sid = state
        .db
        .insert(
            "biz_c2_session",
            &[
                ("listener_id", json!(c2_lid)),
                ("implant_id", json!("imp-test-1")),
                ("remote_addr", json!("127.0.0.1")),
                ("status", json!("pending")),
                ("last_seen", json!(now_string())),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    let v = run(&ex, "c2_sessions", json!({"listener_id": c2_lid})).await;
    assert_eq!(v["total"].as_i64().unwrap_or(0), 1, "{v}");
    let v = run(
        &ex,
        "c2_session_approve",
        json!({"session_id": c2_sid, "status": "approved"}),
    )
    .await;
    assert_eq!(v["status"], "approved", "{v}");
    let v = run(
        &ex,
        "c2_task",
        json!({"session_id": c2_sid, "command": "whoami"}),
    )
    .await;
    let c2_tid = v["taskId"].as_i64().unwrap();
    assert_eq!(v["status"], "pending", "{v}");
    let v = run(&ex, "c2_task_approve", json!({"task_id": c2_tid})).await;
    assert_eq!(v["status"], "approved", "{v}");
    let v = run(
        &ex,
        "c2_task",
        json!({"session_id": c2_sid, "command": "id"}),
    )
    .await;
    let c2_tid2 = v["taskId"].as_i64().unwrap();
    let v = run(&ex, "c2_task_cancel", json!({"task_id": c2_tid2})).await;
    assert_eq!(v["status"], "cancelled", "{v}");
    let v = run(&ex, "c2_tasks", json!({"session_id": c2_sid})).await;
    assert_eq!(v["total"].as_i64().unwrap_or(0), 2, "{v}");
    let v = run(&ex, "c2_events", json!({})).await;
    assert!(v["sessions"].is_array() && v["tasks"].is_array(), "{v}");
    let v = run(&ex, "oast_token", json!({})).await;
    assert!(!v["token"].as_str().unwrap_or("").is_empty(), "{v}");

    // ---------- Payload Lab ----------
    let v = run(&ex, "payload_list", json!({})).await;
    assert!(
        v["templates"].as_array().map(|a| a.len()).unwrap_or(0) >= 7,
        "{v}"
    );
    let v = run(
        &ex,
        "payload_generate",
        json!({"template": "php-eval", "param": "cmd"}),
    )
    .await;
    assert!(v["content"].as_str().unwrap_or("").contains("<?php"), "{v}");
    assert!(v["buildId"].as_i64().unwrap_or(0) > 0, "{v}");
    let v = run(
        &ex,
        "payload_scan",
        json!({"content": "rm -rf / && password=123"}),
    )
    .await;
    assert_eq!(v["risk"], "high", "{v}");

    // ---------- 回连 Listener ----------
    let v = run(
        &ex,
        "listener_start",
        json!({"name": "tcp-test", "port": 0}),
    )
    .await;
    let lport = v["port"].as_u64().unwrap() as u16;
    assert!(lport > 0, "{v}");
    {
        use tokio::io::AsyncWriteExt;
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", lport))
            .await
            .expect("连接 listener 失败");
        stream.write_all(b"hello-listener\n").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    }
    let v = run(&ex, "listener_sessions", json!({"name": "tcp-test"})).await;
    assert!(
        v["total"].as_i64().unwrap_or(0) >= 1,
        "listener 未记录会话: {v}"
    );
    let v = run(&ex, "listener_stop", json!({"name": "tcp-test"})).await;
    assert_eq!(v["stopped"], true, "{v}");

    // ---------- 网络 / 代理 / 认证 / 流量 / LLM ----------
    let v = run(&ex, "net_context", json!({})).await;
    assert!(v["publicBaseUrl"].is_string(), "{v}");
    state
        .db
        .insert(
            "biz_proxy",
            &[
                ("url", json!("http://127.0.0.1:7890")),
                ("kind", json!("http")),
                ("source", json!("manual")),
                ("status", json!("ok")),
                ("latency_ms", json!(35)),
                ("fail_count", json!(0)),
                ("enabled", json!(1)),
                ("last_check", json!(now_string())),
                ("remark", json!("测试代理")),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    let v = run(&ex, "proxy_status", json!({})).await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 1, "{v}");
    let v = run(&ex, "proxy_report", json!({})).await;
    assert_eq!(v["enabled"].as_i64().unwrap_or(0), 1, "{v}");
    // 清理测试代理，避免后续真实请求被路由到未监听的 127.0.0.1:7890
    state
        .db
        .execute(
            "DELETE FROM biz_proxy WHERE url = 'http://127.0.0.1:7890'",
            &[],
        )
        .unwrap();
    let cred_id = state
        .db
        .insert(
            "biz_credential",
            &[
                ("task_id", json!(tid)),
                ("name", json!("测试凭据")),
                ("role", json!("basic")),
                ("username", json!("alice")),
                (
                    "secret",
                    json!(seal_secret(state.config.jwt_secret.as_bytes(), "s3cret")),
                ),
                ("login_url", json!(format!("{target}/auth-check"))),
                ("status", json!("active")),
                ("remark", json!("")),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let v = run(
        &ex,
        "auth_request",
        json!({"url": format!("{target}/auth-check"), "credential_id": cred_id}),
    )
    .await;
    let body = v["body"].as_str().unwrap_or("");
    assert!(
        body.contains("Basic"),
        "auth_request 未携带 Basic 认证头: {v}"
    );
    let auth_traffic = v["trafficId"].as_i64().unwrap();
    let v = run(&ex, "traffic_get", json!({"traffic_id": auth_traffic})).await;
    assert_eq!(v["trafficId"].as_i64().unwrap_or(0), auth_traffic, "{v}");
    let v = run(
        &ex,
        "traffic_blob",
        json!({"traffic_id": auth_traffic, "part": "both"}),
    )
    .await;
    assert!(
        v["respBody"]
            .as_str()
            .unwrap_or("")
            .contains("authorization"),
        "{v}"
    );
    let v = run(&ex, "list_llm_profiles", json!({})).await;
    assert!(v["profiles"].is_array(), "{v}");

    // ---------- 宿主环境 ----------
    let v = run(&ex, "hostenv_inventory", json!({})).await;
    assert!(v.is_object() && !v.as_object().unwrap().is_empty(), "{v}");
    let v = run(&ex, "hostenv_install", json!({"tool": "nmap"})).await;
    let host_job = v["jobId"].as_i64().unwrap();
    assert!(host_job > 0, "{v}");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let v = run(&ex, "hostenv_job", json!({"job_id": host_job})).await;
    assert_eq!(v["jobId"].as_i64().unwrap_or(0), host_job, "{v}");

    // ---------- 白盒审计 ----------
    let v = run(&ex, "repo_map", json!({})).await;
    assert!(v["fileCount"].as_i64().unwrap_or(0) >= 2, "{v}");
    assert!(
        v["routeCandidates"]
            .as_array()
            .map(|a| a.iter().any(|r| r["route"] == "/search"))
            .unwrap_or(false),
        "repo_map 未识别路由: {v}"
    );
    let v = run(
        &ex,
        "taint_spec",
        json!({"sources": ["request.args.get(...)"], "sinks": ["eval(...)"], "sanitizers": ["shlex.quote(...)"], "language": "python"}),
    )
    .await;
    assert!(
        v["yaml"].as_str().unwrap_or("").contains("mode: taint"),
        "{v}"
    );
    let v = run(&ex, "sast_scan", json!({"timeout_s": 30})).await;
    assert!(v.get("available").is_some(), "{v}");
    let v = run(
        &ex,
        "code_trace",
        json!({"sink": "eval\\(", "source": "request"}),
    )
    .await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 1, "{v}");
    assert_eq!(v["hits"][0]["sourceMatched"], true, "{v}");
    let v = run(
        &ex,
        "patch_variants",
        json!({"diff": "--- a/app.py\n+++ b/app.py\n@@ -1,3 +1,4 @@\n def handler():\n+    eval(request.args['x'])\n+    run_query(user_input)\n"}),
    )
    .await;
    assert!(v["addedLineCount"].as_i64().unwrap_or(0) >= 2, "{v}");
    assert!(
        v["functions"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "{v}"
    );

    // ---------- 技能 / MCP / 自定义工具 ----------
    let v = run(&ex, "create_skill", json!({"name": "test-skill-ext", "category": "test", "description": "验证技能", "content": "# playbook"})).await;
    let skill_id = v["skillId"].as_i64().unwrap();
    assert!(skill_id > 0, "{v}");
    let v = run(
        &ex,
        "update_skill_file",
        json!({"skill_id": skill_id, "content": "# updated playbook", "enabled": true}),
    )
    .await;
    assert_eq!(v["updated"], true, "{v}");
    let v = run(&ex, "create_mcp", json!({"name": "test-mcp", "transport": "stdio", "command": "echo", "args": ["hi"], "headers": {"X-Test": "1"}})).await;
    let mcp_id = v["serverId"].as_i64().unwrap();
    assert!(mcp_id > 0, "{v}");
    let v = run(
        &ex,
        "update_mcp",
        json!({"server_id": mcp_id, "enabled": false, "url": "http://127.0.0.1:9999/mcp"}),
    )
    .await;
    assert_eq!(v["updated"], true, "{v}");
    let v = run(&ex, "create_custom_tool", json!({"name": "test-custom-tool", "kind": "http", "definition": {"method": "GET", "url": "http://127.0.0.1/x"}})).await;
    let ctool_id = v["toolId"].as_i64().unwrap();
    assert!(ctool_id > 0, "{v}");
    let v = run(
        &ex,
        "update_custom_tool",
        json!({"tool_id": ctool_id, "description": "updated desc"}),
    )
    .await;
    assert_eq!(v["updated"], true, "{v}");

    // ---------- 工具目录完整性：覆盖原版 全部 114 个工具 ----------
    let specs = domain_tool_specs();
    let names: std::collections::HashSet<String> = specs
        .iter()
        .filter_map(|s| {
            s.pointer("/function/name")
                .and_then(|v| v.as_str())
                .map(|x| x.to_string())
        })
        .collect();
    let required = [
        "add_company_scope",
        "add_hint",
        "add_intent",
        "add_task_hint",
        "add_task_scope",
        "api_contract",
        "audit_finding",
        "auth_request",
        "bind_finding_traffic",
        "c2_events",
        "c2_listener_create",
        "c2_listener_start",
        "c2_listener_stop",
        "c2_payload",
        "c2_session_approve",
        "c2_sessions",
        "c2_task",
        "c2_task_approve",
        "c2_task_cancel",
        "c2_tasks",
        "code_trace",
        "create_custom_tool",
        "create_mcp",
        "create_skill",
        "delete_assets_by_host",
        "diff_responses",
        "evidence_check",
        "expand_digest",
        "get_finding_retest_context",
        "get_finding_traffic",
        "get_poc",
        "get_task_graph",
        "get_task_node_detail",
        "get_task_worker_trace",
        "get_vuln",
        "get_worker_output",
        "get_worker_trace",
        "goal_met",
        "graph_overview",
        "hostenv_install",
        "hostenv_inventory",
        "hostenv_job",
        "http_probe",
        "http_request",
        "insert_assets",
        "job_output",
        "job_start",
        "job_status",
        "job_stop",
        "js_audit",
        "kb_get",
        "kb_mark_used",
        "kb_search",
        "kill_work",
        "list_artifacts",
        "list_assets",
        "list_companies",
        "listener_sessions",
        "listener_start",
        "listener_stop",
        "list_facts",
        "list_findings",
        "list_goals",
        "list_llm_profiles",
        "list_task_findings",
        "list_tasks",
        "list_task_worker_traces",
        "list_untested_assets",
        "list_worker_traces",
        "miniapp_audit",
        "net_context",
        "node_detail",
        "oast_poll",
        "oast_token",
        "patch_variants",
        "pause_task",
        "payload_generate",
        "payload_list",
        "payload_scan",
        "poc_scaffold",
        "prove_goal",
        "proxy_report",
        "proxy_status",
        "read_output",
        "record_fact",
        "record_finding_retest_result",
        "repo_map",
        "report_finding",
        "retire_intent",
        "run_script",
        "sast_scan",
        "save_evidence",
        "save_script",
        "scan_with_nuclei",
        "search_all_worker_traces",
        "search_experience",
        "search_recent_critical",
        "search_task_worker_traces",
        "search_vulns",
        "session_login",
        "set_constraints",
        "set_goals",
        "spawn_task",
        "steer_work",
        "taint_spec",
        "traffic_blob",
        "traffic_get",
        "traffic_search",
        "triage_finding",
        "update_custom_tool",
        "update_finding_report",
        "update_mcp",
        "update_skill_file",
        "validate_finding",
    ];
    assert_eq!(required.len(), 114, "原版工具清单应为 114 个");
    for name in required {
        assert!(names.contains(name), "缺少原版工具: {name}");
    }

    // ---------- Decepticon 移植：Web/WAF 工具 + 技能 + 知识库 ----------
    for name in [
        "jwt_parse",
        "jwt_forge",
        "jwt_crack",
        "graphql_plan",
        "oauth_audit",
        "cookie_audit",
        "waf_detect",
        "waf_bypass_payload",
        "payload_library_search",
    ] {
        assert!(names.contains(name), "缺少 Decepticon 移植工具: {name}");
    }

    // JWT：伪造 HS256 → 解析 → 字典爆破回原密钥
    let v = run(
        &ex,
        "jwt_forge",
        json!({"claims_json": "{\"sub\":\"admin\",\"role\":\"admin\",\"exp\":9999999999}", "alg": "HS256", "secret": "s3cr3t-waf", "header_json": "{\"kid\":\"../../etc/passwd\"}"}),
    )
    .await;
    let token = v["token"].as_str().unwrap().to_string();
    assert_eq!(v["alg"], "HS256", "{v}");
    let v = run(&ex, "jwt_parse", json!({"token": token})).await;
    assert_eq!(v["claims"]["sub"], "admin", "{v}");
    assert_eq!(v["header"]["alg"], "HS256", "{v}");
    assert!(
        v["findings"]
            .as_array()
            .map(|a| a.iter().any(|f| f.as_str().unwrap_or("").contains("kid")))
            .unwrap_or(false),
        "{v}"
    );
    let v = run(
        &ex,
        "jwt_crack",
        json!({"token": token, "wordlist": "foo\nbar\ns3cr3t-waf\nbaz"}),
    )
    .await;
    assert_eq!(v["cracked"], true, "{v}");
    assert_eq!(v["secret"], "s3cr3t-waf", "{v}");
    let v = run(
        &ex,
        "jwt_forge",
        json!({"claims_json": "{\"sub\":\"admin\"}", "alg": "none"}),
    )
    .await;
    let v = run(
        &ex,
        "jwt_parse",
        json!({"token": v["token"].as_str().unwrap()}),
    )
    .await;
    assert!(
        v["findings"]
            .as_array()
            .map(|a| a
                .iter()
                .any(|f| f.as_str().unwrap_or("").contains("alg=none")))
            .unwrap_or(false),
        "{v}"
    );

    // GraphQL 内省计划：IDOR 候选与自动生成查询
    let introspection = json!({
        "data": {"__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {"name": "Query", "fields": [
                    {"name": "user", "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}], "type": {"kind": "OBJECT", "name": "User"}},
                    {"name": "users", "args": [], "type": {"kind": "LIST", "name": null, "ofType": {"kind": "OBJECT", "name": "User"}}}
                ]},
                {"name": "Mutation", "fields": []},
                {"name": "User", "fields": [
                    {"name": "id", "type": {"kind": "SCALAR", "name": "ID"}},
                    {"name": "email", "type": {"kind": "SCALAR", "name": "String"}}
                ]}
            ]
        }}
    });
    let v = run(
        &ex,
        "graphql_plan",
        json!({"introspection_json": introspection.to_string()}),
    )
    .await;
    assert_eq!(v["query_count"].as_i64().unwrap_or(0), 2, "{v}");
    let idor = v["idor_candidates"].as_array().cloned().unwrap_or_default();
    assert!(
        idor.iter().any(|c| c["field"] == "user"),
        "未识别 IDOR 候选: {v}"
    );
    assert!(
        idor[0]["sample_query"]
            .as_str()
            .unwrap_or("")
            .contains("user"),
        "{v}"
    );

    // OAuth 回调审计
    let v = run(
        &ex,
        "oauth_audit",
        json!({
            "callback_url": "https://app.example/cb?code=abc123&state=short",
            "initial_request_url": "https://as.example/authorize?response_type=token&scope=openid%20*&state=short&redirect_uri=https%3A%2F%2Fapp.example%2Fcb",
            "public_client": true
        }),
    )
    .await;
    assert!(v["count"].as_i64().unwrap_or(0) >= 3, "{v}");
    let ids: Vec<String> = v["findings"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|f| f["id"].as_str().map(|s| s.to_string()))
        .collect();
    for id in [
        "oauth.implicit-flow",
        "oidc.nonce-missing",
        "oauth.pkce-missing",
    ] {
        assert!(ids.iter().any(|x| x == id), "缺少 {id}: {v}");
    }

    // Cookie 审计：框架指纹 + 弱标志
    let v = run(
        &ex,
        "cookie_audit",
        json!({"name": "sessionid", "value": "abc123", "secure": false, "http_only": false, "same_site": "None"}),
    )
    .await;
    assert_eq!(v["framework"], "Django", "{v}");
    assert!(
        v["findings"].as_array().map(|a| a.len()).unwrap_or(0) >= 3,
        "{v}"
    );

    // WAF 指纹（离线响应头/拦截页）
    let v = run(
        &ex,
        "waf_detect",
        json!({
            "headers": {"Server": "cloudflare", "CF-RAY": "8abc1234-SJC", "Content-Type": "text/html"},
            "status": 403,
            "body": "<title>Attention Required! | Cloudflare</title>"
        }),
    )
    .await;
    assert_eq!(v["blocked"], true, "{v}");
    assert!(
        v["vendors"]
            .as_array()
            .map(|a| a.iter().any(|x| x["vendor"] == "Cloudflare"))
            .unwrap_or(false),
        "未识别 Cloudflare: {v}"
    );
    assert!(
        v["next_steps"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "{v}"
    );

    // WAF 绕过变体生成
    let v = run(
        &ex,
        "waf_bypass_payload",
        json!({"vuln_class": "sqli", "payload": "1' UNION SELECT 1,2--", "level": "medium"}),
    )
    .await;
    assert!(v["count"].as_i64().unwrap_or(0) >= 8, "{v}");
    assert!(
        v["http_layer_hints"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "{v}"
    );
    let v = run(&ex, "waf_bypass_payload", json!({"vuln_class": "ssrf"})).await;
    assert!(v["count"].as_i64().unwrap_or(0) >= 5, "{v}");

    // Payload 库检索
    let v = run(
        &ex,
        "payload_library_search",
        json!({"vuln_class": "waf", "limit": 5}),
    )
    .await;
    assert!(v["total"].as_i64().unwrap_or(0) >= 8, "{v}");
    assert_eq!(
        v["results"].as_array().map(|a| a.len()).unwrap_or(0),
        5,
        "{v}"
    );

    // 移植技能与知识库可检索
    let v = run(&ex, "load_skill", json!({"name": "waf-bypass"})).await;
    assert!(
        v["content"].as_str().unwrap_or("").contains("WAF"),
        "waf-bypass 技能内容缺失"
    );
    let v = run(&ex, "load_skill", json!({"name": "web-waf-detection"})).await;
    assert!(
        v["content"].as_str().unwrap_or("").contains("WAF"),
        "web-waf-detection 技能内容缺失"
    );
    let v = run(&ex, "load_skill", json!({"query": "WAF 绕过"})).await;
    assert!(
        v["matches"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "技能检索 WAF 无结果: {v}"
    );
    let v = run(&ex, "kb_search", json!({"query": "WAF 绕过"})).await;
    assert!(v["hits"].as_i64().unwrap_or(0) >= 1, "{v}");
    assert!(
        v["rows"]
            .as_array()
            .map(|a| a
                .iter()
                .any(|r| r["title"].as_str().unwrap_or("").contains("WAF")))
            .unwrap_or(false),
        "{v}"
    );

    // ---------- Sherlock 移植 + OSINT 画像 + 定向弱口令 ----------
    for name in [
        "sherlock_search",
        "osint_profile",
        "weak_password_generate",
        "weak_password_test",
    ] {
        assert!(names.contains(name), "缺少 OSINT 工具: {name}");
    }

    // Sherlock 513 站点清单已内嵌：默认全量检索（仅指定 sites 过滤，1 个站点即可完成真实请求）
    let v = run(
        &ex,
        "sherlock_search",
        json!({"username": "alice_dev", "sites": ["GitHub"], "timeout_s": 8}),
    )
    .await;
    assert_eq!(v["sites_total"].as_i64().unwrap_or(0), 513, "{v}");
    assert_eq!(v["sites_selected"].as_i64().unwrap_or(0), 1, "{v}");

    // 本地 mock 站点验证 CLAIMED / AVAILABLE(status_code) / AVAILABLE(message) / WAF / response_url
    let custom_sites = json!([
        {"name": "MockGH", "url": format!("{target}/gh/{{}}"), "urlMain": target, "errorType": ["status_code"], "errorCode": [404]},
        {"name": "MockFree", "url": format!("{target}/free/{{}}"), "urlMain": target, "errorType": ["status_code"], "errorCode": [404]},
        {"name": "MockMsg", "url": format!("{target}/msg/{{}}"), "urlMain": target, "errorType": ["message"], "errorMsg": ["User not found"]},
        {"name": "MockWaf", "url": format!("{target}/waf/{{}}"), "urlMain": target, "errorType": ["status_code"], "errorCode": [404], "request_method": "GET"},
        {"name": "MockRedir", "url": format!("{target}/redir/{{}}"), "urlMain": target, "errorType": ["response_url"]}
    ]);
    let v = run(
        &ex,
        "sherlock_search",
        json!({"username": "alice_dev", "custom_sites": custom_sites, "include_all": true, "timeout_s": 8}),
    )
    .await;
    assert_eq!(v["found_count"].as_i64().unwrap_or(0), 2, "{v}");
    assert_eq!(v["waf_count"].as_i64().unwrap_or(0), 1, "{v}");
    assert_eq!(v["available_count"].as_i64().unwrap_or(0), 2, "{v}");
    let found_sites: Vec<String> = v["found"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|f| f["site"].as_str().map(|s| s.to_string()))
        .collect();
    assert!(
        found_sites.iter().any(|s| s == "MockGH") && found_sites.iter().any(|s| s == "MockRedir"),
        "Sherlock CLAIMED 判定错误: {v}"
    );
    assert!(
        v["waf"]
            .as_array()
            .map(|a| a.iter().any(|w| w["site"] == "MockWaf"))
            .unwrap_or(false),
        "Sherlock WAF 指纹未命中: {v}"
    );
    let all_status: Vec<(String, String)> = v["results"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|r| {
            (
                r["site"].as_str().unwrap_or("").to_string(),
                r["status"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    assert!(
        all_status
            .iter()
            .any(|(s, st)| s == "MockFree" && st == "AVAILABLE")
            && all_status
                .iter()
                .any(|(s, st)| s == "MockMsg" && st == "AVAILABLE"),
        "Sherlock AVAILABLE 判定错误: {all_status:?}"
    );

    // 邮箱/用户名派生查询
    let v = run(
        &ex,
        "sherlock_search",
        json!({"username": "alice.wang+tag@example.com", "custom_sites": custom_sites, "timeout_s": 8}),
    )
    .await;
    let queries: Vec<String> = v["queries"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|q| q.as_str().map(|s| s.to_string()))
        .collect();
    assert!(
        queries.iter().any(|q| q == "alice.wang") && queries.iter().any(|q| q == "alicewang"),
        "邮箱派生用户名错误: {queries:?}"
    );

    // OSINT 画像：社交检索 → 主页抓取 → 画像/习惯/口令线索 → 落库 evidence + 图谱节点
    let (_raw_profile, profile) = run_wrapped(
        &ex,
        "osint_profile",
        json!({
            "username": "alice_dev",
            "email": "alice@example.com",
            "phone": "13800138000",
            "name": "Alice 王",
            "pinyin": "wangali",
            "birthday": "1990-05-20",
            "location": "北京",
            "company": "星河科技",
            "keywords": ["摄影", "旅行"],
            "custom_sites": custom_sites,
            "web_search": false,
            "timeout_s": 8
        }),
    )
    .await;
    assert!(
        profile["account_count"].as_i64().unwrap_or(0) >= 2,
        "{profile}"
    );
    assert!(
        profile["platforms"]
            .as_array()
            .map(|a| a.iter().any(|p| p == "MockGH"))
            .unwrap_or(false),
        "未命中 MockGH: {profile}"
    );
    assert!(
        profile["evidenceId"].as_i64().unwrap_or(0) > 0,
        "画像未落库 evidence: {profile}"
    );
    assert!(profile["nodeId"].as_i64().unwrap_or(0) > 0, "{profile}");
    assert!(
        profile["profile_snippets"]
            .as_array()
            .map(|a| a
                .iter()
                .any(|s| s["site"] == "MockGH"
                    && s["snippet"].as_str().unwrap_or("").contains("摄影")))
            .unwrap_or(false),
        "主页简介未提取: {profile}"
    );
    assert!(
        profile["habits"]
            .as_array()
            .map(|a| a
                .iter()
                .any(|h| h["habit"].as_str().unwrap_or("").contains("兴趣：摄影")))
            .unwrap_or(false),
        "习惯画像未提取兴趣: {profile}"
    );
    assert!(
        profile["risk_signals"]
            .as_array()
            .map(|a| a.iter().any(|r| r["signal"] == "公开联系方式暴露"))
            .unwrap_or(false),
        "风险信号未识别联系方式暴露: {profile}"
    );
    assert!(
        profile["password_clues"]["usernames"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
            && profile["password_clues"]["birth_dates"]
                .as_array()
                .map(|a| !a.is_empty())
                .unwrap_or(false),
        "口令线索缺失: {profile}"
    );
    let ev_id = profile["evidenceId"].as_i64().unwrap();
    let ev = state
        .db
        .query_one(
            "SELECT kind, title, content FROM biz_evidence WHERE evidence_id = $1",
            &[json!(ev_id)],
        )
        .unwrap()
        .expect("画像 evidence 不存在");
    assert_eq!(ev["kind"], "fact", "{ev}");
    assert!(
        ev["content"]
            .as_str()
            .unwrap_or("")
            .contains("password_clues"),
        "{ev}"
    );

    // 定向弱口令生成：画像驱动，包含姓名/拼音/年份/常见弱口令基线
    let v = run(
        &ex,
        "weak_password_generate",
        json!({"profile": profile, "birthday": "1990-05-20", "include_common": true, "max_candidates": 300}),
    )
    .await;
    let candidates: Vec<String> = v["candidates"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|c| c.as_str().map(|s| s.to_string()))
        .collect();
    assert!(candidates.len() >= 50, "候选数量过少: {}", candidates.len());
    assert!(
        candidates
            .iter()
            .any(|c| c.to_lowercase().contains("alice")),
        "缺少用户名/姓名派生候选"
    );
    assert!(
        candidates.iter().any(|c| c.contains("1990")),
        "缺少出生年份派生候选"
    );
    assert!(
        candidates.iter().any(|c| c == "123456"),
        "缺少常见弱口令基线"
    );

    // 弱口令授权测试：命中后凭据加密入库、明文不回显、evidence/traffic 落库
    let (raw_test, hit) = run_wrapped(
        &ex,
        "weak_password_test",
        json!({
            "login_url": format!("{target}/login"),
            "username": "alice",
            "passwords": ["wrongpass1", "Alice1990"],
            "mode": "form",
            "delay_ms": 0,
            "timeout_s": 8
        }),
    )
    .await;
    assert_eq!(hit["success"], true, "{hit}");
    assert_eq!(hit["matched_user"], "alice", "{hit}");
    assert_eq!(hit["matched_index"].as_i64().unwrap_or(-1), 1, "{hit}");
    assert_eq!(hit["matched_mask"], "Al***90", "{hit}");
    let cred_id = hit["credential_id"].as_i64().unwrap_or(0);
    assert!(cred_id > 0, "命中凭据未入库: {hit}");
    assert!(hit["evidence_id"].as_i64().unwrap_or(0) > 0, "{hit}");
    assert!(
        !raw_test.contains("Alice1990"),
        "弱口令测试输出回显了明文口令: {raw_test}"
    );
    let cred = state
        .db
        .query_one(
            "SELECT username, secret, role, status FROM biz_credential WHERE credential_id = $1",
            &[json!(cred_id)],
        )
        .unwrap()
        .expect("弱口令凭据不存在");
    assert_eq!(cred["username"], "alice", "{cred}");
    assert_eq!(cred["role"], "weak-password", "{cred}");
    let secret = cred["secret"].as_str().unwrap_or("");
    assert!(
        !secret.is_empty() && !secret.contains("Alice1990"),
        "凭据明文未加密: {cred}"
    );
    // 命中的加密凭据可直接用于 session_login 复现（login_url 取自凭据记录）
    let (_raw_sess, sess) =
        run_wrapped(&ex, "session_login", json!({"credential_id": cred_id})).await;
    assert!(sess["trafficId"].as_i64().unwrap_or(0) > 0, "{sess}");
    assert_eq!(sess["success"], true, "{sess}");

    // 锁定保护：检测到锁定/验证码关键词立即停止
    let (_raw_lock, lock) = run_wrapped(
        &ex,
        "weak_password_test",
        json!({
            "login_url": format!("{target}/login-lock"),
            "username": "alice",
            "passwords": ["p1", "p2", "p3", "p4"],
            "delay_ms": 0,
            "timeout_s": 8
        }),
    )
    .await;
    assert_eq!(lock["success"], false, "{lock}");
    assert_eq!(lock["attempts_total"].as_i64().unwrap_or(0), 1, "{lock}");
    assert!(
        lock["stopped_reason"]
            .as_str()
            .unwrap_or("")
            .contains("lockout"),
        "锁定保护未触发: {lock}"
    );

    // OSINT 技能与知识库可检索
    let v = run(&ex, "load_skill", json!({"name": "osint-profiler"})).await;
    assert!(
        v["content"].as_str().unwrap_or("").contains("OSINT"),
        "osint-profiler 技能内容缺失"
    );
    let v = run(&ex, "load_skill", json!({"name": "targeted-weak-password"})).await;
    assert!(
        v["content"].as_str().unwrap_or("").contains("弱口令"),
        "targeted-weak-password 技能内容缺失"
    );
    let v = run(&ex, "kb_search", json!({"query": "用户画像"})).await;
    assert!(v["hits"].as_i64().unwrap_or(0) >= 1, "{v}");
    let v = run(&ex, "kb_search", json!({"query": "Sherlock"})).await;
    assert!(
        v["rows"]
            .as_array()
            .map(|a| a
                .iter()
                .any(|r| r["title"].as_str().unwrap_or("").contains("Sherlock")))
            .unwrap_or(false),
        "{v}"
    );

    let _ = dir;
}
