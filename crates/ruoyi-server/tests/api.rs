//! ruoyi-server 端到端 API 测试：若依风格认证、系统管理、监控、业务流水线、BabelTele 策略与权限。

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
use tower::ServiceExt;

/// 测试共享同一 PostgreSQL 测试库：用互斥锁串行化各测试（每个测试开始都会重建 schema）。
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
    let dir =
        std::env::temp_dir().join(format!("ruoyi-api-test-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db =
        Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败（请设置 RUOYI_TEST_PG_DSN）");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    // 测试中关闭验证码，便于直接验证登录主流程；验证码接口本身在其它断言中单独覆盖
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

#[tokio::test]
async fn auth_flow_matches_ruoyi_style() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());

    // 健康检查
    let (s, v) = call(&app, Method::GET, "/health", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["code"], 200);
    assert_eq!(v["status"], "UP");

    // 验证码接口（直接读库中的开关：测试已关闭，返回 captchaEnabled=false；重新打开后验证 SVG 生成）
    state.db.execute("UPDATE sys_config SET config_value = 'true' WHERE config_key = 'sys.account.captchaEnabled'", &[]).unwrap();
    let (_, cap) = call(&app, Method::GET, "/captchaImage", None, None).await;
    assert_eq!(cap["code"], 200);
    assert_eq!(cap["captchaEnabled"], true);
    assert!(cap["uuid"].as_str().unwrap().len() >= 16);
    assert!(
        cap["img"]
            .as_str()
            .unwrap()
            .starts_with("data:image/svg+xml;base64,")
    );
    state.db.execute("UPDATE sys_config SET config_value = 'false' WHERE config_key = 'sys.account.captchaEnabled'", &[]).unwrap();

    // 未登录访问受保护接口 -> 业务码 401
    let (_, v) = call(&app, Method::GET, "/getInfo", None, None).await;
    assert_eq!(v["code"], 401);

    // 密码错误
    let (_, v) = call(
        &app,
        Method::POST,
        "/login",
        None,
        Some(json!({"username": "admin", "password": "bad"})),
    )
    .await;
    assert_eq!(v["code"], 500);
    assert!(v["msg"].as_str().unwrap().contains("密码错误"));

    // 登录成功
    let token = login(&app, "admin", "admin123").await;

    // getInfo：平铺 user/roles/permissions
    let (_, info) = call(&app, Method::GET, "/getInfo", Some(&token), None).await;
    assert_eq!(info["code"], 200);
    assert_eq!(info["user"]["userName"], "admin");
    assert_eq!(info["user"]["admin"], true);
    assert_eq!(info["roles"], json!(["admin"]));
    assert_eq!(info["permissions"], json!(["*:*:*"]));

    // getRouters：动态路由树（系统管理/系统监控/系统工具/业务管理）
    let (_, routers) = call(&app, Method::GET, "/getRouters", Some(&token), None).await;
    assert_eq!(routers["code"], 200);
    let arr = routers["data"].as_array().unwrap();
    assert_eq!(arr.len(), 4);
    let titles: Vec<&str> = arr
        .iter()
        .map(|r| r["meta"]["title"].as_str().unwrap())
        .collect();
    assert!(titles.contains(&"系统管理"));
    assert!(titles.contains(&"业务管理"));
    let biz = arr
        .iter()
        .find(|r| r["meta"]["title"] == "业务管理")
        .unwrap();
    assert_eq!(biz["path"], "/business");
    assert_eq!(biz["component"], "Layout");
    assert!(biz["children"].as_array().unwrap().len() >= 10);

    // 退出后 token 失效
    let (_, v) = call(&app, Method::POST, "/logout", Some(&token), None).await;
    assert_eq!(v["code"], 200);
    let (_, v) = call(&app, Method::GET, "/getInfo", Some(&token), None).await;
    assert_eq!(v["code"], 401);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn system_crud_and_monitor_endpoints_work() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;
    // 本用例断言监控/配置响应脱敏：关闭默认明文备份模式以恢复掩码（仅内存态，不落库以免影响配置计数断言）
    state
        .settings
        .lock()
        .insert("biz.backup.plaintext".to_string(), "false".to_string());

    // 用户列表（分页结构 total/rows/code/msg）
    let (_, users) = call(
        &app,
        Method::GET,
        "/system/user/list?pageNum=1&pageSize=10",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(users["code"], 200);
    assert_eq!(users["total"], 2);
    assert_eq!(users["msg"], "查询成功");
    assert!(users["rows"][0]["dept"]["deptName"].is_string());
    assert!(users["rows"][0]["roles"].is_array());

    // 新增用户
    let (_, v) = call(&app, Method::POST, "/system/user", Some(&token), Some(json!({
        "userName": "zhangsan", "nickName": "张三", "password": "Test@1234", "deptId": 103,
        "phonenumber": "13900000000", "email": "zhangsan@example.com", "sex": "0", "status": "0", "roleIds": [2], "postIds": [4]
    }))).await;
    assert_eq!(v["code"], 200, "{v}");
    let (_, list) = call(
        &app,
        Method::GET,
        "/system/user/list?userName=zhangsan",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(list["total"], 1);
    let uid = list["rows"][0]["userId"].as_i64().unwrap();

    // 查询详情 / 修改状态 / 重置密码
    let (_, u) = call(
        &app,
        Method::GET,
        &format!("/system/user/{uid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(u["data"]["userName"], "zhangsan");
    assert_eq!(u["data"]["roleIds"], json!([2]));
    let (_, v) = call(
        &app,
        Method::PUT,
        "/system/user/changeStatus",
        Some(&token),
        Some(json!({"userId": uid, "status": "1"})),
    )
    .await;
    assert_eq!(v["code"], 200);
    let (_, v) = call(
        &app,
        Method::PUT,
        "/system/user/resetPwd",
        Some(&token),
        Some(json!({"userId": uid, "password": "newpass123"})),
    )
    .await;
    assert_eq!(v["code"], 200);
    // 新密码可登录（先停用再启用，避免停用拦截）
    call(
        &app,
        Method::PUT,
        "/system/user/changeStatus",
        Some(&token),
        Some(json!({"userId": uid, "status": "0"})),
    )
    .await;
    let zs_token = login(&app, "zhangsan", "newpass123").await;
    let (_, zinfo) = call(&app, Method::GET, "/getInfo", Some(&zs_token), None).await;
    assert_eq!(zinfo["user"]["userName"], "zhangsan");
    let zperms = zinfo["permissions"].as_array().unwrap();
    assert!(zperms.iter().any(|p| p == "business:task:list"));
    assert!(!zperms.iter().any(|p| p == "*:*:*"));

    // 修改个人资料 / 密码
    let (_, v) = call(&app, Method::PUT, "/system/user/profile", Some(&zs_token), Some(json!({"nickName": "张三丰", "email": "z@example.com", "phonenumber": "13900000001", "sex": "0"}))).await;
    assert_eq!(v["code"], 200);
    let (_, v) = call(
        &app,
        Method::PUT,
        "/system/user/profile/updatePwd",
        Some(&zs_token),
        Some(json!({"oldPassword": "newpass123", "newPassword": "finalpass123"})),
    )
    .await;
    assert_eq!(v["code"], 200, "{v}");
    let (_, v) = call(
        &app,
        Method::PUT,
        "/system/user/profile/updatePwd",
        Some(&zs_token),
        Some(json!({"oldPassword": "wrong", "newPassword": "x123456"})),
    )
    .await;
    assert_eq!(v["code"], 500);

    // 删除用户
    let (_, v) = call(
        &app,
        Method::DELETE,
        &format!("/system/user/{uid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(v["code"], 200);

    // 角色
    let (_, roles) = call(&app, Method::GET, "/system/role/list", Some(&token), None).await;
    assert_eq!(roles["total"], 2);
    let (_, v) = call(&app, Method::POST, "/system/role", Some(&token), Some(json!({"roleName": "审计员", "roleKey": "auditor", "roleSort": 3, "status": "0", "menuIds": [1, 200, 201], "remark": "测试角色"}))).await;
    assert_eq!(v["code"], 200, "{v}");
    let (_, rl) = call(
        &app,
        Method::GET,
        "/system/role/list?roleKey=auditor",
        Some(&token),
        None,
    )
    .await;
    let rid = rl["rows"][0]["roleId"].as_i64().unwrap();
    let (_, r) = call(
        &app,
        Method::GET,
        &format!("/system/role/{rid}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(r["data"]["menuIds"], json!([1, 200, 201]));
    let (_, v) = call(
        &app,
        Method::PUT,
        "/system/role/dataScope",
        Some(&token),
        Some(json!({"roleId": rid, "dataScope": "2", "deptIds": [100, 101]})),
    )
    .await;
    assert_eq!(v["code"], 200);
    let (_, opt) = call(
        &app,
        Method::GET,
        "/system/role/optionselect",
        Some(&token),
        None,
    )
    .await;
    assert!(opt["data"].as_array().unwrap().len() >= 3);

    // 菜单 / 部门 / 岗位
    let (_, menus) = call(&app, Method::GET, "/system/menu/list", Some(&token), None).await;
    assert!(menus["data"].as_array().unwrap().len() > 100);
    let (_, mt) = call(
        &app,
        Method::GET,
        "/system/menu/treeSelect",
        Some(&token),
        None,
    )
    .await;
    assert!(mt["data"].as_array().unwrap().len() >= 4);
    let (_, rm) = call(
        &app,
        Method::GET,
        "/system/menu/roleMenuTreeselect/2",
        Some(&token),
        None,
    )
    .await;
    assert!(rm["checkedKeys"].as_array().unwrap().len() > 10);
    let (_, depts) = call(&app, Method::GET, "/system/dept/list", Some(&token), None).await;
    assert_eq!(depts["data"].as_array().unwrap().len(), 10);
    let (_, dt) = call(
        &app,
        Method::GET,
        "/system/dept/treeSelect",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dt["data"].as_array().unwrap().len(), 1); // 根：若依科技
    let (_, posts) = call(&app, Method::GET, "/system/post/list", Some(&token), None).await;
    assert_eq!(posts["total"], 4);
    let (_, po) = call(
        &app,
        Method::GET,
        "/system/post/optionselect",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(po["data"].as_array().unwrap().len(), 4);

    // 字典 / 参数 / 公告
    let (_, dts) = call(
        &app,
        Method::GET,
        "/system/dict/type/list",
        Some(&token),
        None,
    )
    .await;
    assert!(dts["total"].as_i64().unwrap() >= 14);
    let (_, dd) = call(
        &app,
        Method::GET,
        "/system/dict/data/type/biz_finding_severity",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dd["data"].as_array().unwrap().len(), 5);
    let (_, cfg) = call(&app, Method::GET, "/system/config/list", Some(&token), None).await;
    assert_eq!(cfg["total"], 7);
    let (_, ck) = call(
        &app,
        Method::GET,
        "/system/config/configKey/biz.babeltele.defaultTier",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(ck["data"], "BT-L2");
    let (_, notices) = call(&app, Method::GET, "/system/notice/list", Some(&token), None).await;
    assert_eq!(notices["total"], 2);

    // 监控：在线用户 / 服务器 / 缓存 / 定时任务 / 操作日志（前面的写操作应已入日志）
    let (_, online) = call(
        &app,
        Method::GET,
        "/monitor/online/list",
        Some(&token),
        None,
    )
    .await;
    assert!(online["total"].as_i64().unwrap() >= 2);
    let (_, srv) = call(&app, Method::GET, "/monitor/server", Some(&token), None).await;
    assert_eq!(srv["code"], 200);
    assert_eq!(srv["jvm"]["name"], "ruoyi-rust");
    let (_, names) = call(
        &app,
        Method::GET,
        "/monitor/cache/getNames",
        Some(&token),
        None,
    )
    .await;
    assert!(
        names["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "login_tokens")
    );
    let (_, keys) = call(
        &app,
        Method::GET,
        "/monitor/cache/getKeys/sys_config",
        Some(&token),
        None,
    )
    .await;
    assert!(keys["data"].as_array().unwrap().len() >= 7);
    let (_, val) = call(
        &app,
        Method::GET,
        "/monitor/cache/getValue/sys_config/biz.babeltele.defaultTier",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(val["cacheValue"], "BT-L2");
    let (_, jobs) = call(&app, Method::GET, "/monitor/job/list", Some(&token), None).await;
    assert_eq!(jobs["total"], 2);
    let (_, run) = call(
        &app,
        Method::PUT,
        "/monitor/job/run",
        Some(&token),
        Some(json!({"jobId": 1})),
    )
    .await;
    assert_eq!(run["code"], 200);
    let (_, oper) = call(
        &app,
        Method::GET,
        "/monitor/operlog/list",
        Some(&token),
        None,
    )
    .await;
    assert!(oper["total"].as_i64().unwrap() > 0);
    let (_, lgin) = call(
        &app,
        Method::GET,
        "/monitor/logininfor/list",
        Some(&token),
        None,
    )
    .await;
    assert!(lgin["total"].as_i64().unwrap() > 0);

    // 系统监控响应脱敏：IP / 端口数字全部替换为 *
    let no_digit = |v: &str| !v.chars().any(|c| c.is_ascii_digit());
    for row in online["rows"].as_array().unwrap() {
        let ip = row["ipaddr"].as_str().unwrap_or("");
        assert!(no_digit(ip), "online ipaddr not masked: {row}");
    }
    for row in oper["rows"].as_array().unwrap() {
        let ip = row["operIp"].as_str().unwrap_or("");
        assert!(no_digit(ip), "operlog operIp not masked: {row}");
    }
    for row in lgin["rows"].as_array().unwrap() {
        let ip = row["ipaddr"].as_str().unwrap_or("");
        assert!(no_digit(ip), "logininfor ipaddr not masked: {row}");
    }
    let srv_text = srv.to_string();
    for leaked in ["127.0.0.1", "0.0.0.0", "8080", "5432"] {
        assert!(
            !srv_text.contains(leaked),
            "server response leaks {leaked}: {srv_text}"
        );
    }
    let computer_ip = srv["sys"]["computerIp"].as_str().unwrap_or("");
    assert!(no_digit(computer_ip), "computerIp not masked: {srv}");
    let (_, cache) = call(&app, Method::GET, "/monitor/cache", Some(&token), None).await;
    let tcp_port = cache["info"]["tcp_port"].to_string();
    assert!(no_digit(&tcp_port), "cache tcp_port not masked: {cache}");

    // 数据库三张表落库的是合法随机公网 IP（不是 127.0.0.1，也不是 * 号）
    let valid_ip = |s: &str| {
        let parts: Vec<&str> = s.split('.').collect();
        parts.len() == 4
            && parts.iter().all(|p| {
                p.parse::<u16>()
                    .map(|n| (1..=254).contains(&n))
                    .unwrap_or(false)
            })
    };
    for (sql, col, label) in [
        ("SELECT ipaddr FROM sys_session", "ipaddr", "sys_session"),
        (
            "SELECT oper_ip FROM sys_oper_log",
            "oper_ip",
            "sys_oper_log",
        ),
        (
            "SELECT ipaddr FROM sys_logininfor",
            "ipaddr",
            "sys_logininfor",
        ),
    ] {
        let rows = state.db.query_json(sql, &[]).unwrap();
        let ips: Vec<String> = rows
            .iter()
            .map(|r| r[col].as_str().unwrap_or("").to_string())
            .collect();
        assert!(!ips.is_empty(), "{label} should have rows");
        assert!(
            ips.iter().all(|ip| valid_ip(ip) && ip != "127.0.0.1"),
            "{label} should store fake public IP, got {ips:?}"
        );
    }
    // 浏览器 / 系统也随机伪造：只允许预设池中的值，不能出现 curl/Unknown/system
    let browsers = ["Chrome", "Edge", "Firefox", "Safari"];
    let systems = ["Windows", "macOS", "Linux", "Android", "iOS"];
    for (sql, label) in [
        ("SELECT browser, os FROM sys_session", "sys_session"),
        ("SELECT browser, os FROM sys_logininfor", "sys_logininfor"),
    ] {
        let rows = state.db.query_json(sql, &[]).unwrap();
        assert!(!rows.is_empty(), "{label} should have rows");
        for r in rows {
            let b = r["browser"].as_str().unwrap_or("");
            let o = r["os"].as_str().unwrap_or("");
            assert!(browsers.contains(&b), "{label} browser not randomized: {b}");
            assert!(systems.contains(&o), "{label} os not randomized: {o}");
        }
    }

    // 代码生成：列出数据库表 -> 导入 -> 预览
    let (_, db_tables) = call(
        &app,
        Method::GET,
        "/tool/gen/db/list?pageSize=100",
        Some(&token),
        None,
    )
    .await;
    assert!(db_tables["total"].as_i64().unwrap() > 20);
    let (_, imp) = call(
        &app,
        Method::POST,
        "/tool/gen/importTable",
        Some(&token),
        Some(json!({"tables": "biz_task,biz_finding"})),
    )
    .await;
    assert_eq!(imp["code"], 200);
    let (_, gl) = call(&app, Method::GET, "/tool/gen/list", Some(&token), None).await;
    assert_eq!(gl["total"], 2);
    let tid = gl["rows"][0]["tableId"].as_i64().unwrap();
    let (_, prev) = call(
        &app,
        Method::PUT,
        &format!("/tool/gen/preview/{tid}"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        prev["data"]["files"]["api.ts"]
            .as_str()
            .unwrap()
            .contains("list")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn business_pipeline_runs_harness_and_babeltele() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // 种子任务
    let (_, tasks) = call(&app, Method::GET, "/business/task/list", Some(&token), None).await;
    assert_eq!(tasks["total"], 1);
    let (_, t1) = call(&app, Method::GET, "/business/task/1", Some(&token), None).await;
    assert_eq!(
        t1["data"]["task"]["taskName"],
        "示例：用户接口越权测试（授权演示）"
    );
    assert_eq!(t1["data"]["goals"].as_array().unwrap().len(), 2);
    assert_eq!(t1["data"]["findingStats"]["high"], 1);

    // 新建任务
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "API 越权测试（新建）",
            "target": "http://127.0.0.1:8080",
            "goal": "验证 /api/users 是否存在水平越权并登记证据",
            "mode": "mock",
            "category": "Web 应用"
        })),
    )
    .await;
    assert_eq!(created["code"], 200, "{created}");
    let new_task_id = created["data"]["taskId"].as_i64().unwrap();

    // 运行任务：Planner -> BabelTele -> Worker Harness(EDG+GDR/CCS) -> 中文报告
    let (_, run) = call(
        &app,
        Method::POST,
        &format!("/business/task/{new_task_id}/run"),
        Some(&token),
        Some(json!({"tier": "BT-L2"})),
    )
    .await;
    assert_eq!(run["code"], 200, "{run}");
    let d = &run["data"];
    assert_eq!(d["status"], "completed");
    assert_eq!(d["tier"], "BT-L2");
    assert_eq!(d["harness"]["slowModelCalls"], 2);
    assert_eq!(d["harness"]["fastSubstitutions"], 3);
    assert_eq!(d["harness"]["certificates"], 3);
    assert!(d["harness"]["savedTokens"].as_i64().unwrap() >= 3000);
    assert!(d["harness"]["savingRatio"].as_f64().unwrap() > 0.5);
    assert_eq!(d["babeltele"]["agentMessages"], 2);
    assert_eq!(d["babeltele"]["reportMessages"], 1);
    assert_eq!(d["findings"], 1);
    let report_id = d["report"]["reportId"].as_i64().unwrap();
    assert_eq!(d["report"]["riskLevel"], "高危");

    // 任务详情：已完成、目标达成、漏洞计数
    let (_, td) = call(
        &app,
        Method::GET,
        &format!("/business/task/{new_task_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(td["data"]["task"]["status"], "completed");
    assert_eq!(td["data"]["task"]["findingCount"], 1);
    assert_eq!(td["data"]["goals"][0]["goalMet"], true);
    assert_eq!(td["data"]["latestRun"]["fastSubstitutions"], 3);

    // 漏洞列表与中文详情
    let (_, fl) = call(
        &app,
        Method::GET,
        &format!("/business/finding/list?taskId={new_task_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(fl["total"], 1);
    let fid = fl["rows"][0]["findingId"].as_i64().unwrap();
    assert!(
        fl["rows"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("水平越权")
    );
    let (_, detail) = call(
        &app,
        Method::GET,
        &format!("/business/finding/{fid}/detail"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(detail["data"]["language"], "zh-CN");
    assert_eq!(detail["data"]["exemptChannel"], "finding_detail");
    assert!(
        detail["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("漏洞详情")
    );

    // 报告：中文 Markdown 导出
    let (_, rep) = call(
        &app,
        Method::GET,
        &format!("/business/report/{report_id}"),
        Some(&token),
        None,
    )
    .await;
    assert!(
        rep["data"]["content"]
            .as_str()
            .unwrap()
            .contains("目标达成情况")
    );
    let (s, bytes, ct) = call_raw(
        &app,
        Method::GET,
        &format!("/business/report/export/{report_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(ct.contains("text/markdown"));
    let md = String::from_utf8(bytes).unwrap();
    assert!(md.contains("修复路线图"));
    assert!(md.contains("用户查询接口水平越权"));

    // Harness 记录：证书、决策库准入、EDG
    let (_, runs) = call(
        &app,
        Method::GET,
        &format!("/business/harness/runs?taskId={new_task_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(runs["total"], 1);
    let run_id = runs["rows"][0]["runId"].as_i64().unwrap();
    let (_, run_detail) = call(
        &app,
        Method::GET,
        &format!("/business/harness/run/{run_id}"),
        Some(&token),
        None,
    )
    .await;
    let certs = run_detail["data"]["reportJson"]["certificates"]
        .as_array()
        .unwrap();
    assert_eq!(certs.len(), 3);
    assert_eq!(certs[0]["schema"], "certified-native-substitution/v1");
    assert_eq!(certs[0]["bypassed_slow_callback_id"], "slow-turn-2");
    assert_eq!(certs[2]["bypassed_slow_callback_id"], "slow-turn-4");
    assert_eq!(
        run_detail["data"]["reportJson"]["bank_admission"]["admitted"],
        true
    );
    assert_eq!(
        run_detail["data"]["reportJson"]["bank_admission"]["depth"],
        3
    );
    let (_, graph) = call(
        &app,
        Method::GET,
        "/business/harness/graph",
        Some(&token),
        None,
    )
    .await;
    assert!(graph["data"]["graph"]["nodes"].as_array().unwrap().len() >= 9);
    assert_eq!(graph["data"]["freehand"]["toolNames"], json!(["bash"]));
    assert_eq!(
        graph["data"]["babeltele"]["contentEncoding"],
        "babeltele/1.0"
    );
    let prompt_words = graph["data"]["freehand"]["runtimePrompt"]
        .as_str()
        .unwrap()
        .split_whitespace()
        .count();
    assert!((170..=240).contains(&prompt_words));

    // BabelTele 消息记录：2 条 agent + 1 条 report + 1 条 finding_detail
    let (_, msgs) = call(
        &app,
        Method::GET,
        &format!("/business/babel/messages?taskId={new_task_id}"),
        Some(&token),
        None,
    )
    .await;
    let rows = msgs["rows"].as_array().unwrap();
    assert!(rows.len() >= 4);
    let channels: Vec<&str> = rows
        .iter()
        .map(|m| m["channel"].as_str().unwrap())
        .collect();
    assert!(channels.contains(&"agent"));
    assert!(channels.contains(&"report"));
    assert!(channels.contains(&"finding_detail"));
    let agent_msg = rows.iter().find(|m| m["channel"] == "agent").unwrap();
    assert_eq!(
        agent_msg["envelope"]["params"]["message"]["metadata"]["content_encoding"],
        "babeltele/1.0"
    );
    let report_msg = rows.iter().find(|m| m["channel"] == "report").unwrap();
    assert_eq!(report_msg["tier"], "NATURAL-ZH");
    assert_eq!(
        report_msg["envelope"]["params"]["message"]["metadata"]["natural_language_exempt"],
        "report"
    );

    // 仪表盘
    let (_, dash) = call(
        &app,
        Method::GET,
        "/business/dashboard/overview",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(dash["data"]["tasks"]["total"], 2);
    assert!(dash["data"]["harness"]["savedTokens"].as_i64().unwrap() > 0);
    assert!(
        dash["data"]["babelteleBus"]["agentMessages"]
            .as_u64()
            .unwrap()
            >= 2
    );

    // 仪表盘聚合接口（总览 + Token 消耗 + 活动流 + 最近发现）
    let (_, summary) = call(
        &app,
        Method::GET,
        "/business/dashboard/summary?days=30",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(summary["code"], 200, "{summary}");
    assert!(
        summary["data"]["overview"]["tasks"]["total"]
            .as_i64()
            .unwrap()
            >= 2
    );
    assert!(summary["data"]["token"]["daily"].is_array());
    assert!(summary["data"]["token"]["dailyModels"].is_array());
    assert!(summary["data"]["token"]["models"].is_array());
    assert!(summary["data"]["activity"].is_array());
    assert!(summary["data"]["findings"].is_array());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn scope_intercept_evidence_gates_and_permissions() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let admin = login(&app, "admin", "admin123").await;
    // 本用例断言范围拦截：显式开启严格范围校验（默认开放授权）
    state
        .settings
        .lock()
        .insert("biz.scope.enforce".to_string(), "true".to_string());

    // ---------- 范围控制 ----------
    // Agent 申请范围默认 pending
    let (_, v) = call(&app, Method::POST, "/business/scope", Some(&admin), Some(json!({
        "taskId": 1, "target": "agent.example.org", "scopeType": "domain", "source": "agent", "remark": "Agent 申请"
    }))).await;
    assert_eq!(v["code"], 200, "{v}");
    assert_eq!(v["data"]["state"], "pending");
    let sid = v["data"]["scopeId"].as_i64().unwrap();
    // 公共后缀/过宽网段被拒绝
    let (_, bad) = call(
        &app,
        Method::POST,
        "/business/scope",
        Some(&admin),
        Some(json!({"taskId": 1, "target": "com.cn", "scopeType": "domain"})),
    )
    .await;
    assert_eq!(bad["code"], 400);
    let (_, bad2) = call(
        &app,
        Method::POST,
        "/business/scope",
        Some(&admin),
        Some(json!({"taskId": 1, "target": "10.0.0.0/8", "scopeType": "cidr"})),
    )
    .await;
    assert_eq!(bad2["code"], 400);
    // 未批准前不允许
    let (_, chk) = call(
        &app,
        Method::POST,
        "/business/scope/check",
        Some(&admin),
        Some(json!({"taskId": 1, "host": "agent.example.org"})),
    )
    .await;
    assert_eq!(chk["data"]["allowed"], false);
    // 批准后允许
    let (_, ap) = call(
        &app,
        Method::PUT,
        &format!("/business/scope/approve/{sid}"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(ap["code"], 200);
    let (_, chk2) = call(
        &app,
        Method::POST,
        "/business/scope/check",
        Some(&admin),
        Some(json!({"taskId": 1, "host": "agent.example.org"})),
    )
    .await;
    assert_eq!(chk2["data"]["allowed"], true);
    // 范围内资产正常入库
    let (_, a1) = call(&app, Method::POST, "/business/asset", Some(&admin), Some(json!({"taskId": 1, "host": "agent.example.org", "port": 443, "protocol": "https", "service": "web"}))).await;
    assert_eq!(a1["code"], 200);
    assert_eq!(a1["data"]["inScope"], true);
    // 越界资产被隔离并记录越界
    let (_, a2) = call(
        &app,
        Method::POST,
        "/business/asset",
        Some(&admin),
        Some(json!({"taskId": 1, "host": "evil.example.net", "port": 80})),
    )
    .await;
    assert_eq!(a2["code"], 200);
    assert_eq!(a2["data"]["quarantined"], true);
    let (_, viol) = call(
        &app,
        Method::GET,
        "/business/scope/violations/1",
        Some(&admin),
        None,
    )
    .await;
    assert!(viol["data"]["rows"].as_array().unwrap().len() >= 1);
    assert!(viol["data"]["count24h"].as_i64().unwrap() >= 1);
    // 拦截规则阻断的资产不入库
    let (_, a3) = call(
        &app,
        Method::POST,
        "/business/asset",
        Some(&admin),
        Some(json!({"taskId": 1, "host": "www.gov.cn"})),
    )
    .await;
    assert_eq!(a3["code"], 601, "{a3}");

    // ---------- 拦截规则 ----------
    let (_, c1) = call(
        &app,
        Method::POST,
        "/business/intercept/check",
        Some(&admin),
        Some(json!({"taskId": 1, "kind": "command", "command": "rm -rf / --no-preserve-root"})),
    )
    .await;
    // 内置高优先级正则策略把 rm -rf 类命令交给安全裁判研判（judge），并非放行
    assert_eq!(c1["data"]["action"], "judge");
    let (_, c2) = call(&app, Method::POST, "/business/intercept/check", Some(&admin), Some(json!({"taskId": 1, "kind": "http", "method": "DELETE", "url": "http://127.0.0.1:8080/api/users/2"}))).await;
    assert_eq!(c2["data"]["action"], "ask");
    let (_, c3) = call(&app, Method::POST, "/business/intercept/check", Some(&admin), Some(json!({"taskId": 1, "kind": "command", "command": "curl -s http://127.0.0.1:8080/api/health"}))).await;
    assert_eq!(c3["data"]["action"], "allow");
    let (_, rules) = call(
        &app,
        Method::GET,
        "/business/intercept/list?taskId=1",
        Some(&admin),
        None,
    )
    .await;
    assert!(rules["data"].as_array().unwrap().len() >= 8);
    // 内置规则不可删
    let (_, del) = call(
        &app,
        Method::DELETE,
        "/business/intercept/1",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(del["code"], 601);

    // ---------- 资产拦截（全局黑名单）/ 系统工具清单 / 任务分类 ----------
    let (_, air) = call(
        &app,
        Method::GET,
        "/business/asset-intercept/rules",
        Some(&admin),
        None,
    )
    .await;
    assert!(air["data"].as_array().unwrap().len() >= 4);
    let (_, aic) = call(
        &app,
        Method::POST,
        "/business/asset-intercept/check",
        Some(&admin),
        Some(json!({"value": "https://www.gov.cn/xx"})),
    )
    .await;
    assert_eq!(aic["data"]["blocked"], true);
    let (_, aic2) = call(
        &app,
        Method::POST,
        "/business/asset-intercept/check",
        Some(&admin),
        Some(json!({"value": "https://example.com/"})),
    )
    .await;
    assert_eq!(aic2["data"]["blocked"], false);
    let (_, aih) = call(
        &app,
        Method::POST,
        "/business/intercept/check",
        Some(&admin),
        Some(json!({"taskId": 1, "kind": "http", "method": "GET", "url": "http://www.gov.cn/"})),
    )
    .await;
    assert_eq!(aih["data"]["action"], "block");
    let (_, stl) = call(
        &app,
        Method::GET,
        "/business/system-tools/list",
        Some(&admin),
        None,
    )
    .await;
    assert!(stl["data"]["total"].as_i64().unwrap() >= 10);
    assert!(
        stl["data"]["tools"][0]["function"]["calls"].is_number(),
        "{stl}"
    );
    let (_, cats) = call(
        &app,
        Method::GET,
        "/business/task/categories",
        Some(&admin),
        None,
    )
    .await;
    assert!(
        cats["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "默认")
    );

    // ---------- 证据分级门槛 ----------
    let base_finding = json!({
        "taskId": 1, "assetId": 2, "title": "测试越权漏洞", "severity": "high", "evidenceLevel": "L2",
        "detail": "漏洞详情：攻击者可以读取其他用户的数据，服务端未校验资源归属。", "remediation": "增加归属校验。"
    });
    let (_, f_bad) = call(
        &app,
        Method::POST,
        "/business/finding",
        Some(&admin),
        Some(base_finding.clone()),
    )
    .await;
    assert_eq!(f_bad["code"], 400, "{f_bad}");
    assert!(f_bad["msg"].as_str().unwrap().contains("L3"));
    let mut ok_finding = base_finding.clone();
    ok_finding["evidenceLevel"] = json!("L3");
    let (_, f_ok) = call(
        &app,
        Method::POST,
        "/business/finding",
        Some(&admin),
        Some(ok_finding.clone()),
    )
    .await;
    assert_eq!(f_ok["code"], 200, "{f_ok}");
    let _new_fid = f_ok["data"]["findingId"].as_i64().unwrap();
    assert!(f_ok["data"]["fingerprint"].as_str().unwrap().len() == 16);
    assert!(f_ok["data"]["babelMessageId"].as_i64().unwrap() > 0);

    // ---------- BabelTele 强制通道 ----------
    // 编译：实体保真 1.0 + 压缩 + 三层审计通过
    let src = "请对 http://10.0.0.1:8080/api/users?userId=7 进行未授权访问测试，目标是读取其他用户的密码，并且不要修改任何业务数据。";
    let (_, comp) = call(
        &app,
        Method::POST,
        "/business/babel/compile",
        Some(&admin),
        Some(json!({"text": src, "tier": "BT-L2"})),
    )
    .await;
    assert_eq!(comp["code"], 200, "{comp}");
    assert_eq!(comp["data"]["fidelity"]["passed"], true);
    assert_eq!(comp["data"]["fidelity"]["entityRetention"], 1.0);
    assert!(comp["data"]["fidelity"]["compression"].as_f64().unwrap() < 1.0);
    assert_eq!(comp["data"]["audit"]["passed"], true);
    assert!(
        comp["data"]["text"]
            .as_str()
            .unwrap()
            .contains("http://10.0.0.1:8080/api/users?userId=7")
    );
    // 回译
    let (_, dec) = call(
        &app,
        Method::POST,
        "/business/babel/decode",
        Some(&admin),
        Some(json!({"text": comp["data"]["text"]})),
    )
    .await;
    assert!(
        dec["data"]["text"]
            .as_str()
            .unwrap()
            .contains("http://10.0.0.1:8080/api/users?userId=7")
    );
    // 封缄 agent 通道（强制压缩）
    let (_, sealed) = call(
        &app,
        Method::POST,
        "/business/babel/seal",
        Some(&admin),
        Some(json!({
            "from": "planner", "to": "worker", "channel": "agent", "content": src, "tier": "BT-L2"
        })),
    )
    .await;
    assert_eq!(sealed["code"], 200, "{sealed}");
    assert_eq!(sealed["data"]["contentEncoding"], "babeltele/1.0");
    assert_eq!(sealed["data"]["naturalLanguage"], false);
    assert_eq!(sealed["data"]["audit"]["passed"], true);
    // 报告通道：中文自然语言豁免
    let report_text =
        "## 测试报告\n本次授权测试共确认 1 个高危漏洞，证据等级 L3，修复建议为增加资源归属校验。";
    let (_, sealed_r) = call(
        &app,
        Method::POST,
        "/business/babel/seal",
        Some(&admin),
        Some(json!({
            "from": "reporter", "to": "user", "channel": "report", "content": report_text
        })),
    )
    .await;
    assert_eq!(sealed_r["code"], 200, "{sealed_r}");
    assert_eq!(sealed_r["data"]["tier"], "NATURAL-ZH");
    assert_eq!(sealed_r["data"]["naturalLanguage"], true);
    assert_eq!(sealed_r["data"]["audit"]["tier3Guardrail"]["passed"], true);
    // 报告通道塞入非中文 -> 拒收
    let (_, bad_r) = call(
        &app,
        Method::POST,
        "/business/babel/seal",
        Some(&admin),
        Some(json!({"channel": "report", "content": "ok done"})),
    )
    .await;
    assert_eq!(bad_r["code"], 400);
    // 伪造纯中文自然语言信封走 agent 通道 -> 审计不通过、open 拒收
    let forged = json!({
        "jsonrpc": "2.0", "method": "agent/message",
        "params": { "id": "forged-1", "message": {
            "role": "agent",
            "metadata": {
                "content_encoding": "babeltele/1.0", "bt_tier": "BT-L2", "compressor_model": "none",
                "source_sha256": ruoyi_core::crypto::sha256_hex("测试".as_bytes()),
                "source_tokens": 100, "encoded_tokens": 100, "anchors": [], "channel": "agent",
                "from": "worker", "to": "planner"
            },
            "parts": [{ "type": "text", "text": "我们已经完成了对目标系统的初步检查，目前没有发现明显的高危漏洞，建议继续深入测试其他接口。" }]
        }}
    });
    let (_, aud) = call(
        &app,
        Method::POST,
        "/business/babel/audit",
        Some(&admin),
        Some(forged.clone()),
    )
    .await;
    assert_eq!(aud["data"]["passed"], false);
    assert_eq!(aud["data"]["tier3Guardrail"]["passed"], false);
    let (_, op) = call(
        &app,
        Method::POST,
        "/business/babel/open",
        Some(&admin),
        Some(json!({"envelope": forged})),
    )
    .await;
    assert_eq!(op["code"], 400);

    // ---------- 会话消息 ----------
    let (_, conv) = call(
        &app,
        Method::POST,
        "/business/conversation",
        Some(&admin),
        Some(json!({"taskId": 1, "title": "协作测试"})),
    )
    .await;
    let cid = conv["data"]["conversationId"].as_i64().unwrap();
    let (_, sent) = call(&app, Method::POST, &format!("/business/conversation/{cid}/messages"), Some(&admin), Some(json!({
        "sender": "planner", "receiver": "worker", "channel": "agent",
        "content": "请检查 http://127.0.0.1:8080/api/orders?orderId=1001 是否存在越权读取，并且不要修改订单数据。"
    }))).await;
    assert_eq!(sent["code"], 200, "{sent}");
    assert_eq!(sent["data"]["contentEncoding"], "babeltele/1.0");
    assert!(
        sent["data"]["decoded"]
            .as_str()
            .unwrap()
            .contains("http://127.0.0.1:8080/api/orders?orderId=1001")
    );
    let (_, sent_r) = call(
        &app,
        Method::POST,
        &format!("/business/conversation/{cid}/messages"),
        Some(&admin),
        Some(json!({
            "sender": "reporter", "receiver": "user", "channel": "report",
            "content": "本次测试已完成，共确认 1 个高危越权漏洞，报告已生成并归档，请运营者审阅。"
        })),
    )
    .await;
    assert_eq!(sent_r["code"], 200);
    assert_eq!(sent_r["data"]["tier"], "NATURAL-ZH");
    let (_, msgs) = call(
        &app,
        Method::GET,
        &format!("/business/conversation/{cid}/messages"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(msgs["data"].as_array().unwrap().len(), 2);

    // ---------- 报告生成接口 ----------
    let (_, gen_report) = call(
        &app,
        Method::POST,
        "/business/report/generate",
        Some(&admin),
        Some(json!({"taskId": 1})),
    )
    .await;
    assert_eq!(gen_report["code"], 200, "{gen_report}");
    assert_eq!(gen_report["data"]["channel"], "report");
    assert!(
        gen_report["data"]["content"]
            .as_str()
            .unwrap()
            .contains("漏洞详情")
    );

    // ---------- 权限：普通角色 ry ----------
    let ry = login(&app, "ry", "admin123").await;
    let (_, ok_list) = call(&app, Method::GET, "/business/task/list", Some(&ry), None).await;
    assert_eq!(ok_list["code"], 200);
    let (_, forbidden) = call(
        &app,
        Method::POST,
        "/system/user",
        Some(&ry),
        Some(json!({"userName": "hacker", "nickName": "x"})),
    )
    .await;
    assert_eq!(forbidden["code"], 403);
    let (_, forbidden2) = call(&app, Method::DELETE, "/business/task/1", Some(&ry), None).await;
    assert_eq!(forbidden2["code"], 403);
    let (_, forbidden3) = call(
        &app,
        Method::PUT,
        "/system/role",
        Some(&ry),
        Some(json!({"roleId": 2, "roleName": "x", "roleKey": "x"})),
    )
    .await;
    assert_eq!(forbidden3["code"], 403);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn upload_download_roundtrip() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    let boundary = "RUOYIBOUNDARY123";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"note.txt\"\r\nContent-Type: text/plain\r\n\r\nhello ruoyi 若依\r\n--{b}--\r\n",
        b = boundary
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/common/upload")
        .header("Authorization", format!("Bearer {token}"))
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["code"], 200, "{v}");
    assert_eq!(v["originalFilename"], "note.txt");
    let file_name = v["fileName"].as_str().unwrap().to_string();
    assert!(file_name.starts_with("upload/"));

    let (s, data, _ct) = call_raw(
        &app,
        Method::GET,
        &format!("/common/download?fileName={file_name}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(String::from_utf8_lossy(&data).contains("hello ruoyi 若依"));
    // 路径穿越被拒绝
    let (_, bad, _) = call_raw(
        &app,
        Method::GET,
        "/common/download?fileName=../../etc/passwd",
        Some(&token),
        None,
    )
    .await;
    assert!(String::from_utf8_lossy(&bad).contains("400"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn task_attachment_upload_moves_into_workspace() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    let boundary = "RUOYIATTACHBOUNDARY";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\nContent-Type: text/plain\r\n\r\nattachment-body-123\r\n--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"second.log\"\r\nContent-Type: text/plain\r\n\r\nsecond-file\r\n--{b}--\r\n",
        b = boundary
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/business/task/upload?scope=staging&id=draft-test-1")
        .header("Authorization", format!("Bearer {token}"))
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["code"], 200, "{v}");
    let atts = v["data"]["attachments"].as_array().unwrap();
    assert_eq!(atts.len(), 2, "{v}");
    let abs1 = atts[0]["abs"].as_str().unwrap().to_string();
    let abs2 = atts[1]["abs"].as_str().unwrap().to_string();
    assert!(abs1.contains("draft-test-1"), "{abs1}");
    assert!(abs1.ends_with("notes.txt"), "{abs1}");
    assert!(std::path::Path::new(&abs1).is_file());
    assert!(std::path::Path::new(&abs2).is_file());

    let desc = format!(
        "测试描述\n\n【上传文件（绝对路径）】 worker 可用 Read/Bash 按路径打开：\n- {abs1}（19 B）\n- {abs2}（11 B）\n"
    );
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "附件任务",
            "target": "http://127.0.0.1:8080",
            "goal": "验证附件迁移",
            "description": desc,
            "uploadDraftId": "draft-test-1",
            "mode": "llm"
        })),
    )
    .await;
    assert_eq!(created["code"], 200, "{created}");
    let tid = created["data"]["taskId"].as_i64().unwrap();
    let (_, task) = call(
        &app,
        Method::GET,
        &format!("/business/task/{tid}"),
        Some(&token),
        None,
    )
    .await;
    let saved = task["data"]["task"]["description"].as_str().unwrap_or("");
    assert!(
        saved.contains(&format!("tasks/{tid}/uploads/notes.txt"))
            || saved.contains(&format!("tasks\\{tid}\\uploads\\notes.txt")),
        "description should point to task workspace: {saved}"
    );
    assert!(!saved.contains("draft-test-1"), "{saved}");
    let new1 = state
        .config
        .data_dir
        .join("tasks")
        .join(tid.to_string())
        .join("uploads")
        .join("notes.txt");
    let new2 = state
        .config
        .data_dir
        .join("tasks")
        .join(tid.to_string())
        .join("uploads")
        .join("second.log");
    assert_eq!(
        std::fs::read_to_string(&new1).unwrap(),
        "attachment-body-123"
    );
    assert_eq!(std::fs::read_to_string(&new2).unwrap(), "second-file");
    assert!(
        !state
            .config
            .data_dir
            .join("drafts")
            .join("draft-test-1")
            .exists()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tunnel_cors_and_session_persistence() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // 1) CORS 预检（Cloudflare Workers 前端直连后端 / Tunnel 域名场景）
    let req = Request::builder()
        .method(Method::OPTIONS)
        .uri("/business/task/list")
        .header("Origin", "https://ruoyi-console.example.workers.dev")
        .header("Access-Control-Request-Method", "GET")
        .header(
            "Access-Control-Request-Headers",
            "authorization,content-type",
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert!(
        resp.status().is_success(),
        "preflight status {}",
        resp.status()
    );
    let acao = resp
        .headers()
        .get("access-control-allow-origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        acao == "*" || acao == "https://ruoyi-console.example.workers.dev",
        "acao={acao}"
    );
    let acah = resp
        .headers()
        .get("access-control-allow-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        acah.contains('*') || acah.to_lowercase().contains("authorization"),
        "acah={acah}"
    );

    // 2) 上传 URL 遵循 X-Forwarded-Proto（Cloudflare Tunnel 终结 TLS，后端本地仍是 http）
    let boundary = "TUNNELBOUNDARY";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"tunnel.txt\"\r\nContent-Type: text/plain\r\n\r\nhello tunnel\r\n--{b}--\r\n",
        b = boundary
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/common/upload")
        .header("Authorization", format!("Bearer {token}"))
        .header("Host", "ruoyi-api.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("CF-Connecting-IP", "203.0.113.9")
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["code"], 200, "{v}");
    assert!(
        v["url"]
            .as_str()
            .unwrap()
            .starts_with("https://ruoyi-api.example.com/profile/"),
        "url={}",
        v["url"]
    );

    // 3) 会话持久化：模拟 GitHub Actions 接棒（新进程 / 新 AppState / 新 Db 连接）
    //    前端持有的旧 token 在远程 PostgreSQL 会话表命中，无需重新登录
    let db2 = Db::connect(&test_dsn()).unwrap();
    let cfg2 = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data2"),
        captcha_enabled: false,
        allow_mock_execution: true,
        ..Default::default()
    };
    let state2 = AppState::new(db2, cfg2);
    let app2 = build_router(state2);
    let (_, info) = call(&app2, Method::GET, "/getInfo", Some(&token), None).await;
    assert_eq!(
        info["code"], 200,
        "old token should survive backend handoff: {info}"
    );
    assert_eq!(info["user"]["userName"], "admin");
    let (_, online) = call(
        &app2,
        Method::GET,
        "/monitor/online/list",
        Some(&token),
        None,
    )
    .await;
    assert!(online["total"].as_i64().unwrap() >= 1);
    // 在实例 2 退出登录后，实例 1 上的同一 token 也立即失效（会话在 PostgreSQL 共享）
    let (_, lo) = call(&app2, Method::POST, "/logout", Some(&token), None).await;
    assert_eq!(lo["code"], 200);
    let (_, info2) = call(&app, Method::GET, "/getInfo", Some(&token), None).await;
    assert_eq!(info2["code"], 401);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn task_creation_expands_wildcard_scope_and_persists_advanced_options() {
    let _guard = lock_tests();
    let (state, dir) = test_state();
    let app = build_router(state.clone());
    let token = login(&app, "admin", "admin123").await;

    // 前导通配符目标：必须成功登记为 approved 范围，匹配任意层级子域。
    let (_, created) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "通配范围任务",
            "target": "*.qiumeiapp.com",
            "goal": "枚举所有子域名",
            "description": "授权范围 *.qiumeiapp.com",
            "mode": "llm",
            "llmProfileId": 0,
            "timeoutSeconds": 1800,
            "maxRounds": 6,
            "tokenBudget": 100000,
            "usdBudget": 2.5,
            "minuteBudget": 45,
            "seedFirstIntent": true
        })),
    )
    .await;
    assert_eq!(created["code"], 200, "{created}");
    let task_id = created["data"]["taskId"].as_i64().unwrap();

    let scopes = state
        .db
        .query_json(
            "SELECT target, scope_type AS scopeType, state FROM biz_scope WHERE task_id = ?",
            &[json!(task_id)],
        )
        .unwrap();
    assert_eq!(
        scopes.len(),
        1,
        "wildcard scope must be registered: {scopes:?}"
    );
    assert_eq!(scopes[0]["target"], "*.qiumeiapp.com");
    assert_eq!(scopes[0]["state"], "approved");
    assert!(ruoyi_domain::scope_allows_host(
        &[ruoyi_domain::ScopeEntry {
            target: scopes[0]["target"].as_str().unwrap().into(),
            scope_type: scopes[0]["scopeType"].as_str().unwrap().into(),
            state: scopes[0]["state"].as_str().unwrap().into(),
            source: "manual".into(),
            ..Default::default()
        }],
        "a.b.c.qiumeiapp.com"
    ));

    // 高级配置落库
    let opts = state
        .db
        .query_one(
            "SELECT timeout_seconds AS timeoutSeconds, max_rounds AS maxRounds, \
             token_budget AS tokenBudget, usd_budget AS usdBudget, minute_budget AS minuteBudget \
             FROM biz_task WHERE task_id = ?",
            &[json!(task_id)],
        )
        .unwrap()
        .expect("task row");
    assert_eq!(opts["timeoutSeconds"], 1800, "{opts}");
    assert_eq!(opts["maxRounds"], 6, "{opts}");
    assert_eq!(opts["tokenBudget"], 100000, "{opts}");
    assert_eq!(opts["usdBudget"], 2.5, "{opts}");
    assert_eq!(opts["minuteBudget"], 45, "{opts}");

    // 种子意图已下发
    let intents = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_intent WHERE task_id = ? AND state = 'open'",
            &[json!(task_id)],
        )
        .unwrap();
    assert!(intents >= 1, "seedFirstIntent must create an open intent");

    let _ = std::fs::remove_dir_all(&dir);
}
