use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::json;

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

#[test]
fn seed_is_idempotent_and_complete() {
    let db = Db::connect(&test_dsn())
        .expect("connect PostgreSQL（请确认 RUOYI_TEST_PG_DSN 指向可用测试库）");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    seed_all(&db).unwrap(); // 幂等

    assert_eq!(db.count("sys_user", "", &[]).unwrap(), 2);
    assert_eq!(db.count("sys_role", "", &[]).unwrap(), 2);
    assert!(db.count("sys_menu", "", &[]).unwrap() > 100);
    assert_eq!(db.count("sys_dept", "", &[]).unwrap(), 10);
    assert_eq!(db.count("sys_post", "", &[]).unwrap(), 4);
    assert!(db.count("sys_dict_data", "", &[]).unwrap() >= 35);
    assert_eq!(db.count("sys_config", "", &[]).unwrap(), 7);
    assert_eq!(db.count("sys_notice", "", &[]).unwrap(), 2);
    let agent_count = db.count("biz_agent", "", &[]).unwrap();
    assert!(
        agent_count >= 4,
        "builtin agents should be >= 4, got {agent_count}"
    );
    for key in ["planner", "worker", "reporter", "mainagent"] {
        assert!(
            db.query_i64(
                "SELECT COUNT(*) FROM biz_agent WHERE agent_key = ?",
                &[json!(key)]
            )
            .unwrap()
                > 0,
            "missing builtin agent {key}"
        );
    }
    assert!(db.count("biz_intercept_rule", "", &[]).unwrap() >= 8);
    assert_eq!(db.count("biz_task", "", &[]).unwrap(), 1);
    assert_eq!(db.count("biz_finding", "", &[]).unwrap(), 2);
    assert_eq!(db.count("biz_report", "", &[]).unwrap(), 1);
    assert_eq!(db.count("biz_scope", "", &[]).unwrap(), 3);
    assert!(
        db.count("biz_skill", "", &[]).unwrap() >= 35,
        "builtin skills should be >= 35"
    );

    // 管理员口令与权限
    let auth = db.get_user_auth("admin").unwrap().unwrap();
    assert!(ruoyi_core::crypto::verify_password(
        "admin123",
        auth["password"].as_str().unwrap()
    ));
    assert!(db.user_is_admin(1).unwrap());
    assert_eq!(
        db.list_user_permissions(1).unwrap(),
        vec!["*:*:*".to_string()]
    );
    let perms = db.list_user_permissions(2).unwrap();
    assert!(perms.contains(&"business:task:list".to_string()));
    assert!(!perms.contains(&"*:*:*".to_string()));

    // 演示任务与中文报告
    let task = db.get_task(1).unwrap().unwrap();
    assert_eq!(task.status, "completed");
    let report = db.latest_report(1).unwrap().unwrap();
    assert!(report.content.contains("目标达成情况"));
    assert!(report.content.contains("用户查询接口水平越权"));
    assert_eq!(report.risk_level, "高危");

    let findings = db.list_findings_by_task(1).unwrap();
    assert_eq!(findings.len(), 2);
    assert!(findings[0].detail.contains("水平越权"));
    let stats = db.finding_stats(Some(1)).unwrap();
    assert_eq!(stats.high, 1);
    assert_eq!(stats.low, 1);

    let overview = db.dashboard_overview().unwrap();
    assert_eq!(overview["tasks"]["total"], 1);
    assert_eq!(overview["findings"]["total"], 2);

    // 自增序列已重置：新增记录不会与种子显式主键冲突
    let new_id = db
        .insert(
            "biz_task",
            &[
                ("task_name", serde_json::json!("序列测试任务")),
                ("target", serde_json::json!("http://127.0.0.1:8080")),
            ],
        )
        .unwrap();
    assert!(
        new_id > 1,
        "new task id should continue after seeded id, got {new_id}"
    );
    let new_goal = db
        .create_goal(&ruoyi_domain::Goal {
            task_id: new_id,
            title: "g".into(),
            ..Default::default()
        })
        .unwrap();
    assert!(
        new_goal >= 3,
        "new goal id should continue after seeded ids, got {new_goal}"
    );
}
