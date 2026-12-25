//! 后台调度循环（常驻运营能力）：引擎并发队列、定时触发器、通知队列重试、自动 GC、
//! 流量保留清理、资产 DNS 补全、内置漏洞情报定时刷新。
//!
//! 由 `build_router` 末尾 `spawn_scheduler` 启动；间隔可用 `RUOYI_SCHEDULER_INTERVAL_SECS` 调整（默认 20s）。

use crate::engine::{drain_queue, record_activity};
use crate::state::AppState;
use ruoyi_core::time::{now_string, now_ts};
use serde_json::json;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub fn spawn_scheduler(state: AppState) {
    if state.scheduler_started.swap(true, Ordering::SeqCst) {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        loop {
            tick(&state).await;
            let secs = std::env::var("RUOYI_SCHEDULER_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(20)
                .clamp(2, 3600);
            tokio::time::sleep(Duration::from_secs(secs)).await;
        }
    });
}

/// 调度主节点租约 TTL（秒）：到期后其他实例可接管，避免多副本重复执行周期任务。
pub const LEADER_TTL_SECS: i64 = 45;

/// 尝试获取（或续期）调度主节点租约；仅持有者执行触发器/GC/清理/情报同步等周期任务。
pub fn try_acquire_leader(state: &AppState) -> bool {
    let now = now_ts();
    let expires = now + LEADER_TTL_SECS;
    let rows = state
        .db
        .execute(
            "INSERT INTO biz_scheduler_leader (name, owner, expires_at, update_time) VALUES ('scheduler', ?, ?, ?) ON CONFLICT (name) DO UPDATE SET owner = EXCLUDED.owner, expires_at = EXCLUDED.expires_at, update_time = EXCLUDED.update_time WHERE biz_scheduler_leader.expires_at < ? OR biz_scheduler_leader.owner = ?",
            &[json!(state.instance_id), json!(expires), json!(now_string()), json!(now), json!(state.instance_id)],
        )
        .unwrap_or(0);
    rows > 0
}

/// 查询当前调度主节点信息（供 scheduler/status 展示）。
pub fn leader_info(state: &AppState) -> serde_json::Value {
    let row = state
        .db
        .query_one("SELECT owner, expires_at AS expiresAt, update_time AS updateTime FROM biz_scheduler_leader WHERE name = 'scheduler'", &[])
        .ok()
        .flatten()
        .unwrap_or_else(|| json!({}));
    json!({
        "owner": row["owner"].as_str().unwrap_or(""),
        "expiresAt": row["expiresAt"].as_i64().unwrap_or(0),
        "updateTime": row["updateTime"].as_str().unwrap_or(""),
        "isLeader": row["owner"].as_str().map(|o| o == state.instance_id).unwrap_or(false),
        "ttlSeconds": LEADER_TTL_SECS
    })
}

/// 运行中任务租约续期 + 租约丢失检测（每 tick 调用一次，20s 内即可发现被其他实例接管的本地任务）。
pub fn lease_renew_once(state: &AppState) -> usize {
    let ids = state.engine.running_ids();
    let now = now_ts();
    for tid in &ids {
        let owner = state
            .db
            .query_one(
                "SELECT lease_owner AS o FROM biz_task WHERE task_id = ?",
                &[json!(tid)],
            )
            .ok()
            .flatten()
            .and_then(|r| r["o"].as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        if owner.is_empty() || owner == state.instance_id {
            let _ = state.db.execute(
                "UPDATE biz_task SET heartbeat_at = ?, lease_owner = ? WHERE task_id = ? AND status = 'running'",
                &[json!(now), json!(state.instance_id), json!(tid)],
            );
        } else {
            state.engine.stop(*tid);
            state.logs.push(
                "warn",
                "engine",
                &format!("任务 #{tid} 租约被实例 {owner} 接管，本地引擎已停止"),
            );
        }
    }
    ids.len()
}

/// 将内存日志缓冲批量落库（biz_app_log），返回本次写入条数；写入后把 db_id 回填到环形缓冲。
pub fn flush_logs(state: &AppState) -> usize {
    let items = state.logs.drain_pending(500);
    let mut n = 0usize;
    for it in items {
        let seq = it["seq"].as_u64().unwrap_or(0);
        match state.db.insert(
            "biz_app_log",
            &[
                ("seq", json!(seq as i64)),
                ("level", json!(it["level"].as_str().unwrap_or(""))),
                ("target", json!(it["target"].as_str().unwrap_or(""))),
                ("message", json!(it["message"].as_str().unwrap_or(""))),
                ("create_time", json!(it["time"].as_str().unwrap_or(""))),
            ],
        ) {
            Ok(id) => {
                state.logs.set_db_id(seq, id);
                n += 1;
            }
            Err(_) => {}
        }
    }
    n
}

/// 日志落库专用循环（约 1.5 秒一次），让 `/business/logs/history` 的历史游标及时可用。
pub fn spawn_log_flusher(state: AppState) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            flush_logs(&state);
        }
    });
}

/// 执行一次调度 tick（供后台循环与测试直接调用）。
/// 队列 drain / 租约续期 / 日志落库在每个实例执行（均为幂等）；周期任务仅由调度主节点执行。
pub async fn tick(state: &AppState) {
    drain_queue(state.clone()).await;
    lease_renew_once(state);
    flush_logs(state);
    if !try_acquire_leader(state) {
        return;
    }
    let retried = crate::routes::platform2::retry_queued_notifications(state).await;
    if retried > 0 {
        state.logs.push(
            "info",
            "scheduler",
            &format!("通知队列重试成功 {retried} 条"),
        );
    }
    let fired = run_scheduled_triggers(state);
    if fired > 0 {
        state
            .logs
            .push("info", "scheduler", &format!("定时触发器命中 {fired} 条"));
    }
    auto_gc(state);
    auto_retention(state);
    enrich_assets(state, 5).await;
    auto_intel_sync(state);
    auto_vulnintel_sync(state);
    check_alerts(state);
}

/// 运行告警：队列积压超过阈值（`biz.alert.queue_threshold`，0=关闭）或数据库健康检查失败时，
/// 写入告警记录并通过通知渠道发送（5 分钟节流，best-effort）。
pub fn check_alerts(state: &AppState) {
    let threshold = state
        .settings
        .lock()
        .get("biz.alert.queue_threshold")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let db_ok = state.db.query_i64("SELECT 1", &[]).is_ok();
    let qlen = state.engine_queue.lock().len() as i64;
    let mut alerts: Vec<String> = Vec::new();
    if !db_ok {
        alerts.push("数据库健康检查失败".into());
    }
    if threshold > 0 && qlen >= threshold {
        alerts.push(format!("引擎队列积压 {qlen} 个（阈值 {threshold}）"));
    }
    if alerts.is_empty() {
        return;
    }
    let recent_cutoff = (chrono::Local::now() - chrono::Duration::minutes(5))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let recent = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_cleanup_log WHERE kind = 'alert' AND create_time > ?",
            &[json!(recent_cutoff)],
        )
        .unwrap_or(0);
    if recent > 0 {
        return;
    }
    let msg = alerts.join("；");
    let _ = state.db.insert(
        "biz_cleanup_log",
        &[
            ("kind", json!("alert")),
            ("detail", json!(msg)),
            ("deleted", json!(0)),
            ("dry_run", json!(0)),
            ("create_by", json!("scheduler")),
            ("create_time", json!(now_string())),
        ],
    );
    state
        .logs
        .push("warn", "scheduler", &format!("运行告警：{msg}"));
    if tokio::runtime::Handle::try_current().is_ok() {
        let st = state.clone();
        let m = msg.clone();
        tokio::spawn(async move {
            let _ = crate::routes::platform2::dispatch_notifications(&st, 0, "ruoyi 运行告警", &m)
                .await;
        });
    }
}

/// 对运行中的任务评估 `schedule` 触发器（由 `evaluate_triggers` 按 last_fired_at + 间隔判定到期）。
pub fn run_scheduled_triggers(state: &AppState) -> usize {
    let tasks: Vec<i64> = state
        .db
        .query_json(
            "SELECT task_id AS taskId FROM biz_task WHERE status = 'running' AND archived = 0",
            &[],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r["taskId"].as_i64())
        .collect();
    if tasks.is_empty() {
        return 0;
    }
    let mut n = 0;
    for tid in tasks {
        n += crate::routes::p1::evaluate_triggers(state, tid, "schedule", "");
    }
    n
}

/// 自动 GC：`biz.auto_gc.enabled=true` 时按 `biz.auto_gc.days`（默认 30）清理，最多每 6 小时一次。
pub fn auto_gc(state: &AppState) -> bool {
    let en = state
        .settings
        .lock()
        .get("biz.auto_gc.enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !en {
        return false;
    }
    let days = state
        .settings
        .lock()
        .get("biz.auto_gc.days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(30);
    let recent_cutoff = (chrono::Local::now() - chrono::Duration::hours(6))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let recent = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_cleanup_log WHERE kind = 'gc' AND create_time > ?",
            &[json!(recent_cutoff)],
        )
        .unwrap_or(0);
    if recent > 0 {
        return false;
    }
    let (msg, _) = crate::routes::p1::run_gc(state, days, false, "scheduler");
    state
        .logs
        .push("info", "scheduler", &format!("自动 GC：{msg}"));
    true
}

/// 流量保留自动清理：`biz.traffic.retention_days > 0` 时执行，最多每 6 小时一次。
pub fn auto_retention(state: &AppState) -> bool {
    let days = state
        .settings
        .lock()
        .get("biz.traffic.retention_days")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    if days <= 0 {
        return false;
    }
    let recent_cutoff = (chrono::Local::now() - chrono::Duration::hours(6))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let recent = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_cleanup_log WHERE kind = 'traffic' AND create_time > ?",
            &[json!(recent_cutoff)],
        )
        .unwrap_or(0);
    if recent > 0 {
        return false;
    }
    let cutoff = (chrono::Local::now() - chrono::Duration::days(days))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let deleted = state
        .db
        .execute("DELETE FROM biz_traffic WHERE create_time < ? AND traffic_id NOT IN (SELECT traffic_id FROM biz_finding_traffic)", &[json!(cutoff)])
        .unwrap_or(0);
    let _ = state.db.insert(
        "biz_cleanup_log",
        &[
            ("kind", json!("traffic")),
            ("detail", json!(format!("auto cutoff={cutoff} days={days}"))),
            ("deleted", json!(deleted as i64)),
            ("dry_run", json!(0)),
            ("create_by", json!("scheduler")),
            ("create_time", json!(now_string())),
        ],
    );
    state.logs.push(
        "info",
        "scheduler",
        &format!("自动流量保留清理：删除 {deleted} 条（保留 {days} 天）"),
    );
    deleted > 0
}

/// 资产自动补全（对齐 `enrich`）：对缺少 IP 的域名资产做 DNS 解析并写回。
pub async fn enrich_assets(state: &AppState, limit: i64) {
    let en = state
        .settings
        .lock()
        .get("biz.enrich.enabled")
        .map(|v| v != "false")
        .unwrap_or(true);
    if !en {
        return;
    }
    let rows = state
        .db
        .query_json(
            "SELECT asset_id AS assetId, task_id AS taskId, host, port FROM biz_asset WHERE status = 'active' AND host <> '' AND (ip = '' OR ip = host) ORDER BY asset_id LIMIT ?",
            &[json!(limit.clamp(1, 50))],
        )
        .unwrap_or_default();
    for r in rows {
        let host = r["host"].as_str().unwrap_or("").trim().to_string();
        if host.is_empty()
            || host.parse::<std::net::IpAddr>().is_ok()
            || host.contains(' ')
            || host.contains('/')
        {
            continue;
        }
        let port = r["port"].as_i64().unwrap_or(0).clamp(0, 65535) as u16;
        let lookup = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((host.as_str(), if port > 0 { port } else { 80 })),
        )
        .await;
        let ip = match lookup {
            Ok(Ok(mut addrs)) => addrs.next().map(|a| a.ip().to_string()),
            _ => None,
        };
        if let Some(ip) = ip {
            let _ = state.db.execute(
                "UPDATE biz_asset SET ip = ?, update_time = ? WHERE asset_id = ?",
                &[json!(ip), json!(now_string()), r["assetId"].clone()],
            );
            if let Some(tid) = r["taskId"].as_i64() {
                if tid > 0 {
                    record_activity(
                        state,
                        tid,
                        "asset_enriched",
                        "enrich",
                        &format!("资产 {host} DNS 解析补全 → {ip}"),
                        json!({ "assetId": r["assetId"].clone(), "ip": ip }),
                    );
                }
            }
        }
    }
}

/// 内置漏洞情报定时刷新：`biz.vulnintel.auto_sync_minutes > 0` 时按间隔补齐内置情报并记录同步水位。
pub fn auto_intel_sync(state: &AppState) -> bool {
    let minutes = state
        .settings
        .lock()
        .get("biz.vulnintel.auto_sync_minutes")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    if minutes <= 0 {
        return false;
    }
    let recent_cutoff = (chrono::Local::now() - chrono::Duration::minutes(minutes.max(1)))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let recent = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_vuln_sync_state WHERE source = 'builtin' AND last_sync > ?",
            &[json!(recent_cutoff)],
        )
        .unwrap_or(0);
    if recent > 0 {
        return false;
    }
    let items = ruoyi_domain::builtin_intel();
    let mut added = 0i64;
    for it in &items {
        let exists = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_vuln_intel WHERE cve = ?",
                &[json!(it.cve)],
            )
            .unwrap_or(0);
        if exists == 0 {
            let _ = state.db.insert(
                "biz_vuln_intel",
                &[
                    ("cve", json!(it.cve)),
                    ("title", json!(it.title)),
                    ("severity", json!(it.severity)),
                    ("source", json!(it.source)),
                    ("published", json!(it.published)),
                    ("summary", json!(it.summary)),
                    ("poc_available", json!(if it.poc_available { 1 } else { 0 })),
                    ("create_time", json!(now_string())),
                ],
            );
            added += 1;
        }
    }
    let now = now_string();
    let exists_state = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_vuln_sync_state WHERE source = 'builtin'",
            &[],
        )
        .unwrap_or(0);
    if exists_state > 0 {
        let _ = state.db.execute(
            "UPDATE biz_vuln_sync_state SET last_sync = ?, last_count = ?, last_error = '' WHERE source = 'builtin'",
            &[json!(now), json!(items.len() as i64)],
        );
    } else {
        let _ = state.db.insert(
            "biz_vuln_sync_state",
            &[
                ("source", json!("builtin")),
                ("last_sync", json!(now)),
                ("last_url", json!("builtin")),
                ("last_count", json!(items.len() as i64)),
                ("last_error", json!("")),
            ],
        );
    }
    state.logs.push(
        "info",
        "scheduler",
        &format!("内置情报定时同步：{} 条，新增 {added} 条", items.len()),
    );
    true
}

/// 漏洞情报定时真实同步（对齐原版：每 6 小时一轮，启动后尽快跑第一轮）。
/// 仅当 `RUOYI_AUTO_INTEL_SYNC=true` 时启用（部署环境设置；测试环境默认关闭，避免真实外网请求）。
pub fn auto_vulnintel_sync(state: &AppState) {
    let auto = std::env::var("RUOYI_AUTO_INTEL_SYNC")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !auto {
        return;
    }
    // nuclei 模板：目录已克隆但尚未入库时自动索引一次（约 1 万+ 个 yaml）。
    let nuclei_dir = state.config.data_dir.join("nuclei-templates");
    if nuclei_dir.is_dir() {
        let cnt = state
            .db
            .query_i64("SELECT COUNT(*) FROM biz_nuclei_template", &[])
            .unwrap_or(0);
        if cnt == 0 {
            let n = crate::routes::p1::index_nuclei_dir(state, &nuclei_dir);
            if n > 0 {
                state
                    .logs
                    .push("info", "scheduler", &format!("nuclei 模板自动索引：{n} 个"));
            }
        }
    }
    let enabled = state
        .settings
        .lock()
        .get("biz.vulnintel.enabled")
        .map(|v| v != "false")
        .unwrap_or(true);
    if !enabled || state.vulnintel_running.load(Ordering::SeqCst) {
        return;
    }
    // 失败后至少间隔 5 分钟再重试，避免每 tick 反复打外网。
    let recent_any = (chrono::Local::now() - chrono::Duration::minutes(5))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let any_recent = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_vuln_sync_state WHERE last_sync > ?",
            &[json!(recent_any)],
        )
        .unwrap_or(0);
    if any_recent > 0 {
        return;
    }
    // 6 小时内有成功同步则跳过。
    let cutoff_6h = (chrono::Local::now() - chrono::Duration::hours(6))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let recent_ok = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_vuln_sync_state WHERE ok = 1 AND last_sync > ?",
            &[json!(cutoff_6h)],
        )
        .unwrap_or(0);
    if recent_ok > 0 {
        // 例外：NVD 上次失败且已超过 15 分钟 → 允许重试，不等满 6 小时
        // （其它源成功不代表 NVD 成功；失败游标已保留，重试会从断点续跑）。
        let retry_cutoff = (chrono::Local::now() - chrono::Duration::minutes(15))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let nvd_retry = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_vuln_sync_state WHERE source IN ('nvd', 'nvd_fastlane') AND ok = 0 AND last_sync > ? AND last_sync <= ?",
                &[json!(cutoff_6h), json!(retry_cutoff)],
            )
            .unwrap_or(0);
        if nvd_retry == 0 {
            // 例外 2：NVD 仍在回填历史（lastModified 水位落后当前时间 1 天以上）→ 继续续跑，
            // 不等 6 小时（全量回填通常要 2~4 轮 30 分钟预算才能追上现在）。
            let backfilling = state
                .db
                .query_json(
                    "SELECT cursor FROM biz_vuln_sync_state WHERE source = 'nvd'",
                    &[],
                )
                .ok()
                .and_then(|v| {
                    v.first()
                        .and_then(|r| r["cursor"].as_str().map(|s| s.to_string()))
                })
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v["wm"].as_str().map(|s| s.to_string()))
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
                .map(|wm| {
                    chrono::Utc::now() - wm.with_timezone(&chrono::Utc) > chrono::Duration::days(1)
                })
                .unwrap_or(false);
            if !backfilling {
                return;
            }
        }
    }
    if crate::routes::platform2::start_vulnintel_sync(state, "all".to_string()) {
        state.logs.push(
            "info",
            "scheduler",
            "漏洞情报定时同步已启动（KEV 全量 / NVD 分页 / GHSA）",
        );
    }
}

#[allow(dead_code)]
fn _ts() -> i64 {
    now_ts()
}
