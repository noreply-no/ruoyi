//! 报告同步：任务发现新漏洞（或事实变化）时，自动把最新 findings 反映到该任务的最新报告。
//!
//! 设计要点：
//! - 同一任务只维护一条「最新报告」记录（更新 `biz_report` 行，不重复新增行），
//!   每次刷新追加一条 `biz_report_version` 版本快照，保留历史可追溯；
//! - 内容、风险等级、漏洞数均未变化时直接跳过，避免无意义写入与活动刷屏；
//! - 引擎每轮结束、任务收尾、服务重启恢复都会调用，保证暂停/中断时报告也不是旧数据。

use crate::state::AppState;
use ruoyi_core::time::now_string;
use ruoyi_domain::{ReportRecord, generate_report};
use serde_json::json;

/// 一次报告同步的结果。
#[derive(Debug, Clone)]
pub struct ReportSyncResult {
    pub report_id: i64,
    pub title: String,
    pub content: String,
    pub risk_level: String,
    pub finding_count: usize,
    /// 本次是否新建了报告记录（否则为原地刷新最新报告）
    pub created: bool,
    /// 本次是否真正写入（内容/漏洞数/风险等级有变化）
    pub changed: bool,
    /// 刷新后的版本号（新建为 1）
    pub version: i64,
}

/// 把任务当前的 findings 同步到该任务最新报告：
/// - 已有最新报告：内容/漏洞数/风险等级有变化时原地更新并追加版本记录；
/// - 尚无报告：新建一条 published 报告。
///
/// 返回 `None` 仅当任务不存在或写库失败。
pub fn sync_task_report(state: &AppState, task_id: i64, actor: &str) -> Option<ReportSyncResult> {
    let task = state.db.get_task(task_id).ok().flatten()?;
    let goals = state.db.list_goals(task_id).unwrap_or_default();
    let findings = state.db.list_findings_by_task(task_id).unwrap_or_default();
    let evidences = state
        .db
        .list_evidences(Some(task_id), None)
        .unwrap_or_default();
    let draft = generate_report(&task, &goals, &findings, &evidences);
    let latest = state.db.latest_report(task_id).ok().flatten();

    let result = match latest {
        Some(r) => {
            let cur_ver = state
                .db
                .query_i64(
                    "SELECT COALESCE(MAX(version),0) FROM biz_report_version WHERE report_id = ?",
                    &[json!(r.report_id)],
                )
                .unwrap_or(0);
            let same = r.finding_count == draft.finding_count as i64
                && r.risk_level == draft.risk_level
                && r.content == draft.content
                && r.title == draft.title;
            if same {
                ReportSyncResult {
                    report_id: r.report_id,
                    title: r.title,
                    content: r.content,
                    risk_level: r.risk_level,
                    finding_count: draft.finding_count,
                    created: false,
                    changed: false,
                    version: cur_ver,
                }
            } else {
                let ver = cur_ver + 1;
                let _ = state.db.execute(
                    "UPDATE biz_report SET title = ?, content = ?, status = 'published', finding_count = ?, risk_level = ?, version = ?, updated_time = ? WHERE report_id = ?",
                    &[
                        json!(draft.title),
                        json!(draft.content),
                        json!(draft.finding_count as i64),
                        json!(draft.risk_level),
                        json!(ver),
                        json!(now_string()),
                        json!(r.report_id),
                    ],
                );
                let _ = state.db.insert(
                    "biz_report_version",
                    &[
                        ("report_id", json!(r.report_id)),
                        ("task_id", json!(task_id)),
                        ("version", json!(ver)),
                        ("title", json!(draft.title)),
                        ("content", json!(draft.content)),
                        ("risk_level", json!(draft.risk_level)),
                        ("finding_count", json!(draft.finding_count as i64)),
                        ("create_by", json!(actor)),
                        ("create_time", json!(now_string())),
                    ],
                );
                ReportSyncResult {
                    report_id: r.report_id,
                    title: draft.title,
                    content: draft.content,
                    risk_level: draft.risk_level,
                    finding_count: draft.finding_count,
                    created: false,
                    changed: true,
                    version: ver,
                }
            }
        }
        None => {
            let report_id = state
                .db
                .create_report(&ReportRecord {
                    task_id,
                    title: draft.title.clone(),
                    content: draft.content.clone(),
                    status: "published".into(),
                    finding_count: draft.finding_count as i64,
                    risk_level: draft.risk_level.clone(),
                    create_by: actor.to_string(),
                    ..Default::default()
                })
                .ok()?;
            let _ = state.db.insert(
                "biz_report_version",
                &[
                    ("report_id", json!(report_id)),
                    ("task_id", json!(task_id)),
                    ("version", json!(1)),
                    ("title", json!(draft.title)),
                    ("content", json!(draft.content)),
                    ("risk_level", json!(draft.risk_level)),
                    ("finding_count", json!(draft.finding_count as i64)),
                    ("create_by", json!(actor)),
                    ("create_time", json!(now_string())),
                ],
            );
            ReportSyncResult {
                report_id,
                title: draft.title,
                content: draft.content,
                risk_level: draft.risk_level,
                finding_count: draft.finding_count,
                created: true,
                changed: true,
                version: 1,
            }
        }
    };
    let _ = state.db.refresh_task_counts(task_id);
    Some(result)
}

/// 启动恢复时刷新所有「漏洞数已变化但最新报告仍是旧数据」的任务（含已 paused 的历史任务）。
/// 返回实际刷新（内容有变化或新建）的报告数量。
pub fn refresh_stale_reports(state: &AppState) -> usize {
    let rows = state
        .db
        .query_json(
            "SELECT t.task_id AS taskId, f.c AS findings, COALESCE(r.finding_count, -1) AS reported \
             FROM biz_task t \
             JOIN LATERAL (SELECT COUNT(*) AS c FROM biz_finding WHERE task_id = t.task_id) f ON f.c > 0 \
             LEFT JOIN LATERAL (SELECT finding_count FROM biz_report WHERE task_id = t.task_id ORDER BY report_id DESC LIMIT 1) r ON true \
             WHERE COALESCE(r.finding_count, -1) <> f.c \
             ORDER BY t.task_id DESC LIMIT 100",
            &[],
        )
        .unwrap_or_default();
    let mut changed = 0usize;
    for row in rows {
        let task_id = row["taskId"].as_i64().unwrap_or(0);
        if task_id <= 0 {
            continue;
        }
        if let Some(res) = sync_task_report(state, task_id, "reporter") {
            if res.changed {
                changed += 1;
                crate::engine::record_activity(
                    state,
                    task_id,
                    "report_refreshed",
                    "reporter",
                    &format!(
                        "同步最新漏洞到中文报告 #{}：{}（风险 {}，漏洞 {}，版本 v{}）",
                        res.report_id, res.title, res.risk_level, res.finding_count, res.version
                    ),
                    json!({
                        "reportId": res.report_id,
                        "riskLevel": res.risk_level,
                        "findingCount": res.finding_count,
                        "version": res.version,
                        "trigger": "recovery"
                    }),
                );
            }
        }
    }
    changed
}
