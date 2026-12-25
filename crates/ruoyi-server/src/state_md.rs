//! 指挥官状态文件 state.md：任务目录下的「作战记忆」。
//!
//! 引擎每 40 次工具调用强制刷新一次（见 AgentToolExecutor::execute），
//! 每次意图开始时注入任务上下文；上下文被压缩/截断/重启后的第一动作应是读取
//! 任务目录下的 state.md 恢复进度，而不是从零推导。

use crate::state::AppState;
use ruoyi_core::time::now_string;
use serde_json::json;
use std::path::{Path, PathBuf};

/// 生成并写入 `workdir/state.md`，返回文件路径。
pub fn write_state_md(
    state: &AppState,
    task_id: i64,
    workdir: &Path,
    tool_calls: usize,
) -> PathBuf {
    let mut out = String::new();
    out.push_str("# 指挥官状态文件 state.md\n\n");
    let task = state.db.get_task(task_id).ok().flatten();
    if let Some(t) = &task {
        out.push_str(&format!("- 任务：#{} {}\n", t.task_id, t.task_name));
        out.push_str(&format!("- 目标：{}\n", t.goal.replace('\n', " ")));
        out.push_str(&format!("- 授权目标：{}\n", t.target));
        out.push_str(&format!("- 状态：{}\n", t.status));
    } else {
        out.push_str(&format!("- 任务：#{task_id}\n"));
    }
    out.push_str(&format!("- 更新时间：{}\n", now_string()));
    if tool_calls > 0 {
        out.push_str(&format!("- 已执行工具调用：{tool_calls} 次\n"));
    }
    out.push('\n');

    // ---------- 已测目标 ----------
    let assets = state.db.list_assets_by_task(task_id).unwrap_or_default();
    out.push_str(&format!("## 已测目标（{}）\n", assets.len()));
    if assets.is_empty() {
        out.push_str("- （暂无资产）\n");
    }
    for a in assets.iter().take(40) {
        let mut line = format!(
            "- [{}:{}] {}",
            a.protocol,
            a.port,
            if a.host.is_empty() { &a.ip } else { &a.host }
        );
        if !a.ip.is_empty() && !a.host.is_empty() {
            line.push_str(&format!(" ({})", a.ip));
        }
        if !a.service.is_empty() {
            line.push_str(&format!(" · 服务 {}", a.service));
        }
        if !a.fingerprint.is_empty() {
            line.push_str(&format!(
                " · 指纹 {}",
                crate::context::truncate_bytes(&a.fingerprint, 100)
            ));
        }
        if a.status != "active" {
            line.push_str(&format!(" · 状态 {}", a.status));
        }
        out.push_str(&line);
        out.push('\n');
    }
    out.push('\n');

    // ---------- 已确认漏洞 ----------
    let findings = state.db.list_findings_by_task(task_id).unwrap_or_default();
    out.push_str(&format!("## 已确认漏洞（{}）\n", findings.len()));
    if findings.is_empty() {
        out.push_str("- （暂无漏洞）\n");
    }
    for f in findings.iter().take(40) {
        out.push_str(&format!(
            "- [{}] #{} {} · 证据等级 {} · 状态 {}\n",
            f.severity, f.finding_id, f.title, f.evidence_level, f.status
        ));
    }
    out.push('\n');

    // ---------- 已登记事实（record_fact 内容，放在前部避免注入截断丢失） ----------
    let fact_rows = state
        .db
        .query_json(
            "SELECT title, content FROM biz_evidence WHERE task_id = ? AND kind = 'fact' ORDER BY evidence_id DESC LIMIT 15",
            &[json!(task_id)],
        )
        .unwrap_or_default();
    out.push_str(&format!("## 已登记事实（{}）\n", fact_rows.len()));
    if fact_rows.is_empty() {
        out.push_str("- （暂无事实；有结论立即 record_fact）\n");
    }
    for f in &fact_rows {
        let title = f["title"].as_str().unwrap_or("").trim();
        let content = f["content"]
            .as_str()
            .unwrap_or("")
            .trim()
            .replace('\n', " ");
        out.push_str(&format!(
            "- {}：{}\n",
            crate::context::truncate_bytes(title, 100),
            crate::context::truncate_bytes(&content, 240)
        ));
    }
    out.push('\n');

    // ---------- 未测角度 / 已放弃 ----------
    let intents = state.db.list_intents(task_id, None).unwrap_or_default();
    let untested: Vec<_> = intents
        .iter()
        .filter(|i| matches!(i.state.as_str(), "open" | "pending" | "claimed" | "blocked"))
        .collect();
    let dropped: Vec<_> = intents
        .iter()
        .filter(|i| {
            matches!(
                i.state.as_str(),
                "exhausted" | "failed" | "abandoned" | "cancelled"
            )
        })
        .collect();
    let done: Vec<_> = intents.iter().filter(|i| i.state == "done").collect();
    out.push_str(&format!("## 未测角度（{}）\n", untested.len()));
    if untested.is_empty() {
        out.push_str("- （无待执行意图）\n");
    }
    for i in untested.iter().take(30) {
        out.push_str(&format!(
            "- [{}] #{} {}\n",
            i.state,
            i.intent_id,
            crate::context::truncate_bytes(&i.summary, 160)
        ));
    }
    out.push('\n');
    out.push_str(&format!("## 已放弃 / 已穷尽（{}）\n", dropped.len()));
    if dropped.is_empty() {
        out.push_str("- （暂无）\n");
    }
    for i in dropped.iter().take(30) {
        let mut line = format!(
            "- [{}] #{} {}",
            i.state,
            i.intent_id,
            crate::context::truncate_bytes(&i.summary, 140)
        );
        if !i.stop_reason.is_empty() {
            line.push_str(&format!(
                " · 原因：{}",
                crate::context::truncate_bytes(&i.stop_reason, 100)
            ));
        }
        out.push_str(&line);
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&format!("## 已完成意图（{}）\n", done.len()));
    for i in done.iter().rev().take(15) {
        out.push_str(&format!(
            "- #{} {}\n",
            i.intent_id,
            crate::context::truncate_bytes(&i.summary, 140)
        ));
    }
    out.push('\n');

    // ---------- 当前攻击链（最近活动） ----------
    out.push_str("## 当前攻击链\n");
    let acts = state
        .db
        .query_json(
            "SELECT kind, actor, message FROM biz_activity WHERE task_id = ? ORDER BY seq DESC LIMIT 8",
            &[json!(task_id)],
        )
        .unwrap_or_default();
    if !acts.is_empty() {
        out.push_str("### 最近动作\n");
        for a in acts.iter().rev() {
            out.push_str(&format!(
                "- [{}] {}: {}\n",
                a["kind"].as_str().unwrap_or(""),
                a["actor"].as_str().unwrap_or(""),
                crate::context::truncate_bytes(a["message"].as_str().unwrap_or(""), 160)
            ));
        }
    }
    if acts.is_empty() {
        out.push_str("- （暂无记录）\n");
    }

    let path = workdir.join("state.md");
    let _ = std::fs::create_dir_all(workdir);
    let _ = std::fs::write(&path, out);
    path
}
