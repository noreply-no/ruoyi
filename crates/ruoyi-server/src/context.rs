//! 双图持久化、上下文经济（Index/Summary/Raw）与 BM25 工具检索。
//!
//! 双图架构与上下文预算：
//! - 探索图节点（goal/intent/fact/finding/asset）与边（spawns/derived_from/yields/proves/covers）；
//! - 锚点：节点通过 `anchor_asset_id` 指向全局资产真值库（biz_asset）；
//! - Index ≤ 3000 字节 / Summary ≤ 12000 字节，纪律字段（约束、hint）永不折叠。

use crate::state::AppState;
use ruoyi_core::time::now_string;
use serde_json::{Value, json};

pub const INDEX_BUDGET_BYTES: usize = 3000;
pub const SUMMARY_BUDGET_BYTES: usize = 12000;

/// 按字符边界截断到不超过 `max_bytes` 字节。
pub fn truncate_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// 写入/更新探索图节点（按 task_id + kind + node_key 幂等），返回 node_id。
pub fn upsert_graph_node(
    state: &AppState,
    task_id: i64,
    kind: &str,
    node_key: &str,
    label: &str,
    props: Value,
    anchor_asset_id: i64,
) -> i64 {
    let key = truncate_bytes(node_key, 160);
    if let Ok(Some(row)) = state.db.query_one(
        "SELECT node_id AS id FROM biz_graph_node WHERE task_id = ? AND kind = ? AND node_key = ?",
        &[json!(task_id), json!(kind), json!(key)],
    ) {
        let id = row["id"].as_i64().unwrap_or(0);
        if id > 0 {
            let _ = state.db.execute(
                "UPDATE biz_graph_node SET label = ?, props = ?, anchor_asset_id = ? WHERE node_id = ?",
                &[json!(truncate_bytes(label, 240)), json!(props), json!(anchor_asset_id), json!(id)],
            );
            return id;
        }
    }
    state
        .db
        .insert(
            "biz_graph_node",
            &[
                ("task_id", json!(task_id)),
                ("kind", json!(kind)),
                ("node_key", json!(key)),
                ("label", json!(truncate_bytes(label, 240))),
                ("props", json!(props)),
                ("anchor_asset_id", json!(anchor_asset_id)),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap_or(0)
}

/// 写入探索图边（去重）。
pub fn add_graph_edge(state: &AppState, task_id: i64, src_id: i64, dst_id: i64, kind: &str) -> i64 {
    if src_id <= 0 || dst_id <= 0 || src_id == dst_id {
        return 0;
    }
    if let Ok(n) = state.db.query_i64(
        "SELECT COUNT(*) FROM biz_graph_edge WHERE task_id = ? AND src_id = ? AND dst_id = ? AND kind = ?",
        &[json!(task_id), json!(src_id), json!(dst_id), json!(kind)],
    ) {
        if n > 0 {
            return 0;
        }
    }
    state
        .db
        .insert(
            "biz_graph_edge",
            &[
                ("task_id", json!(task_id)),
                ("src_id", json!(src_id)),
                ("dst_id", json!(dst_id)),
                ("kind", json!(kind)),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap_or(0)
}

/// 任务目标节点（root）的 id。
pub fn ensure_goal_node(state: &AppState, task_id: i64, title: &str) -> i64 {
    upsert_graph_node(
        state,
        task_id,
        "goal",
        &format!("task-{task_id}"),
        title,
        json!({ "taskId": task_id }),
        0,
    )
}

/// 纪律字段（操作约束 + 未消费 hint）：即使超预算也永不折叠。
fn discipline_lines(state: &AppState, task_id: i64) -> Vec<String> {
    let mut lines = Vec::new();
    if let Ok(rows) = state
        .db
        .query_json("SELECT content FROM biz_constraint WHERE task_id = ? AND enabled = 1 ORDER BY constraint_id", &[json!(task_id)])
    {
        for r in rows {
            if let Some(c) = r["content"].as_str() {
                lines.push(format!("- 约束：{}", truncate_bytes(c, 240)));
            }
        }
    }
    if let Ok(rows) = state.db.query_json(
        "SELECT content, actor FROM biz_task_hint WHERE task_id = ? ORDER BY hint_id DESC LIMIT 8",
        &[json!(task_id)],
    ) {
        for r in rows {
            if let Some(c) = r["content"].as_str() {
                lines.push(format!(
                    "- 纠偏提示（{}）：{}",
                    r["actor"].as_str().unwrap_or("operator"),
                    truncate_bytes(c, 240)
                ));
            }
        }
    }
    lines
}

fn fit_lines(prefix: &str, priority: Vec<String>, budget: usize) -> String {
    let mut out = prefix.to_string();
    for line in priority {
        let next_len = out.len() + line.len() + 1;
        if next_len > budget {
            let remain = budget.saturating_sub(out.len() + 1);
            if remain > 8 {
                out.push_str(&truncate_bytes(&line, remain));
            }
            break;
        }
        out.push_str(&line);
        out.push('\n');
    }
    if out.len() > budget {
        truncate_bytes(&out, budget)
    } else {
        out
    }
}

/// 新建任务时最多可关联的直接来源任务数（对齐 `MaxTaskSourceCount`）。
pub const MAX_SOURCE_TASKS: usize = 8;

/// 直接关联的来源任务（最多 8 个，仅一层，不递归展开）。
/// 兼容 `kind='source'`（新建任务向导写入）与 `kind='related'`（任务关系接口写入）。
pub fn list_source_tasks(state: &AppState, task_id: i64) -> Vec<Value> {
    let rows = state
        .db
        .query_json(
            "SELECT r.related_task_id AS taskId, t.task_name AS taskName, t.target, t.goal, t.description, t.status, t.category, t.progress, t.finding_count AS findingCount, t.asset_count AS assetCount, t.create_time AS createTime \
             FROM biz_task_relation r JOIN biz_task t ON t.task_id = r.related_task_id \
             WHERE r.task_id = ? AND r.kind IN ('source','related') ORDER BY r.relation_id ASC",
            &[json!(task_id)],
        )
        .unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        let id = row["taskId"].as_i64().unwrap_or(0);
        if id <= 0 || id == task_id || !seen.insert(id) {
            continue;
        }
        out.push(row);
        if out.len() >= MAX_SOURCE_TASKS {
            break;
        }
    }
    out
}

/// 来源任务的只读继承上下文（对齐 relatedTaskOverviews / DirectSourceStores）：
/// 仅读取直接来源任务自身的数据，不展开来源的来源；新任务写入独立图谱。
fn source_context_lines(state: &AppState, task_id: i64, detailed: bool) -> Vec<String> {
    let sources = list_source_tasks(state, task_id);
    if sources.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![if detailed {
        "来源任务（只读继承，仅一层，不可写）：".to_string()
    } else {
        "来源任务（只读继承）：".to_string()
    }];
    for (idx, s) in sources.iter().enumerate() {
        if !detailed && idx >= 2 {
            break;
        }
        let sid = s["taskId"].as_i64().unwrap_or(0);
        let name = s["taskName"].as_str().unwrap_or("");
        let status = s["status"].as_str().unwrap_or("");
        let target = s["target"].as_str().unwrap_or("");
        let goal = s["goal"].as_str().unwrap_or("");
        let asset_total = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_asset WHERE task_id = ? AND status = 'active'",
                &[json!(sid)],
            )
            .unwrap_or(0);
        let finding_total = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_finding WHERE task_id = ? AND status <> 'false_positive'",
                &[json!(sid)],
            )
            .unwrap_or(0);
        if !detailed {
            lines.push(format!(
                "  来源任务 #{} «{}»[{}] 目标：{}；资产 {}；漏洞 {}（只读继承，可用 graph_overview 查看详情）",
                sid,
                truncate_bytes(name, 40),
                status,
                truncate_bytes(goal, 120),
                asset_total,
                finding_total
            ));
            continue;
        }
        lines.push(format!(
            "  - 来源任务 #{} «{}»[{}] 范围：{}；目标：{}",
            sid,
            truncate_bytes(name, 60),
            status,
            truncate_bytes(target, 120),
            truncate_bytes(goal, 200)
        ));
        let desc = s["description"].as_str().unwrap_or("").trim();
        if !desc.is_empty() {
            lines.push(format!("    描述：{}", truncate_bytes(desc, 300)));
        }
        let goals = state
            .db
            .query_json(
                "SELECT title, goal_met AS goalMet FROM biz_goal WHERE task_id = ? ORDER BY sort ASC, goal_id ASC LIMIT 6",
                &[json!(sid)],
            )
            .unwrap_or_default();
        if !goals.is_empty() {
            let gs: Vec<String> = goals
                .iter()
                .map(|g| {
                    format!(
                        "{}[{}]",
                        truncate_bytes(g["title"].as_str().unwrap_or(""), 60),
                        if g["goalMet"].as_bool().unwrap_or(false) {
                            "已达成"
                        } else {
                            "未达成"
                        }
                    )
                })
                .collect();
            lines.push(format!("    验收目标：{}", gs.join("；")));
        }
        let intents = state
            .db
            .query_json(
                "SELECT summary FROM biz_intent WHERE task_id = ? AND state = 'done' ORDER BY intent_id DESC LIMIT 8",
                &[json!(sid)],
            )
            .unwrap_or_default();
        if !intents.is_empty() {
            let xs: Vec<String> = intents
                .iter()
                .filter_map(|i| i["summary"].as_str().map(|x| truncate_bytes(x, 80)))
                .collect();
            lines.push(format!("    已完成意图：{}", xs.join("；")));
        }
        if asset_total > 0 {
            let assets = state
                .db
                .query_json(
                    "SELECT host, port FROM biz_asset WHERE task_id = ? AND status = 'active' ORDER BY asset_id DESC LIMIT 10",
                    &[json!(sid)],
                )
                .unwrap_or_default();
            let xs: Vec<String> = assets
                .iter()
                .map(|a| {
                    let h = a["host"].as_str().unwrap_or("");
                    let p = a["port"].as_i64().unwrap_or(0);
                    if p > 0 {
                        format!("{h}:{p}")
                    } else {
                        h.to_string()
                    }
                })
                .collect();
            lines.push(format!("    资产（{}）：{}", asset_total, xs.join(", ")));
        }
        if finding_total > 0 {
            let findings = state
                .db
                .query_json(
                    "SELECT title, severity, evidence_level AS evidenceLevel, status FROM biz_finding WHERE task_id = ? AND status <> 'false_positive' ORDER BY finding_id DESC LIMIT 8",
                    &[json!(sid)],
                )
                .unwrap_or_default();
            let xs: Vec<String> = findings
                .iter()
                .map(|f| {
                    format!(
                        "{}[{} {} {}]",
                        truncate_bytes(f["title"].as_str().unwrap_or(""), 60),
                        f["severity"].as_str().unwrap_or(""),
                        f["evidenceLevel"].as_str().unwrap_or(""),
                        f["status"].as_str().unwrap_or("")
                    )
                })
                .collect();
            lines.push(format!("    漏洞（{}）：{}", finding_total, xs.join("；")));
        }
        let facts = state
            .db
            .query_json(
                "SELECT label FROM biz_graph_node WHERE task_id = ? AND kind = 'fact' ORDER BY node_id DESC LIMIT 8",
                &[json!(sid)],
            )
            .unwrap_or_default();
        if !facts.is_empty() {
            let xs: Vec<String> = facts
                .iter()
                .filter_map(|f| f["label"].as_str().map(|x| truncate_bytes(x, 80)))
                .collect();
            lines.push(format!("    事实：{}", xs.join("；")));
        }
    }
    lines
}

/// Index 视图（≤ 3000 字节）：目标 + 纪律字段 + 未完成意图 + 关键资产 + 最近结论。
pub fn build_index(state: &AppState, task_id: i64) -> String {
    let task = state.db.get_task(task_id).ok().flatten();
    let goals = state.db.list_goals(task_id).unwrap_or_default();
    let intents = state.db.list_intents(task_id, None).unwrap_or_default();
    let assets = state.db.list_assets_by_task(task_id).unwrap_or_default();
    let findings = state.db.list_findings_by_task(task_id).unwrap_or_default();

    let mut lines: Vec<String> = Vec::new();
    // 纪律字段优先
    lines.extend(discipline_lines(state, task_id));
    let open: Vec<String> = intents
        .iter()
        .filter(|i| matches!(i.state.as_str(), "open" | "pending" | "claimed"))
        .take(10)
        .map(|i| {
            format!(
                "#{}[{}] {}",
                i.intent_id,
                i.state,
                truncate_bytes(&i.summary, 100)
            )
        })
        .collect();
    if !open.is_empty() {
        lines.push("未完成意图：".into());
        lines.extend(open.into_iter().map(|s| format!("  {s}")));
    }
    let done = intents.iter().filter(|i| i.state == "done").count();
    let exhausted = intents.iter().filter(|i| i.state == "exhausted").count();
    let blocked = intents.iter().filter(|i| i.state == "blocked").count();
    lines.push(format!(
        "意图统计：done={done} / exhausted={exhausted} / blocked={blocked} / total={}",
        intents.len()
    ));
    if !assets.is_empty() {
        let list: Vec<String> = assets
            .iter()
            .take(8)
            .map(|a| {
                format!(
                    "{}{}",
                    a.host,
                    if a.port > 0 {
                        format!(":{}", a.port)
                    } else {
                        String::new()
                    }
                )
            })
            .collect();
        lines.push(format!("资产（{}）：{}", assets.len(), list.join(", ")));
    }
    if !findings.is_empty() {
        let list: Vec<String> = findings
            .iter()
            .rev()
            .take(6)
            .map(|f| {
                format!(
                    "{}[{} {}]",
                    truncate_bytes(&f.title, 40),
                    f.severity,
                    f.evidence_level
                )
            })
            .collect();
        lines.push(format!("漏洞（{}）：{}", findings.len(), list.join("；")));
    }
    let facts = fact_lines(state, task_id, 8, 100);
    if !facts.is_empty() {
        lines.push(format!("已登记事实（{}）：", facts.len()));
        lines.extend(facts.into_iter().map(|s| format!("  - {s}")));
    }
    lines.extend(source_context_lines(state, task_id, false));
    let goal_line = task
        .as_ref()
        .map(|t| format!("目标：{}；范围：{}", truncate_bytes(&t.goal, 160), t.target))
        .unwrap_or_else(|| format!("任务 #{task_id}"));
    let goals_line = if goals.is_empty() {
        String::new()
    } else {
        let gs: Vec<String> = goals
            .iter()
            .map(|g| {
                format!(
                    "{}[{}]",
                    truncate_bytes(&g.title, 40),
                    if g.goal_met { "met" } else { "unmet" }
                )
            })
            .collect();
        format!("验收目标：{}", gs.join("；"))
    };
    let prefix = format!("[GRAPH INDEX task={task_id}]\n{goal_line}\n{goals_line}\n");
    fit_lines(&prefix, lines, INDEX_BUDGET_BYTES)
}

/// Summary 视图（≤ 12000 字节）：更完整的态势摘要（目标/意图/资产/漏洞/纪律）。
pub fn build_summary(state: &AppState, task_id: i64) -> String {
    let task = state.db.get_task(task_id).ok().flatten();
    let goals = state.db.list_goals(task_id).unwrap_or_default();
    let intents = state.db.list_intents(task_id, None).unwrap_or_default();
    let assets = state.db.list_assets_by_task(task_id).unwrap_or_default();
    let findings = state.db.list_findings_by_task(task_id).unwrap_or_default();
    let evidences = state
        .db
        .list_evidences(Some(task_id), None)
        .unwrap_or_default();

    let mut lines: Vec<String> = Vec::new();
    lines.extend(discipline_lines(state, task_id));
    if !goals.is_empty() {
        lines.push("验收目标：".into());
        for g in &goals {
            lines.push(format!(
                "  - #{} {}（{}）：{} | 验收标准：{}",
                g.goal_id,
                truncate_bytes(&g.title, 80),
                if g.goal_met { "已达成" } else { "未达成" },
                truncate_bytes(&g.acceptance, 120),
                truncate_bytes(&g.acceptance, 120)
            ));
        }
    }
    if !intents.is_empty() {
        lines.push(format!("意图（{}）：", intents.len()));
        for i in intents.iter().take(20) {
            lines.push(format!(
                "  - #{}[{}|{}] {} tokens={}",
                i.intent_id,
                i.state,
                truncate_bytes(i.stop_reason.trim(), 40),
                truncate_bytes(&i.summary, 120),
                i.tokens
            ));
        }
    }
    let facts = fact_lines(state, task_id, 12, 220);
    if !facts.is_empty() {
        lines.push(format!("已登记事实 facts（{}）：", facts.len()));
        lines.extend(facts.into_iter().map(|s| format!("  - {s}")));
    }
    if !assets.is_empty() {
        lines.push(format!("资产（{}）：", assets.len()));
        for a in assets.iter().take(20) {
            lines.push(format!(
                "  - #{} {}:{}{} service={} fingerprint={}",
                a.asset_id,
                a.host,
                a.port,
                if a.protocol.is_empty() { "" } else { " " },
                truncate_bytes(&a.service, 40),
                truncate_bytes(&a.fingerprint, 60)
            ));
        }
    }
    if !findings.is_empty() {
        lines.push(format!("漏洞（{}）：", findings.len()));
        for f in findings.iter().rev().take(20) {
            lines.push(format!(
                "  - #{} [{} {} {}] {} @ {}",
                f.finding_id,
                f.severity,
                f.evidence_level,
                f.status,
                truncate_bytes(&f.title, 80),
                truncate_bytes(&f.summary, 120)
            ));
        }
    }
    if !evidences.is_empty() {
        lines.push(format!("证据（{} 条）", evidences.len()));
    }
    lines.extend(source_context_lines(state, task_id, true));
    let goal_line = task
        .as_ref()
        .map(|t| format!("目标：{}；范围：{}", t.goal, t.target))
        .unwrap_or_else(|| format!("任务 #{task_id}"));
    let prefix = format!("[GRAPH SUMMARY task={task_id}]\n{goal_line}\n");
    fit_lines(&prefix, lines, SUMMARY_BUDGET_BYTES)
}

/// 最近登记的 facts（record_fact 写入 biz_evidence kind='fact'）摘要列表。
fn fact_lines(state: &AppState, task_id: i64, limit: usize, content_bytes: usize) -> Vec<String> {
    let sql = format!(
        "SELECT title, content FROM biz_evidence WHERE task_id = ? AND kind = 'fact' ORDER BY evidence_id DESC LIMIT {}",
        limit.clamp(1, 30)
    );
    state
        .db
        .query_json(&sql, &[json!(task_id)])
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let title = r["title"].as_str().unwrap_or("").trim().to_string();
            let content = r["content"]
                .as_str()
                .unwrap_or("")
                .trim()
                .replace('\n', " ");
            format!(
                "{}：{}",
                truncate_bytes(&title, 100),
                truncate_bytes(&content, content_bytes)
            )
        })
        .collect()
}

/// graph_overview 三视图（index / summary / full）。
pub fn graph_overview(state: &AppState, task_id: i64, view: &str) -> String {
    match view.trim().to_ascii_lowercase().as_str() {
        "index" => build_index(state, task_id),
        "full" => build_summary_full(state, task_id),
        _ => build_summary(state, task_id),
    }
}

fn build_summary_full(state: &AppState, task_id: i64) -> String {
    let summary = build_summary(state, task_id);
    let nodes = state
        .db
        .query_json(
            "SELECT node_id AS nodeId, kind, node_key AS nodeKey, label, props, anchor_asset_id AS anchorAssetId FROM biz_graph_node WHERE task_id = ? ORDER BY node_id DESC LIMIT 120",
            &[json!(task_id)],
        )
        .unwrap_or_default();
    let edges = state
        .db
        .query_json("SELECT edge_id AS edgeId, src_id AS srcId, dst_id AS dstId, kind FROM biz_graph_edge WHERE task_id = ? ORDER BY edge_id DESC LIMIT 200", &[json!(task_id)])
        .unwrap_or_default();
    let mut out = summary;
    out.push_str(&format!(
        "\n[GRAPH FULL] nodes={} edges={}\n",
        nodes.len(),
        edges.len()
    ));
    for n in nodes.iter().take(60) {
        out.push_str(&format!(
            "  node#{} {} {} {}\n",
            n["nodeId"].as_i64().unwrap_or(0),
            n["kind"].as_str().unwrap_or(""),
            truncate_bytes(n["label"].as_str().unwrap_or(""), 80),
            if n["anchorAssetId"].as_i64().unwrap_or(0) > 0 {
                format!("anchor=asset:{}", n["anchorAssetId"].as_i64().unwrap_or(0))
            } else {
                String::new()
            }
        ));
    }
    for e in edges.iter().take(100) {
        out.push_str(&format!(
            "  edge {} --{}--> {}\n",
            e["srcId"].as_i64().unwrap_or(0),
            e["kind"].as_str().unwrap_or(""),
            e["dstId"].as_i64().unwrap_or(0)
        ));
    }
    out
}

/// 图谱完整 JSON（供 `/business/graph/exploration` 与 `/business/graph/overview`）。
pub fn graph_json(state: &AppState, task_id: i64) -> Value {
    let nodes = state
        .db
        .query_json(
            "SELECT node_id AS nodeId, task_id AS taskId, kind, node_key AS nodeKey, label, props, anchor_asset_id AS anchorAssetId, create_time AS createTime FROM biz_graph_node WHERE task_id = ? ORDER BY node_id",
            &[json!(task_id)],
        )
        .unwrap_or_default();
    let edges = state
        .db
        .query_json(
            "SELECT edge_id AS edgeId, src_id AS srcId, dst_id AS dstId, kind, create_time AS createTime FROM biz_graph_edge WHERE task_id = ? ORDER BY edge_id",
            &[json!(task_id)],
        )
        .unwrap_or_default();
    let anchors: Vec<Value> = nodes
        .iter()
        .filter(|n| n["anchorAssetId"].as_i64().unwrap_or(0) > 0)
        .map(|n| json!({ "nodeId": n["nodeId"], "assetId": n["anchorAssetId"], "kind": n["kind"], "label": n["label"] }))
        .collect();
    json!({ "nodes": nodes, "edges": edges, "anchors": anchors })
}

// ==================== BM25 工具检索（工具可见性 / deferred tools） ====================

fn tokenize(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cjk: Vec<char> = Vec::new();
    let flush_cjk = |cjk: &mut Vec<char>, tokens: &mut Vec<String>| {
        for i in 0..cjk.len() {
            tokens.push(cjk[i].to_string());
            if i + 1 < cjk.len() {
                tokens.push(format!("{}{}", cjk[i], cjk[i + 1]));
            }
        }
        cjk.clear();
    };
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if !cjk.is_empty() {
                flush_cjk(&mut cjk, &mut tokens);
            }
            cur.push(ch);
        } else if !ch.is_ascii() && !ch.is_whitespace() && !ch.is_ascii_punctuation() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            cjk.push(ch);
        } else {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            if !cjk.is_empty() {
                flush_cjk(&mut cjk, &mut tokens);
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    if !cjk.is_empty() {
        flush_cjk(&mut cjk, &mut tokens);
    }
    tokens
}

/// 对工具 schema 列表按 BM25 风格打分检索（name/description 命中）。
pub fn bm25_search_tools(specs: &[Value], query: &str, limit: usize) -> Vec<Value> {
    let q = tokenize(query);
    if q.is_empty() || specs.is_empty() {
        return Vec::new();
    }
    let docs: Vec<(Vec<String>, f64)> = specs
        .iter()
        .map(|s| {
            let name = s
                .pointer("/function/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let desc = s
                .pointer("/function/description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            (
                tokenize(&format!("{name} {desc}")),
                1.0 + name.len() as f64 * 0.01,
            )
        })
        .collect();
    let avgdl = docs.iter().map(|(d, _)| d.len() as f64).sum::<f64>() / docs.len().max(1) as f64;
    let n = docs.len() as f64;
    let mut scored: Vec<(usize, f64)> = docs
        .iter()
        .enumerate()
        .map(|(i, (doc, boost))| {
            let dl = doc.len().max(1) as f64;
            let mut score = 0.0;
            for term in &q {
                let tf = doc.iter().filter(|t| *t == term).count() as f64;
                if tf == 0.0 {
                    continue;
                }
                let df = docs
                    .iter()
                    .filter(|(d, _)| d.iter().any(|t| t == term))
                    .count() as f64;
                let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                score += idf * (tf * 2.5) / (tf + 1.5 * (0.25 + 0.75 * dl / avgdl));
            }
            (i, score * boost)
        })
        .filter(|(_, s)| *s > 0.0)
        .collect();
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    scored
        .into_iter()
        .take(limit.max(1))
        .map(|(i, _)| specs[i].clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_respects_char_boundary() {
        let s = "中文测试内容abcdef";
        let t = truncate_bytes(s, 7);
        assert!(t.len() <= 7);
        assert!(s.starts_with(&t));
    }

    #[test]
    fn bm25_finds_relevant_tool() {
        let specs = vec![
            json!({"type":"function","function":{"name":"http_request","description":"Send native HTTP request with session cookies"}}),
            json!({"type":"function","function":{"name":"insert_assets","description":"Insert assets into the asset graph"}}),
            json!({"type":"function","function":{"name":"report_finding","description":"Report a confirmed vulnerability finding"}}),
        ];
        let r = bm25_search_tools(&specs, "http request cookie", 2);
        assert_eq!(
            r[0].pointer("/function/name").and_then(|v| v.as_str()),
            Some("http_request")
        );
    }
}
