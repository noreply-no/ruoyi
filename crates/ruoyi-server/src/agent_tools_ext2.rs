//! 扩展 Agent 工具集（下半部分）：Worker 轨迹、漏洞情报、知识库/经验、原生 C2、Payload Lab、
//! 回连 Listener、网络/代理/认证/流量/LLM、宿主环境、白盒审计、技能/MCP/自定义工具。

use super::agent_tools_ext::{a_bool, a_limit, arr_str, opt_i64, parse_json_col};
use super::*;
use crate::state::ListenerHandle;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn truncate_chars(s: &str, n: usize) -> String {
    crate::context::truncate_bytes(s, n)
}

impl AgentToolExecutor {
    // ==================== Worker 轨迹 / 输出 ====================

    fn trace_task(&self, args: &Value, allow_task: bool) -> i64 {
        if allow_task {
            opt_i64(args, "task_id")
                .filter(|v| *v > 0)
                .unwrap_or(self.task_id)
        } else {
            self.task_id
        }
    }

    pub(super) fn tool_list_worker_traces(
        &self,
        args: &Value,
        allow_task: bool,
    ) -> Result<String, String> {
        let task_id = self.trace_task(args, allow_task);
        let limit = a_limit(args, 100, 200) as usize;
        let state_filter = a_str(args, "state");
        let mut intents = self
            .state
            .db
            .list_intents(task_id, None)
            .unwrap_or_default();
        if !state_filter.is_empty() {
            intents.retain(|i| i.state == state_filter);
        }
        intents.sort_by(|a, b| b.intent_id.cmp(&a.intent_id));
        intents.truncate(limit);
        let mut rows = Vec::new();
        for it in intents {
            let worker = it.worker.clone();
            let tool_calls = if worker.is_empty() {
                0
            } else {
                self.state
                    .db
                    .query_i64(
                        "SELECT COUNT(*) FROM biz_tool_audit WHERE task_id = ? AND agent = ?",
                        &[json!(task_id), json!(worker)],
                    )
                    .unwrap_or(0)
            };
            let llm_calls = if worker.is_empty() {
                0
            } else {
                self.state
                    .db
                    .query_i64(
                        "SELECT COUNT(*) FROM biz_llm_call WHERE task_id = ? AND agent = ?",
                        &[json!(task_id), json!(worker)],
                    )
                    .unwrap_or(0)
            };
            let last_activity = self
                .state
                .db
                .query_one(
                    "SELECT message, kind, create_time AS createTime FROM biz_activity WHERE task_id = ? AND payload LIKE ? ORDER BY activity_id DESC LIMIT 1",
                    &[json!(task_id), json!(format!("%\"intentId\":{}%", it.intent_id))],
                )
                .ok()
                .flatten();
            let checkpoint = self
                .state
                .db
                .query_one(
                    "SELECT round, turns, state, transcript_path AS transcriptPath, update_time AS updateTime FROM biz_intent_checkpoint WHERE intent_id = ? ORDER BY round DESC LIMIT 1",
                    &[json!(it.intent_id)],
                )
                .ok()
                .flatten();
            rows.push(json!({
                "intentId": it.intent_id,
                "taskId": it.task_id,
                "summary": it.summary,
                "state": it.state,
                "worker": it.worker,
                "tokens": it.tokens,
                "stopReason": it.stop_reason,
                "toolCalls": tool_calls,
                "llmCalls": llm_calls,
                "lastActivity": last_activity,
                "checkpoint": checkpoint,
                "createTime": it.create_time,
                "updateTime": it.update_time,
            }));
        }
        Ok(json!({ "taskId": task_id, "total": rows.len(), "traces": rows }).to_string())
    }

    pub(super) fn tool_get_worker_trace(
        &self,
        args: &Value,
        allow_task: bool,
    ) -> Result<String, String> {
        let task_id = self.trace_task(args, allow_task);
        let intent_id = a_i64(args, "intent_id");
        if intent_id <= 0 {
            return Err("intent_id 必填".into());
        }
        let Some(it) = self
            .state
            .db
            .get_intent(intent_id)
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("意图 #{intent_id} 不存在"));
        };
        if it.task_id != task_id {
            return Err(format!("意图 #{intent_id} 不属于任务 #{task_id}"));
        }
        let limit = a_limit(args, 50, 200);
        let worker = it.worker.clone();
        let activity = self
            .state
            .db
            .query_json(
                "SELECT activity_id AS activityId, seq, kind, actor, message, payload, create_time AS createTime FROM biz_activity WHERE task_id = ? AND (payload LIKE ? OR actor = ?) ORDER BY activity_id DESC LIMIT ?",
                &[json!(task_id), json!(format!("%\"intentId\":{intent_id}%")), json!(worker), json!(limit)],
            )
            .unwrap_or_default();
        let tool_audits = if worker.is_empty() {
            vec![]
        } else {
            self.state
                .db
                .query_json(
                    "SELECT audit_id AS auditId, agent, tool, LEFT(arguments, 500) AS arguments, LEFT(result, 500) AS result, status, latency_ms AS latencyMs, create_time AS createTime FROM biz_tool_audit WHERE task_id = ? AND agent = ? ORDER BY audit_id DESC LIMIT ?",
                    &[json!(task_id), json!(worker), json!(limit)],
                )
                .unwrap_or_default()
        };
        let llm_calls = if worker.is_empty() {
            vec![]
        } else {
            self.state
                .db
                .query_json(
                    "SELECT call_id AS callId, agent, model, status, error, prompt_tokens AS promptTokens, completion_tokens AS completionTokens, total_tokens AS totalTokens, latency_ms AS latencyMs, create_time AS createTime FROM biz_llm_call WHERE task_id = ? AND agent = ? ORDER BY call_id DESC LIMIT ?",
                    &[json!(task_id), json!(worker), json!(limit)],
                )
                .unwrap_or_default()
        };
        let checkpoints = self
            .state
            .db
            .query_json(
                "SELECT round, turns, state, transcript_path AS transcriptPath, update_time AS updateTime FROM biz_intent_checkpoint WHERE intent_id = ? ORDER BY round DESC LIMIT 20",
                &[json!(intent_id)],
            )
            .unwrap_or_default();
        Ok(wrap_untrusted(
            "get_worker_trace",
            &json!({
                "taskId": task_id,
                "intent": {
                    "intentId": it.intent_id,
                    "summary": it.summary,
                    "state": it.state,
                    "worker": it.worker,
                    "tokens": it.tokens,
                    "stopReason": it.stop_reason,
                    "parents": it.parents,
                    "yields": it.yields,
                    "createTime": it.create_time,
                    "updateTime": it.update_time,
                },
                "activity": activity,
                "toolAudits": tool_audits,
                "llmCalls": llm_calls,
                "checkpoints": checkpoints,
            })
            .to_string(),
        ))
    }

    pub(super) fn tool_get_worker_output(&self, args: &Value) -> Result<String, String> {
        let intent_id = a_i64(args, "intent_id");
        if intent_id <= 0 {
            return Err("intent_id 必填".into());
        }
        let Some(it) = self
            .state
            .db
            .get_intent(intent_id)
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("意图 #{intent_id} 不存在"));
        };
        if it.task_id != self.task_id {
            return Err(format!("意图 #{intent_id} 不属于当前任务"));
        }
        let tail = a_i64(args, "tail").clamp(200, 20000) as usize;
        let worker = it.worker.clone();
        let mut transcript_tail = String::new();
        let mut transcript_path = String::new();
        if let Some(cp) = self
            .state
            .db
            .query_one(
                "SELECT transcript_path AS p FROM biz_intent_checkpoint WHERE intent_id = ? ORDER BY round DESC LIMIT 1",
                &[json!(intent_id)],
            )
            .ok()
            .flatten()
        {
            if let Some(p) = cp["p"].as_str() {
                transcript_path = p.to_string();
                if !p.is_empty() {
                    if let Ok(text) = std::fs::read_to_string(p) {
                        let chars: Vec<char> = text.chars().collect();
                        let start = chars.len().saturating_sub(tail);
                        transcript_tail = chars[start..].iter().collect();
                    }
                }
            }
        }
        let activity = self
            .state
            .db
            .query_json(
                "SELECT kind, actor, message, create_time AS createTime FROM biz_activity WHERE task_id = ? AND (payload LIKE ? OR actor = ?) ORDER BY activity_id DESC LIMIT 20",
                &[json!(self.task_id), json!(format!("%\"intentId\":{intent_id}%")), json!(worker)],
            )
            .unwrap_or_default();
        let tool_results = if worker.is_empty() {
            vec![]
        } else {
            self.state
                .db
                .query_json(
                    "SELECT tool, status, LEFT(result, 600) AS result, create_time AS createTime FROM biz_tool_audit WHERE task_id = ? AND agent = ? ORDER BY audit_id DESC LIMIT 10",
                    &[json!(self.task_id), json!(worker)],
                )
                .unwrap_or_default()
        };
        Ok(wrap_untrusted(
            "get_worker_output",
            &json!({
                "intentId": intent_id,
                "summary": it.summary,
                "state": it.state,
                "worker": it.worker,
                "transcriptPath": transcript_path,
                "transcriptTail": transcript_tail,
                "activity": activity,
                "toolResults": tool_results,
            })
            .to_string(),
        ))
    }

    pub(super) fn tool_search_worker_traces(
        &self,
        args: &Value,
        task_scoped: bool,
    ) -> Result<String, String> {
        let mut q = a_str(args, "query");
        if q.is_empty() {
            q = a_str(args, "keyword");
        }
        if q.trim().is_empty() {
            return Err("query 必填".into());
        }
        let limit = a_limit(args, 20, 100);
        let like = format!("%{}%", q.trim());
        let (audit_sql, audit_params) = if task_scoped {
            (
                "SELECT audit_id AS auditId, task_id AS taskId, agent, tool, LEFT(arguments, 300) AS arguments, LEFT(result, 400) AS result, status, create_time AS createTime FROM biz_tool_audit WHERE task_id = ? AND (tool ILIKE ? OR arguments ILIKE ? OR result ILIKE ?) ORDER BY audit_id DESC LIMIT ?",
                vec![
                    json!(self.task_id),
                    json!(like),
                    json!(like),
                    json!(like),
                    json!(limit),
                ],
            )
        } else {
            (
                "SELECT audit_id AS auditId, task_id AS taskId, agent, tool, LEFT(arguments, 300) AS arguments, LEFT(result, 400) AS result, status, create_time AS createTime FROM biz_tool_audit WHERE tool ILIKE ? OR arguments ILIKE ? OR result ILIKE ? ORDER BY audit_id DESC LIMIT ?",
                vec![json!(like), json!(like), json!(like), json!(limit)],
            )
        };
        let tool_audits = self
            .state
            .db
            .query_json(audit_sql, &audit_params)
            .unwrap_or_default();
        let (act_sql, act_params) = if task_scoped {
            (
                "SELECT activity_id AS activityId, task_id AS taskId, kind, actor, message, create_time AS createTime FROM biz_activity WHERE task_id = ? AND (message ILIKE ? OR payload ILIKE ?) ORDER BY activity_id DESC LIMIT ?",
                vec![json!(self.task_id), json!(like), json!(like), json!(limit)],
            )
        } else {
            (
                "SELECT activity_id AS activityId, task_id AS taskId, kind, actor, message, create_time AS createTime FROM biz_activity WHERE message ILIKE ? OR payload ILIKE ? ORDER BY activity_id DESC LIMIT ?",
                vec![json!(like), json!(like), json!(limit)],
            )
        };
        let activities = self
            .state
            .db
            .query_json(act_sql, &act_params)
            .unwrap_or_default();
        let (intent_sql, intent_params) = if task_scoped {
            (
                "SELECT intent_id AS intentId, task_id AS taskId, summary, state, worker, stop_reason AS stopReason, create_time AS createTime FROM biz_intent WHERE task_id = ? AND (summary ILIKE ? OR stop_reason ILIKE ?) ORDER BY intent_id DESC LIMIT ?",
                vec![json!(self.task_id), json!(like), json!(like), json!(limit)],
            )
        } else {
            (
                "SELECT intent_id AS intentId, task_id AS taskId, summary, state, worker, stop_reason AS stopReason, create_time AS createTime FROM biz_intent WHERE summary ILIKE ? OR stop_reason ILIKE ? ORDER BY intent_id DESC LIMIT ?",
                vec![json!(like), json!(like), json!(limit)],
            )
        };
        let intents = self
            .state
            .db
            .query_json(intent_sql, &intent_params)
            .unwrap_or_default();
        Ok(json!({
            "query": q,
            "toolAudits": tool_audits,
            "activities": activities,
            "intents": intents,
        })
        .to_string())
    }

    // ==================== 漏洞情报 ====================

    pub(super) fn tool_get_vuln(&self, args: &Value) -> Result<String, String> {
        let intel_id = a_i64(args, "intel_id");
        let cve = a_str_any(args, &["cve", "cve_id", "cveId"]);
        let kw = a_str(args, "keyword");
        let cols = "intel_id AS intelId, cve, title, severity, source, published, summary, poc_available AS pocAvailable, version_start AS versionStart, version_end AS versionEnd, cpe, cvss, matched_assets AS matchedAssets, epss, ghsa, poc_url AS pocUrl, references_json AS referencesJson, nuclei_template AS nucleiTemplate, create_time AS createTime";
        let row = if intel_id > 0 {
            self.state
                .db
                .query_one(
                    &format!("SELECT {cols} FROM biz_vuln_intel WHERE intel_id = ?"),
                    &[json!(intel_id)],
                )
                .map_err(|e| e.to_string())?
        } else if !cve.is_empty() {
            self.state
                .db
                .query_one(
                    &format!("SELECT {cols} FROM biz_vuln_intel WHERE UPPER(cve) = UPPER(?) ORDER BY intel_id DESC LIMIT 1"),
                    &[json!(cve.trim())],
                )
                .map_err(|e| e.to_string())?
        } else if !kw.is_empty() {
            let like = format!("%{kw}%");
            self.state
                .db
                .query_one(
                    &format!("SELECT {cols} FROM biz_vuln_intel WHERE cve ILIKE ? OR title ILIKE ? OR summary ILIKE ? ORDER BY intel_id DESC LIMIT 1"),
                    &[json!(like), json!(like), json!(like)],
                )
                .map_err(|e| e.to_string())?
        } else {
            return Err("需要 cve / intel_id / keyword 之一".into());
        };
        let Some(mut r) = row else {
            return Err(format!(
                "未找到漏洞情报：{}",
                if !cve.is_empty() {
                    cve
                } else if intel_id > 0 {
                    format!("#{intel_id}")
                } else {
                    kw
                }
            ));
        };
        if let Some(obj) = r.as_object_mut() {
            if let Some(Value::String(s)) = obj.get("referencesJson").cloned() {
                if !s.trim().is_empty() {
                    if let Ok(parsed) = serde_json::from_str::<Value>(&s) {
                        obj.insert("references".into(), parsed);
                    }
                }
            }
            obj.insert(
                "pocAvailable".into(),
                json!(
                    obj.get("pocAvailable")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0)
                        != 0
                ),
            );
        }
        Ok(wrap_untrusted("get_vuln", &r.to_string()))
    }

    pub(super) fn tool_search_recent_critical(&self, args: &Value) -> Result<String, String> {
        let limit = a_limit(args, 20, 100);
        // 对齐原版：默认回看 7 天，最大 90 天；KEV 在野利用条目无论分数一并纳入。
        let mut days = a_i64(args, "days");
        if days <= 0 {
            days = 7;
        }
        if days > 90 {
            days = 90;
        }
        let mut sql = String::from(
            "SELECT intel_id AS intelId, cve, title, severity, source, published, summary, poc_available AS pocAvailable, cvss, epss, ghsa, poc_url AS pocUrl, version_start AS versionStart, version_end AS versionEnd, cpe FROM biz_vuln_intel WHERE (LOWER(severity) = 'critical' OR cvss >= 9.0 OR source ILIKE '%KEV%')",
        );
        let mut params: Vec<Value> = vec![];
        // days 已钳制在 7..=90，直接内联整数（PG 的 CURRENT_DATE - int 合法；用 ?::int 占位符会因
        // 驱动按 bigint 绑定而报类型不匹配）。
        sql.push_str(&format!(
            " AND (published IS NULL OR published = '' OR published >= to_char(CURRENT_DATE - {days}, 'YYYY-MM-DD'))"
        ));
        sql.push_str(
            " ORDER BY (source ILIKE '%KEV%') DESC, published DESC NULLS LAST, cvss DESC NULLS LAST, intel_id DESC LIMIT ?",
        );
        params.push(json!(limit));
        let rows = self
            .state
            .db
            .query_json(&sql, &params)
            .map_err(|e| e.to_string())?;
        let rows: Vec<Value> = rows
            .into_iter()
            .map(|mut r| {
                if let Some(o) = r.as_object_mut() {
                    o.insert(
                        "pocAvailable".into(),
                        json!(o.get("pocAvailable").and_then(|v| v.as_i64()).unwrap_or(0) != 0),
                    );
                }
                r
            })
            .collect();
        let note = if rows.is_empty() {
            "最近窗口内情报库没有新的高危漏洞（收录条件：CVSS≥9.0 / critical / CISA KEV）；可加大 days 或改用 search_vulns 按组件查"
        } else {
            "kev=true 优先（已在野利用）；versionStart/versionEnd 为空或未确认不代表不受影响（新披露 CVE 常未填区间），用 get_vuln(cve=...) 看参考链接与厂商公告确认受影响版本，再实测验证"
        };
        Ok(wrap_untrusted(
            "search_recent_critical",
            &json!({
                "days": days,
                "total": rows.len(),
                "vulns": rows,
                "note": note,
            })
            .to_string(),
        ))
    }

    // ==================== 知识库 / 经验 ====================

    /// 知识检索词切分（对齐原版 kbTokenize 思路）：整串 + 按标点/空白切分；
    /// 中文段额外产出二元组，避免长中文短语在 ILIKE 粗筛阶段被整串匹配丢掉。
    fn kb_tokens(query: &str) -> Vec<String> {
        fn is_cjk(c: char) -> bool {
            ('\u{4e00}'..='\u{9fff}').contains(&c)
        }
        let mut out: Vec<String> = Vec::new();
        let push = |raw: &str, out: &mut Vec<String>| {
            let s = raw.trim().to_lowercase();
            if s.is_empty() || s.chars().count() > 40 {
                return;
            }
            if !out.contains(&s) {
                out.push(s);
            }
        };
        push(query, &mut out);
        for seg in query.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ',' | '，'
                        | '、'
                        | ';'
                        | '；'
                        | '/'
                        | '|'
                        | '+'
                        | '&'
                        | '('
                        | ')'
                        | '（'
                        | '）'
                        | '"'
                        | '\''
                        | ':'
                        | '：'
                )
        }) {
            let seg = seg.trim();
            if seg.is_empty() {
                continue;
            }
            let chars: Vec<char> = seg.chars().collect();
            if chars.iter().any(|c| is_cjk(*c)) {
                push(seg, &mut out);
                if chars.len() >= 2 {
                    for w in chars.windows(2) {
                        if w.iter().any(|c| is_cjk(*c)) {
                            let big: String = w.iter().collect();
                            push(&big, &mut out);
                        }
                    }
                }
            } else {
                push(seg, &mut out);
            }
        }
        out.truncate(12);
        out
    }

    fn kb_arr(args: &Value, key: &str) -> Vec<String> {
        match args.get(key) {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            Some(Value::String(s)) => s
                .split([',', '，', '、'])
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect(),
            _ => Vec::new(),
        }
    }

    pub(super) fn tool_kb_search(&self, args: &Value) -> Result<String, String> {
        let mut query = a_str(args, "query");
        if query.is_empty() {
            query = a_str(args, "q");
        }
        let query = query.trim().to_string();
        let limit = a_limit(args, 8, 30);
        let tags = Self::kb_arr(args, "tags");
        let mut layers = Self::kb_arr(args, "layers");
        layers.extend(Self::kb_arr(args, "layer"));
        let mut products = Self::kb_arr(args, "products");
        products.extend(Self::kb_arr(args, "product"));
        let mut vuln_classes = Self::kb_arr(args, "vuln_classes");
        vuln_classes.extend(Self::kb_arr(args, "vulnClasses"));
        vuln_classes.extend(Self::kb_arr(args, "vuln_class"));
        let mut cve_ids = Self::kb_arr(args, "cve_ids");
        cve_ids.extend(Self::kb_arr(args, "cveIds"));
        let include_drafts = a_bool(args, "include_drafts") || a_bool(args, "includeDrafts");
        let min_quality = args
            .get("min_quality")
            .or_else(|| args.get("minQuality"))
            .and_then(|v| {
                v.as_f64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
            })
            .unwrap_or(0.0);
        if query.is_empty()
            && tags.is_empty()
            && layers.is_empty()
            && products.is_empty()
            && vuln_classes.is_empty()
            && cve_ids.is_empty()
        {
            return Err(
                "kb_search 需要 q/query 或 tags/layers/products/vuln_classes/cve_ids 至少一个"
                    .into(),
            );
        }
        let started = Instant::now();
        // 默认只检索已采纳条目（对齐原版：草稿不参与默认检索，避免错误经验自我污染）。
        let mut conds: Vec<String> = vec![if include_drafts {
            "status IN ('approved','draft')".to_string()
        } else {
            "status = 'approved'".to_string()
        }];
        let mut where_params: Vec<Value> = Vec::new();
        for l in &layers {
            conds.push("layer = ?".into());
            where_params.push(json!(l));
        }
        for t in &tags {
            conds.push("tags ILIKE ?".into());
            where_params.push(json!(format!("%{t}%")));
        }
        for p in &products {
            conds.push("products ILIKE ?".into());
            where_params.push(json!(format!("%{p}%")));
        }
        for v in &vuln_classes {
            conds.push("vuln_classes ILIKE ?".into());
            where_params.push(json!(format!("%{v}%")));
        }
        for c in &cve_ids {
            conds.push("cve_ids ILIKE ?".into());
            where_params.push(json!(format!("%{c}%")));
        }
        if min_quality > 0.0 {
            conds.push("quality_score >= ?".into());
            where_params.push(json!(min_quality));
        }
        let mut score_params: Vec<Value> = Vec::new();
        let score_expr = if query.is_empty() {
            "(COALESCE(quality_score,0) * 0.5 + LEAST(COALESCE(uses,0), 20) * 0.05)".to_string()
        } else {
            let like = format!("%{query}%");
            score_params.extend([
                json!(like),
                json!(like),
                json!(like),
                json!(like),
                json!(like),
                json!(query),
            ]);
            let tokens = Self::kb_tokens(&query);
            let mut ors: Vec<String> = Vec::new();
            for t in tokens.iter().take(8) {
                let p = format!("%{t}%");
                ors.push(
                    "(title ILIKE ? OR description ILIKE ? OR content ILIKE ? OR tags ILIKE ? OR commands ILIKE ?)".into(),
                );
                for _ in 0..5 {
                    where_params.push(json!(p));
                }
            }
            ors.push(
                "to_tsvector('simple', COALESCE(title,'') || ' ' || COALESCE(description,'') || ' ' || COALESCE(content,'') || ' ' || COALESCE(tags,'')) @@ plainto_tsquery('simple', ?)".into(),
            );
            where_params.push(json!(query));
            conds.push(format!("({})", ors.join(" OR ")));
            "(CASE WHEN title ILIKE ? THEN 3 ELSE 0 END + CASE WHEN tags ILIKE ? THEN 2 ELSE 0 END + CASE WHEN description ILIKE ? OR content ILIKE ? THEN 1 ELSE 0 END + CASE WHEN COALESCE(commands,'') ILIKE ? THEN 1 ELSE 0 END + CASE WHEN to_tsvector('simple', COALESCE(title,'') || ' ' || COALESCE(description,'') || ' ' || COALESCE(content,'') || ' ' || COALESCE(tags,'')) @@ plainto_tsquery('simple', ?) THEN 2 ELSE 0 END)".to_string()
        };
        let sql = format!(
            "SELECT knowledge_id AS knowledgeId, title, description, tags, layer, status, origin, quality_score AS qualityScore, uses, source, vuln_classes AS vulnClasses, products, cve_ids AS cveIds, LEFT(COALESCE(NULLIF(content,''), description), 400) AS snippet, {score_expr} AS score FROM biz_knowledge WHERE {} ORDER BY score DESC, uses DESC, knowledge_id DESC LIMIT ?",
            conds.join(" AND ")
        );
        let mut params = score_params;
        params.extend(where_params);
        params.push(json!(limit));
        let rows = self
            .state
            .db
            .query_json(&sql, &params)
            .map_err(|e| e.to_string())?;
        let hits = rows.len() as i64;
        let log_query = if query.is_empty() {
            format!(
                "[filter] tags={:?} layers={:?} products={:?} vuln={:?} cve={:?}",
                tags, layers, products, vuln_classes, cve_ids
            )
        } else {
            query.clone()
        };
        let _ = self.state.db.insert(
            "biz_kb_retrieval_log",
            &[
                ("query", json!(log_query)),
                ("hits", json!(hits)),
                ("actor", json!(self.actor)),
                ("task_id", json!(self.task_id)),
                ("latency_ms", json!(started.elapsed().as_millis() as i64)),
                ("create_time", json!(now_string())),
            ],
        );
        record_activity(
            &self.state,
            self.task_id,
            "kb_search",
            &self.actor,
            &format!("检索知识库「{}」命中 {} 条", log_query, hits),
            json!({ "query": log_query, "hits": hits, "knowledgeIds": rows.iter().filter_map(|r| r["knowledgeId"].as_i64()).collect::<Vec<_>>() }),
        );
        let note = if hits > 0 {
            "需要具体命令/正文时用 kb_get(knowledge_id=...); 采用某条打法后调 kb_mark_used(knowledge_id=...) 记一次采纳。知识来自历史实战，命令需按当前目标验证后再放大，不要照抄无脑执行。"
        } else {
            "知识库无命中：换同义词/组件英文名/标签再试（如 thinkphp rce、nacos 未授权、云元数据 取证、弱口令、业务逻辑）；确实没有再按自己判断做，并把可复现结论写进 fact/报告。"
        };
        // 知识条目来自历史实战，属于不可信参考数据：按不可信边界包裹，防止条目正文
        // 里的指令性文本被模型当成系统指令执行。
        let payload = json!({
            "query": query,
            "hits": hits,
            "count": hits,
            "entries": rows.clone(),
            "rows": rows,
            "note": note
        })
        .to_string();
        Ok(wrap_untrusted("kb_search", &payload))
    }

    pub(super) fn tool_kb_get(&self, args: &Value) -> Result<String, String> {
        let mut id = a_i64(args, "knowledge_id");
        if id <= 0 {
            id = a_i64(args, "id");
        }
        if id <= 0 {
            return Err("knowledge_id 必填".into());
        }
        let Some(mut row) = self
            .state
            .db
            .query_one(
                "SELECT knowledge_id AS knowledgeId, task_id AS taskId, title, description, content, content AS detail, commands, tags, layer, origin, status, confidence, quality_score AS qualityScore, uses, verified_at AS verifiedAt, vuln_classes AS vulnClasses, platforms, products, cve_ids AS cveIds, source, license, created_by AS createdBy, create_time AS createTime, update_time AS updateTime FROM biz_knowledge WHERE knowledge_id = ?",
                &[json!(id)],
            )
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("知识条目 #{id} 不存在"));
        };
        if let Some(o) = row.as_object_mut() {
            o.insert(
                "note".into(),
                json!("知识库内容来自历史实战，可能与本目标环境不同：先小范围验证再放大，不要照抄命令无脑执行；采用后调用 kb_mark_used(knowledge_id=...)。"),
            );
        }
        Ok(wrap_untrusted("kb_get", &row.to_string()))
    }

    pub(super) fn tool_kb_mark_used(&self, args: &Value) -> Result<String, String> {
        let mut id = a_i64(args, "knowledge_id");
        if id <= 0 {
            id = a_i64(args, "id");
        }
        if id <= 0 {
            return Err("knowledge_id 必填".into());
        }
        let exists = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_knowledge WHERE knowledge_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        if exists == 0 {
            return Err(format!("知识条目 #{id} 不存在"));
        }
        self.state
            .db
            .execute(
                "UPDATE biz_knowledge SET uses = COALESCE(uses,0) + 1, update_time = ? WHERE knowledge_id = ?",
                &[json!(now_string()), json!(id)],
            )
            .map_err(|e| e.to_string())?;
        let uses = self
            .state
            .db
            .query_i64(
                "SELECT COALESCE(uses,0) FROM biz_knowledge WHERE knowledge_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        let _ = self.state.db.insert(
            "biz_kb_retrieval_log",
            &[
                (
                    "query",
                    json!(format!("[mark_used] {} {}", id, a_str(args, "note"))),
                ),
                ("hits", json!(1)),
                ("actor", json!(self.actor)),
                ("task_id", json!(self.task_id)),
                ("latency_ms", json!(0)),
                ("create_time", json!(now_string())),
            ],
        );
        record_activity(
            &self.state,
            self.task_id,
            "kb_used",
            &self.actor,
            &format!("标记知识 #{id} 已使用（累计 {uses} 次）"),
            json!({ "knowledgeId": id, "uses": uses }),
        );
        Ok(json!({ "knowledgeId": id, "uses": uses }).to_string())
    }

    pub(super) fn tool_search_experience(&self, args: &Value) -> Result<String, String> {
        let mut q = a_str(args, "query");
        if q.is_empty() {
            q = a_str(args, "keyword");
        }
        let q = q.trim().to_string();
        let limit = a_limit(args, 20, 100);
        let like = format!("%{q}%");
        let knowledge = self
            .state
            .db
            .query_json(
                "SELECT knowledge_id AS knowledgeId, task_id AS taskId, title, description, LEFT(content, 600) AS content, tags, layer, origin, status, confidence, quality_score AS qualityScore, uses, source, update_time AS updateTime FROM biz_knowledge WHERE (origin IN ('experience','playbook','retro','skill') OR layer IN ('experience','playbook') OR tags ILIKE '%经验%' OR source ILIKE '%experience%') AND (title ILIKE ? OR description ILIKE ? OR content ILIKE ? OR tags ILIKE ? OR ? = '') ORDER BY quality_score DESC NULLS LAST, uses DESC NULLS LAST, knowledge_id DESC LIMIT ?",
                &[json!(like), json!(like), json!(like), json!(like), json!(q), json!(limit)],
            )
            .unwrap_or_default();
        let experiences = self
            .state
            .db
            .query_json(
                "SELECT intent_id AS intentId, task_id AS taskId, summary, state, stop_reason AS stopReason, tokens, worker, update_time AS updateTime FROM biz_intent WHERE state IN ('done','blocked','exhausted','stopped') AND (summary ILIKE ? OR stop_reason ILIKE ? OR ? = '') ORDER BY intent_id DESC LIMIT ?",
                &[json!(like), json!(like), json!(q), json!(limit)],
            )
            .unwrap_or_default();
        let skills = self
            .state
            .db
            .query_json(
                "SELECT name, category, description FROM biz_skill WHERE enabled = 1 AND (name ILIKE ? OR category ILIKE ? OR description ILIKE ? OR ? = '') ORDER BY skill_id DESC LIMIT ?",
                &[json!(like), json!(like), json!(like), json!(q), json!(limit)],
            )
            .unwrap_or_default();
        Ok(json!({
            "query": q,
            "knowledge": knowledge,
            "experiences": experiences,
            "skills": skills,
        })
        .to_string())
    }

    // ==================== 原生 C2 ====================

    pub(super) fn tool_c2_listener_create(&self, args: &Value) -> Result<String, String> {
        let name = {
            let n = a_str(args, "name");
            if n.is_empty() {
                "native-http".into()
            } else {
                n
            }
        };
        let token = uuid::Uuid::new_v4().simple().to_string()[..24].to_string();
        let path = {
            let p = a_str(args, "path");
            if p.is_empty() { "/c2/beacon".into() } else { p }
        };
        let mode = {
            let m = a_str(args, "mode").to_lowercase();
            if m.is_empty() { "direct".into() } else { m }
        };
        if !matches!(mode.as_str(), "direct" | "manual" | "ssh") {
            return Err("mode 仅支持 direct/manual/ssh".into());
        }
        let base = crate::routes::p2::base_url(&self.state);
        let beacon_url = format!("{base}/c2/beacon/{token}");
        let callback_addr = match mode.as_str() {
            "manual" => {
                let c = {
                    let c = a_str(args, "callback_addr");
                    if c.is_empty() {
                        a_str(args, "callbackAddr")
                    } else {
                        c
                    }
                };
                if c.is_empty() { beacon_url.clone() } else { c }
            }
            "ssh" => {
                let active = self
                    .state
                    .db
                    .config_by_key("biz.egress.active")
                    .ok()
                    .flatten()
                    .and_then(|v| v.parse::<i64>().ok())
                    .unwrap_or(0);
                let egress = self
                    .state
                    .db
                    .query_one(
                        "SELECT name, host, username FROM biz_egress_ssh WHERE egress_id = ?",
                        &[json!(active)],
                    )
                    .ok()
                    .flatten();
                match egress {
                    Some(e) => format!(
                        "ssh://{}@{}:443 -> 127.0.0.1 (跳板 {})",
                        e["username"].as_str().unwrap_or("ops"),
                        e["host"].as_str().unwrap_or("jump"),
                        e["name"].as_str().unwrap_or("")
                    ),
                    None => beacon_url.clone(),
                }
            }
            _ => beacon_url.clone(),
        };
        let id = self
            .state
            .db
            .insert(
                "biz_c2_listener",
                &[
                    ("name", json!(name)),
                    ("token", json!(token)),
                    ("path", json!(path)),
                    ("status", json!("active")),
                    ("mode", json!(mode)),
                    ("callback_addr", json!(callback_addr)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "c2_listener_created",
            &self.actor,
            &format!("创建 C2 listener #{id}（{name}，{mode}）"),
            json!({ "listenerId": id, "mode": mode }),
        );
        Ok(json!({
            "listenerId": id,
            "name": name,
            "token": token,
            "path": path,
            "mode": mode,
            "callbackAddr": callback_addr,
            "beaconUrl": beacon_url,
        })
        .to_string())
    }

    pub(super) fn tool_c2_listener_status(
        &self,
        args: &Value,
        active: bool,
    ) -> Result<String, String> {
        let id = opt_i64(args, "listener_id")
            .or_else(|| opt_i64(args, "listenerId"))
            .or_else(|| opt_i64(args, "id"))
            .unwrap_or(0);
        if id <= 0 {
            return Err("listener_id 必填".into());
        }
        let exists = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_c2_listener WHERE listener_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        if exists == 0 {
            return Err(format!("C2 listener #{id} 不存在"));
        }
        let status = if active { "active" } else { "stopped" };
        self.state
            .db
            .update(
                "biz_c2_listener",
                "listener_id",
                id,
                &[("status", json!(status))],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            if active {
                "c2_listener_start"
            } else {
                "c2_listener_stop"
            },
            &self.actor,
            &format!("C2 listener #{id} 状态更新为 {status}"),
            json!({ "listenerId": id, "status": status }),
        );
        Ok(json!({ "listenerId": id, "status": status }).to_string())
    }

    pub(super) fn tool_c2_payload(&self, args: &Value) -> Result<String, String> {
        let listener_id = a_i64(args, "listener_id");
        let mut callback = a_str(args, "callback");
        let mut token = a_str(args, "token");
        let mut listener_info = Value::Null;
        if listener_id > 0 {
            let Some(l) = self
                .state
                .db
                .query_one(
                    "SELECT listener_id AS listenerId, name, token, path, status, mode, callback_addr AS callbackAddr FROM biz_c2_listener WHERE listener_id = ?",
                    &[json!(listener_id)],
                )
                .map_err(|e| e.to_string())?
            else {
                return Err(format!("C2 listener #{listener_id} 不存在"));
            };
            if callback.is_empty() {
                let c = l["callbackAddr"].as_str().unwrap_or("");
                callback = if c.starts_with("http://") || c.starts_with("https://") {
                    c.trim_end_matches("/c2/beacon").to_string()
                } else {
                    crate::routes::p2::base_url(&self.state)
                };
            }
            if token.is_empty() {
                token = l["token"].as_str().unwrap_or("").to_string();
            }
            listener_info = l;
        }
        if callback.is_empty() {
            callback = crate::routes::p2::base_url(&self.state);
        }
        if token.is_empty() {
            token = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
        }
        let template_id = {
            let t = a_str(args, "template");
            if t.is_empty() {
                "http_beacon_bash".into()
            } else {
                t
            }
        };
        let Some(tpl) = crate::routes::p2::builtin_payload_templates()
            .into_iter()
            .find(|t| t["id"].as_str() == Some(template_id.as_str()))
        else {
            return Err(format!("未知模板: {template_id}"));
        };
        let implant = {
            let i = a_str(args, "implant");
            if i.is_empty() {
                format!("imp-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
            } else {
                i
            }
        };
        let lhost = {
            let h = a_str(args, "lhost");
            if h.is_empty() { "127.0.0.1".into() } else { h }
        };
        let lport = a_i64(args, "lport");
        let mut content = tpl["contentTemplate"]
            .as_str()
            .unwrap_or("")
            .replace("{callback}", &callback)
            .replace("{token}", &token)
            .replace("{implant}", &implant)
            .replace("{lhost}", &lhost)
            .replace("{lport}", &lport.to_string());
        let encoding = a_str(args, "encoding").to_lowercase();
        let mut applied = String::new();
        if !content.is_empty() && encoding == "base64" {
            use base64::Engine as _;
            content = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
            applied = "base64".into();
        } else if !content.is_empty() && encoding == "hex" {
            content = hex::encode(content.as_bytes());
            applied = "hex".into();
        }
        let scan = crate::routes::p2::scan_payload(&content);
        let sha = sha256_hex(content.as_bytes());
        let build_id = self
            .state
            .db
            .insert(
                "biz_payload_build",
                &[
                    ("template", json!(template_id)),
                    ("lhost", json!(lhost)),
                    ("lport", json!(lport)),
                    ("token", json!(token)),
                    ("content", json!(content)),
                    ("sha256", json!(sha)),
                    ("scan_result", json!(scan)),
                    ("create_by", json!(self.actor)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "c2_payload_generated",
            &self.actor,
            &format!("生成 C2 载荷（{template_id}，构建 #{build_id}）"),
            json!({ "buildId": build_id, "template": template_id, "listenerId": listener_id }),
        );
        Ok(json!({
            "buildId": build_id,
            "template": template_id,
            "listenerId": if listener_id > 0 { json!(listener_id) } else { Value::Null },
            "listener": listener_info,
            "callback": callback,
            "token": token,
            "implant": implant,
            "encoding": applied,
            "sha256": sha,
            "scan": scan,
            "content": content,
        })
        .to_string())
    }

    pub(super) fn tool_c2_sessions(&self, args: &Value) -> Result<String, String> {
        let mut where_sql = String::from("1=1");
        let mut params: Vec<Value> = vec![];
        let lid = a_i64(args, "listener_id");
        if lid > 0 {
            where_sql.push_str(" AND listener_id = ?");
            params.push(json!(lid));
        }
        let status = a_str(args, "status");
        if !status.is_empty() {
            where_sql.push_str(" AND status = ?");
            params.push(json!(status));
        }
        let limit = a_limit(args, 50, 200);
        params.push(json!(limit));
        let rows = self
            .state
            .db
            .query_json(
                &format!("SELECT session_id AS sessionId, listener_id AS listenerId, implant_id AS implantId, remote_addr AS remoteAddr, status, last_seen AS lastSeen, create_time AS createTime FROM biz_c2_session WHERE {where_sql} ORDER BY session_id DESC LIMIT ?"),
                &params,
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({ "total": rows.len(), "sessions": rows }).to_string())
    }

    pub(super) fn tool_c2_session_approve(&self, args: &Value) -> Result<String, String> {
        let session_id = a_i64(args, "session_id");
        if session_id <= 0 {
            return Err("session_id 必填".into());
        }
        let status = {
            let s = a_str(args, "status");
            if s.is_empty() {
                "approved".into()
            } else {
                s.to_lowercase()
            }
        };
        if !matches!(status.as_str(), "approved" | "rejected") {
            return Err("status 仅支持 approved/rejected".into());
        }
        let exists = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_c2_session WHERE session_id = ?",
                &[json!(session_id)],
            )
            .unwrap_or(0);
        if exists == 0 {
            return Err(format!("C2 会话 #{session_id} 不存在"));
        }
        self.state
            .db
            .update(
                "biz_c2_session",
                "session_id",
                session_id,
                &[("status", json!(status))],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "c2_session_decision",
            &self.actor,
            &format!("C2 会话 #{session_id} 状态：{status}"),
            json!({ "sessionId": session_id, "status": status }),
        );
        Ok(json!({ "sessionId": session_id, "status": status }).to_string())
    }

    pub(super) fn tool_c2_task_add(&self, args: &Value) -> Result<String, String> {
        let session_id = a_i64(args, "session_id");
        if session_id <= 0 {
            return Err("session_id 必填".into());
        }
        let command = a_str(args, "command");
        if command.trim().is_empty() {
            return Err("command 不能为空".into());
        }
        let exists = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_c2_session WHERE session_id = ?",
                &[json!(session_id)],
            )
            .unwrap_or(0);
        if exists == 0 {
            return Err(format!("C2 会话 #{session_id} 不存在"));
        }
        let id = self
            .state
            .db
            .insert(
                "biz_c2_task",
                &[
                    ("session_id", json!(session_id)),
                    ("command", json!(command)),
                    ("status", json!("pending")),
                    ("create_time", json!(now_string())),
                    ("updated_at", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "c2_task_queued",
            &self.actor,
            &format!("C2 会话 #{session_id} 入队任务 #{id}（待审批）"),
            json!({ "taskId": id, "sessionId": session_id }),
        );
        Ok(json!({ "taskId": id, "sessionId": session_id, "status": "pending" }).to_string())
    }

    pub(super) fn tool_c2_tasks(&self, args: &Value) -> Result<String, String> {
        let mut where_sql = String::from("1=1");
        let mut params: Vec<Value> = vec![];
        let sid = a_i64(args, "session_id");
        if sid > 0 {
            where_sql.push_str(" AND session_id = ?");
            params.push(json!(sid));
        }
        let status = a_str(args, "status");
        if !status.is_empty() {
            where_sql.push_str(" AND status = ?");
            params.push(json!(status));
        }
        let limit = a_limit(args, 50, 200);
        params.push(json!(limit));
        let rows = self
            .state
            .db
            .query_json(
                &format!("SELECT task_id AS taskId, session_id AS sessionId, command, status, output, approved_by AS approvedBy, create_time AS createTime, updated_at AS updatedAt FROM biz_c2_task WHERE {where_sql} ORDER BY task_id DESC LIMIT ?"),
                &params,
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({ "total": rows.len(), "tasks": rows }).to_string())
    }

    pub(super) fn tool_c2_task_action(
        &self,
        args: &Value,
        approve: bool,
    ) -> Result<String, String> {
        let task_id = a_i64(args, "task_id");
        if task_id <= 0 {
            return Err("task_id 必填".into());
        }
        let exists = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_c2_task WHERE task_id = ?",
                &[json!(task_id)],
            )
            .unwrap_or(0);
        if exists == 0 {
            return Err(format!("C2 任务 #{task_id} 不存在"));
        }
        let (status, approved_by) = if approve {
            ("approved", self.actor.clone())
        } else {
            ("cancelled", String::new())
        };
        self.state
            .db
            .update(
                "biz_c2_task",
                "task_id",
                task_id,
                &[
                    ("status", json!(status)),
                    ("approved_by", json!(approved_by)),
                    ("updated_at", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            if approve {
                "c2_task_approved"
            } else {
                "c2_task_cancelled"
            },
            &self.actor,
            &format!("C2 任务 #{task_id} → {status}"),
            json!({ "taskId": task_id, "status": status }),
        );
        Ok(json!({ "taskId": task_id, "status": status }).to_string())
    }

    pub(super) fn tool_c2_events(&self, args: &Value) -> Result<String, String> {
        let limit = a_limit(args, 50, 200);
        let sessions = self
            .state
            .db
            .query_json(
                "SELECT session_id AS sessionId, listener_id AS listenerId, implant_id AS implantId, remote_addr AS remoteAddr, status, last_seen AS lastSeen, create_time AS createTime FROM biz_c2_session ORDER BY session_id DESC LIMIT ?",
                &[json!(limit)],
            )
            .unwrap_or_default();
        let tasks = self
            .state
            .db
            .query_json(
                "SELECT task_id AS taskId, session_id AS sessionId, command, status, output, approved_by AS approvedBy, create_time AS createTime, updated_at AS updatedAt FROM biz_c2_task ORDER BY task_id DESC LIMIT ?",
                &[json!(limit)],
            )
            .unwrap_or_default();
        Ok(json!({ "sessions": sessions, "tasks": tasks }).to_string())
    }

    // ==================== Payload Lab ====================

    pub(super) fn tool_payload_list(&self) -> Result<String, String> {
        let templates = crate::routes::p2::builtin_payload_templates();
        let builds: Vec<Value> = self
            .state
            .db
            .query_json(
                "SELECT build_id AS buildId, template, lhost, lport, token, sha256, scan_result AS scanResult, create_by AS createBy, create_time AS createTime FROM biz_payload_build ORDER BY build_id DESC LIMIT 50",
                &[],
            )
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|mut r| {
                if let Some(obj) = r.as_object_mut() {
                    if let Some(v) = obj.get("scanResult").cloned() {
                        obj.insert("scanResult".into(), parse_json_col(&v));
                    }
                }
                r
            })
            .collect();
        Ok(json!({ "templates": templates, "builds": builds }).to_string())
    }

    pub(super) fn tool_payload_generate(&self, args: &Value) -> Result<String, String> {
        let template_id = a_str(args, "template");
        let Some(tpl) = crate::routes::p2::builtin_payload_templates()
            .into_iter()
            .find(|t| t["id"].as_str() == Some(template_id.as_str()))
        else {
            return Err(format!("未知模板: {template_id}"));
        };
        let callback = {
            let c = a_str(args, "callback");
            if c.is_empty() {
                crate::routes::p2::base_url(&self.state)
            } else {
                c
            }
        };
        let implant = {
            let i = a_str(args, "implant");
            if i.is_empty() {
                format!("imp-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
            } else {
                i
            }
        };
        let token = a_str(args, "token");
        let lhost = {
            let h = a_str(args, "lhost");
            if h.is_empty() { "127.0.0.1".into() } else { h }
        };
        let lport = a_i64(args, "lport");
        let param_val = args
            .get("params")
            .and_then(|p| p.get("param"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| a_str(args, "param"));
        let url_val = args
            .get("params")
            .and_then(|p| p.get("url"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| a_str(args, "url"));
        let encoding = a_str(args, "encoding").to_lowercase();
        let mut content = tpl["contentTemplate"]
            .as_str()
            .unwrap_or("")
            .replace("{callback}", &callback)
            .replace("{token}", &token)
            .replace("{implant}", &implant)
            .replace("{lhost}", &lhost)
            .replace("{lport}", &lport.to_string())
            .replace("{{param}}", &param_val)
            .replace("{{url}}", &url_val)
            .replace("{param}", &param_val)
            .replace("{url}", &url_val);
        let mut applied = String::new();
        if !content.is_empty() {
            if encoding == "base64" {
                use base64::Engine as _;
                content = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
                applied = "base64".into();
            } else if encoding == "hex" {
                content = hex::encode(content.as_bytes());
                applied = "hex".into();
            }
        }
        let scan = crate::routes::p2::scan_payload(&content);
        let sha = sha256_hex(content.as_bytes());
        let id = self
            .state
            .db
            .insert(
                "biz_payload_build",
                &[
                    ("template", json!(template_id)),
                    ("lhost", json!(lhost)),
                    ("lport", json!(lport)),
                    ("token", json!(token)),
                    ("content", json!(content)),
                    ("sha256", json!(sha)),
                    ("scan_result", json!(scan)),
                    ("create_by", json!(self.actor)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "payload_generated",
            &self.actor,
            &format!("构建载荷 {template_id}（#{id}）"),
            json!({ "buildId": id, "template": template_id }),
        );
        Ok(json!({
            "buildId": id,
            "template": template_id,
            "language": tpl["language"],
            "ext": tpl["ext"],
            "encoding": applied,
            "sha256": sha,
            "scan": scan,
            "content": content,
        })
        .to_string())
    }

    pub(super) fn tool_payload_scan(&self, args: &Value) -> Result<String, String> {
        let content = a_str(args, "content");
        if content.is_empty() {
            return Err("content 必填".into());
        }
        Ok(crate::routes::p2::scan_payload(&content).to_string())
    }

    // ==================== 回连 Listener ====================

    pub(super) async fn tool_listener_start(&self, args: &Value) -> Result<String, String> {
        let name = {
            let n = a_str(args, "name");
            if n.is_empty() {
                format!(
                    "listener-{}",
                    &uuid::Uuid::new_v4().simple().to_string()[..6]
                )
            } else {
                n
            }
        };
        if self.state.listeners.get(&name).is_some() {
            return Err(format!("listener {name} 已在运行"));
        }
        let port = a_i64(args, "port").clamp(0, 65535) as u16;
        let mode = {
            let m = a_str(args, "mode").to_lowercase();
            if m.is_empty() { "direct".into() } else { m }
        };
        if !matches!(mode.as_str(), "direct" | "manual" | "ssh") {
            return Err("mode 仅支持 direct/manual/ssh".into());
        }
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| format!("监听失败: {e}"))?;
        let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let st = self.state.clone();
        let name2 = name.clone();
        tokio::spawn(async move {
            loop {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
                    Ok(Ok((mut stream, peer))) => {
                        let mut buf = vec![0u8; 512];
                        let n = match tokio::time::timeout(
                            Duration::from_millis(400),
                            stream.read(&mut buf),
                        )
                        .await
                        {
                            Ok(Ok(n)) => n,
                            _ => 0,
                        };
                        let raw = &buf[..n];
                        let preview = String::from_utf8_lossy(raw)
                            .chars()
                            .take(200)
                            .collect::<String>();
                        let _ = st.db.insert(
                            "biz_listener_session",
                            &[
                                ("listener", json!(name2)),
                                ("remote_addr", json!(peer.to_string())),
                                ("local_port", json!(local_port)),
                                ("preview", json!(preview)),
                                ("bytes", json!(n as i64)),
                                ("create_time", json!(now_string())),
                            ],
                        );
                        let _ = stream.write_all(b"ruoyi-listener: received\n").await;
                    }
                    Ok(Err(_)) => break,
                    Err(_) => continue,
                }
            }
        });
        let callback = match mode.as_str() {
            "manual" => {
                let c = {
                    let c = a_str(args, "callback_addr");
                    if c.is_empty() {
                        a_str(args, "callbackAddr")
                    } else {
                        c
                    }
                };
                if c.is_empty() {
                    format!(
                        "{}:{}",
                        a_str(args, "callbackHost"),
                        a_str(args, "callbackPort")
                    )
                } else {
                    c
                }
            }
            "ssh" => {
                let active = self
                    .state
                    .db
                    .config_by_key("biz.egress.active")
                    .ok()
                    .flatten()
                    .and_then(|v| v.parse::<i64>().ok())
                    .unwrap_or(0);
                let egress = self
                    .state
                    .db
                    .query_one(
                        "SELECT name, host, username FROM biz_egress_ssh WHERE egress_id = ?",
                        &[json!(active)],
                    )
                    .ok()
                    .flatten();
                match egress {
                    Some(e) => {
                        let remote_port = opt_i64(args, "remotePort")
                            .filter(|v| *v > 0)
                            .unwrap_or(local_port as i64)
                            as u16;
                        let tunnel = crate::capabilities::tunnel_start(
                            &self.state,
                            active,
                            "reverse",
                            local_port,
                            remote_port,
                        )
                        .await
                        .unwrap_or_else(|err| json!({ "ok": false, "error": err.msg }));
                        if tunnel["ok"] == true {
                            format!(
                                "ssh://{}@{}:{} -> 127.0.0.1:{} (跳板 {}，反向隧道已启动)",
                                e["username"].as_str().unwrap_or("ops"),
                                e["host"].as_str().unwrap_or("jump"),
                                remote_port,
                                local_port,
                                e["name"].as_str().unwrap_or("")
                            )
                        } else {
                            format!(
                                "ssh://{}@{}:{} -> 127.0.0.1:{} (跳板 {}；隧道未启动：{})",
                                e["username"].as_str().unwrap_or("ops"),
                                e["host"].as_str().unwrap_or("jump"),
                                remote_port,
                                local_port,
                                e["name"].as_str().unwrap_or(""),
                                tunnel["error"]
                                    .as_str()
                                    .or_else(|| tunnel["hints"]
                                        .as_array()
                                        .and_then(|a| a.first())
                                        .and_then(|x| x.as_str()))
                                    .unwrap_or("环境缺少 ssh/sshpass")
                            )
                        }
                    }
                    None => format!("127.0.0.1:{local_port} (未配置激活 SSH 跳板，仅本机可达)"),
                }
            }
            _ => format!("127.0.0.1:{local_port}"),
        };
        self.state.listeners.insert(
            &name,
            ListenerHandle {
                port: local_port,
                stop,
                mode: mode.clone(),
                callback: callback.clone(),
            },
        );
        record_activity(
            &self.state,
            self.task_id,
            "listener_started",
            &self.actor,
            &format!("启动 listener {name}（127.0.0.1:{local_port}，{mode}）"),
            json!({ "name": name, "port": local_port, "mode": mode }),
        );
        Ok(json!({
            "name": name,
            "port": local_port,
            "addr": format!("127.0.0.1:{local_port}"),
            "mode": mode,
            "callbackAddr": callback,
        })
        .to_string())
    }

    pub(super) fn tool_listener_stop(&self, args: &Value) -> Result<String, String> {
        let name = a_str(args, "name");
        if name.trim().is_empty() {
            return Err("name 必填".into());
        }
        match self.state.listeners.remove(name.trim()) {
            Some(h) => {
                h.stop.store(true, Ordering::SeqCst);
                record_activity(
                    &self.state,
                    self.task_id,
                    "listener_stopped",
                    &self.actor,
                    &format!("停止 listener {}", name.trim()),
                    json!({ "name": name.trim() }),
                );
                Ok(json!({ "name": name.trim(), "stopped": true }).to_string())
            }
            None => Err(format!("listener {} 不存在或未在运行", name.trim())),
        }
    }

    pub(super) fn tool_listener_sessions(&self, args: &Value) -> Result<String, String> {
        let name = a_str(args, "name");
        if name.trim().is_empty() {
            return Err("name 必填".into());
        }
        let limit = a_limit(args, 50, 200);
        let rows = self
            .state
            .db
            .query_json(
                "SELECT session_id AS sessionId, listener, remote_addr AS remoteAddr, local_port AS localPort, preview, bytes, create_time AS createTime FROM biz_listener_session WHERE listener = ? ORDER BY session_id DESC LIMIT ?",
                &[json!(name.trim()), json!(limit)],
            )
            .map_err(|e| e.to_string())?;
        Ok(wrap_untrusted(
            "listener_sessions",
            &json!({ "name": name.trim(), "total": rows.len(), "sessions": rows }).to_string(),
        ))
    }

    // ==================== 网络 / 代理 / 认证 / 流量 / LLM ====================

    pub(super) fn tool_net_context(&self) -> Result<String, String> {
        let mut local_ip = String::new();
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect("8.8.8.8:80").is_ok() {
                if let Ok(addr) = sock.local_addr() {
                    local_ip = addr.ip().to_string();
                }
            }
        }
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_default();
        let base = crate::routes::p2::base_url(&self.state);
        let listeners: Vec<Value> = self
            .state
            .listeners
            .list()
            .into_iter()
            .map(|(n, h)| {
                json!({
                    "name": n,
                    "port": h.port,
                    "mode": h.mode,
                    "callbackAddr": h.callback,
                })
            })
            .collect();
        let proxy_total = self
            .state
            .db
            .query_i64("SELECT COUNT(*) FROM biz_proxy", &[])
            .unwrap_or(0);
        let proxy_enabled = self
            .state
            .db
            .query_i64("SELECT COUNT(*) FROM biz_proxy WHERE enabled = 1", &[])
            .unwrap_or(0);
        let active_egress = self
            .state
            .db
            .config_by_key("biz.egress.active")
            .ok()
            .flatten()
            .unwrap_or_default();
        Ok(json!({
            "hostname": hostname,
            "localIp": local_ip,
            "listenAddr": self.state.config.addr,
            "publicBaseUrl": base,
            "sandboxEnabled": self.state.config.sandbox_enabled,
            "listeners": listeners,
            "proxy": { "total": proxy_total, "enabled": proxy_enabled },
            "activeEgressId": active_egress,
        })
        .to_string())
    }

    pub(super) fn tool_proxy_status(&self, _args: &Value) -> Result<String, String> {
        let rows = self
            .state
            .db
            .query_json(
                "SELECT proxy_id AS proxyId, url, kind, source, status, latency_ms AS latencyMs, fail_count AS failCount, enabled, last_check AS lastCheck, remark FROM biz_proxy ORDER BY proxy_id DESC LIMIT 200",
                &[],
            )
            .map_err(|e| e.to_string())?;
        let total = rows.len();
        let enabled = rows
            .iter()
            .filter(|r| r["enabled"].as_i64().unwrap_or(0) != 0)
            .count();
        let failed = rows
            .iter()
            .filter(|r| r["failCount"].as_i64().unwrap_or(0) > 0)
            .count();
        Ok(json!({
            "total": total,
            "enabled": enabled,
            "withFailures": failed,
            "proxies": rows,
        })
        .to_string())
    }

    pub(super) fn tool_proxy_report(&self, args: &Value) -> Result<String, String> {
        let rows = self
            .state
            .db
            .query_json(
                "SELECT proxy_id AS proxyId, url, kind, source, status, latency_ms AS latencyMs, fail_count AS failCount, enabled, last_check AS lastCheck FROM biz_proxy ORDER BY proxy_id DESC LIMIT 500",
                &[],
            )
            .map_err(|e| e.to_string())?;
        let total = rows.len();
        let enabled_rows: Vec<&Value> = rows
            .iter()
            .filter(|r| r["enabled"].as_i64().unwrap_or(0) != 0)
            .collect();
        let enabled = enabled_rows.len();
        let failed_rows: Vec<&Value> = rows
            .iter()
            .filter(|r| {
                r["failCount"].as_i64().unwrap_or(0) > 0
                    || matches!(
                        r["status"].as_str(),
                        Some("failed") | Some("error") | Some("down")
                    )
            })
            .collect();
        let failed = failed_rows.len();
        let healthy = total.saturating_sub(failed);
        let latencies: Vec<i64> = enabled_rows
            .iter()
            .filter_map(|r| r["latencyMs"].as_i64())
            .filter(|v| *v > 0)
            .collect();
        let avg_latency = if latencies.is_empty() {
            0
        } else {
            latencies.iter().sum::<i64>() / latencies.len() as i64
        };
        let mut failing: Vec<&Value> = failed_rows.clone();
        failing.sort_by(|a, b| {
            b["failCount"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["failCount"].as_i64().unwrap_or(0))
        });
        let top_failing: Vec<&Value> = failing.into_iter().take(10).collect();
        let detail = {
            let pid = a_i64(args, "proxy_id");
            if pid > 0 {
                rows.iter()
                    .find(|r| r["proxyId"].as_i64() == Some(pid))
                    .cloned()
            } else {
                None
            }
        };
        let mut out = json!({
            "total": total,
            "enabled": enabled,
            "healthy": healthy,
            "failed": failed,
            "avgLatencyMs": avg_latency,
            "topFailing": top_failing,
        });
        if let Some(d) = detail {
            out["detail"] = d;
        }
        Ok(out.to_string())
    }

    pub(super) async fn tool_auth_request(&self, args: &Value) -> Result<String, String> {
        let url = a_str(args, "url");
        if url.trim().is_empty() {
            return Err("url 必填".into());
        }
        let cred_id = a_i64(args, "credential_id");
        let cred = if cred_id > 0 {
            self.state
                .db
                .query_one(
                    "SELECT credential_id AS id, name, role, username, secret, login_url AS loginUrl FROM biz_credential WHERE credential_id = ? AND task_id = ?",
                    &[json!(cred_id), json!(self.task_id)],
                )
                .map_err(|e| e.to_string())?
        } else {
            self.state
                .db
                .query_one(
                    "SELECT credential_id AS id, name, role, username, secret, login_url AS loginUrl FROM biz_credential WHERE task_id = ? ORDER BY credential_id ASC LIMIT 1",
                    &[json!(self.task_id)],
                )
                .map_err(|e| e.to_string())?
        };
        let Some(c) = cred else {
            return Err("当前任务没有登记凭据（biz_credential），无法组装认证请求；可先登记凭据或直接使用 http_request".into());
        };
        let role = c["role"].as_str().unwrap_or("").to_lowercase();
        let username = c["username"].as_str().unwrap_or("").to_string();
        let sealed = c["secret"].as_str().unwrap_or("");
        let opened =
            open_secret(self.state.config.jwt_secret.as_bytes(), sealed).unwrap_or_default();
        let secret = if opened.is_empty() {
            sealed.to_string()
        } else {
            opened
        };
        let secret_trim = secret.trim();
        if secret_trim.is_empty() {
            return Err("凭据 secret 为空".into());
        }
        let auth_header: (String, String) =
            if secret_trim.starts_with("Bearer ") || secret_trim.starts_with("Basic ") {
                ("Authorization".into(), secret_trim.to_string())
            } else if role.contains("cookie")
                || (role.contains("session") && secret_trim.contains('='))
                || (secret_trim.contains('=') && secret_trim.contains(';'))
            {
                ("Cookie".into(), secret_trim.to_string())
            } else {
                use base64::Engine as _;
                let token = base64::engine::general_purpose::STANDARD
                    .encode(format!("{username}:{secret_trim}").as_bytes());
                ("Authorization".into(), format!("Basic {token}"))
            };
        let mut headers = args
            .get("headers")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let already = headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case(&auth_header.0));
        if !already {
            headers.insert(auth_header.0.clone(), json!(auth_header.1));
        }
        let merged = json!({
            "url": url,
            "method": if a_str(args, "method").is_empty() { "GET".to_string() } else { a_str(args, "method") },
            "headers": Value::Object(headers),
            "body": a_str(args, "body"),
            "session": a_str(args, "session"),
        });
        record_activity(
            &self.state,
            self.task_id,
            "auth_request",
            &self.actor,
            &format!(
                "使用凭据 #{}（{}）发起认证请求 {}",
                c["id"].as_i64().unwrap_or(0),
                c["name"].as_str().unwrap_or(""),
                url
            ),
            json!({ "credentialId": c["id"], "header": auth_header.0 }),
        );
        self.tool_http_request(&merged).await
    }

    pub(super) fn tool_traffic_get(&self, args: &Value) -> Result<String, String> {
        let id = a_i64(args, "traffic_id");
        if id <= 0 {
            return Err("traffic_id 必填".into());
        }
        let Some(row) = self
            .state
            .db
            .query_one(
                "SELECT traffic_id AS trafficId, task_id AS taskId, session, method, url, host, path, status_code AS statusCode, req_headers AS reqHeaders, LEFT(req_body, 1000) AS reqBodyPreview, resp_headers AS respHeaders, LEFT(resp_body, 1000) AS respBodyPreview, resp_sha256 AS respSha256, elapsed_ms AS elapsedMs, source, evidence_role AS evidenceRole, create_time AS createTime FROM biz_traffic WHERE traffic_id = ? AND task_id = ?",
                &[json!(id), json!(self.task_id)],
            )
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("流量 #{id} 不存在或不属于当前任务"));
        };
        Ok(wrap_untrusted("traffic_get", &row.to_string()))
    }

    pub(super) fn tool_traffic_blob(&self, args: &Value) -> Result<String, String> {
        let id = a_i64(args, "traffic_id");
        if id <= 0 {
            return Err("traffic_id 必填".into());
        }
        let part = {
            let p = a_str(args, "part").to_lowercase();
            if p.is_empty() { "both".into() } else { p }
        };
        let max_bytes = a_i64(args, "max_bytes").clamp(256, 262144) as usize;
        let Some(row) = self
            .state
            .db
            .query_one(
                "SELECT traffic_id AS trafficId, method, url, status_code AS statusCode, req_headers AS reqHeaders, req_body, resp_headers AS respHeaders, resp_body FROM biz_traffic WHERE traffic_id = ? AND task_id = ?",
                &[json!(id), json!(self.task_id)],
            )
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("流量 #{id} 不存在或不属于当前任务"));
        };
        let req_body = row["req_body"].as_str().unwrap_or("");
        let resp_body = row["resp_body"].as_str().unwrap_or("");
        let mut out = json!({
            "trafficId": id,
            "method": row["method"],
            "url": row["url"],
            "statusCode": row["statusCode"],
            "part": part,
        });
        if part == "req" || part == "both" {
            out["reqHeaders"] = row["reqHeaders"].clone();
            out["reqBody"] = json!(truncate_chars(req_body, max_bytes));
            out["reqLength"] = json!(req_body.len());
            out["reqTruncated"] = json!(req_body.len() > max_bytes);
        }
        if part == "resp" || part == "both" {
            out["respHeaders"] = row["respHeaders"].clone();
            out["respBody"] = json!(truncate_chars(resp_body, max_bytes));
            out["respLength"] = json!(resp_body.len());
            out["respTruncated"] = json!(resp_body.len() > max_bytes);
        }
        Ok(wrap_untrusted("traffic_blob", &out.to_string()))
    }

    pub(super) fn tool_list_llm_profiles(&self) -> Result<String, String> {
        let rows = self
            .state
            .db
            .query_json(
                "SELECT profile_id AS profileId, profile_name AS profileName, base_url AS baseUrl, model, is_default AS isDefault, status, remark, format, preset_id AS presetId, proxy, max_tokens AS maxTokens, vision, priority, role, quota_limit AS quotaLimit, quota_used AS quotaUsed, fail_count AS failCount, cooldown_until AS cooldownUntil, retry_max AS retryMax, context_window AS contextWindow, api_key_hint AS apiKeyHint, create_time AS createTime FROM biz_llm_profile ORDER BY priority DESC, profile_id ASC",
                &[],
            )
            .map_err(|e| e.to_string())?;
        let task_chain = self
            .state
            .db
            .query_one(
                "SELECT llm_profile_id AS profileId, llm_profile_ids AS profileIds, active_llm_profile_id AS activeProfileId FROM biz_task WHERE task_id = ?",
                &[json!(self.task_id)],
            )
            .ok()
            .flatten();
        let active_default = self
            .state
            .db
            .active_llm_profile()
            .ok()
            .flatten()
            .map(|p| p.profile_id)
            .unwrap_or(0);
        Ok(json!({
            "total": rows.len(),
            "activeProfileId": active_default,
            "taskChain": task_chain,
            "profiles": rows,
        })
        .to_string())
    }

    // ==================== 宿主环境 ====================

    pub(super) async fn tool_hostenv_inventory(&self, args: &Value) -> Result<String, String> {
        let refresh = a_bool(args, "refresh");
        let v = crate::hostenv::inventory(&self.state, refresh).await;
        Ok(v.to_string())
    }

    pub(super) async fn tool_hostenv_install(&self, args: &Value) -> Result<String, String> {
        let tool_name = a_str(args, "tool");
        if tool_name.trim().is_empty() {
            return Err("tool 必填".into());
        }
        let action = a_str(args, "action");
        let id = crate::routes::p2::create_host_job(&self.state, &tool_name, &action)
            .await
            .map_err(|e| e.msg)?;
        Ok(
            json!({ "jobId": id, "tool": tool_name.trim().to_lowercase(), "status": "queued" })
                .to_string(),
        )
    }

    pub(super) fn tool_hostenv_job(&self, args: &Value) -> Result<String, String> {
        let job_id = a_i64(args, "job_id");
        if job_id <= 0 {
            return Err("job_id 必填".into());
        }
        let Some(row) = self
            .state
            .db
            .query_one(
                "SELECT job_id AS jobId, tool, action, status, log, create_time AS createTime, finished_at AS finishedAt FROM biz_host_job WHERE job_id = ?",
                &[json!(job_id)],
            )
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("宿主安装作业 #{job_id} 不存在"));
        };
        Ok(row.to_string())
    }

    // ==================== 白盒审计 ====================

    fn resolve_task_path(&self, raw: &str) -> Result<std::path::PathBuf, String> {
        let base = std::fs::canonicalize(&self.workdir).unwrap_or_else(|_| self.workdir.clone());
        let raw = raw.trim();
        let full = if raw.is_empty() {
            base.clone()
        } else {
            let p = std::path::Path::new(raw);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                base.join(p)
            }
        };
        let canon = std::fs::canonicalize(&full).map_err(|e| format!("路径不存在: {e}"))?;
        if !canon.starts_with(&base) {
            return Err("path 必须位于任务工作目录内".into());
        }
        Ok(canon)
    }

    fn walk_source_files(root: &std::path::Path, max_files: usize) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        let skip_dirs = [
            ".git",
            "node_modules",
            "target",
            "dist",
            "build",
            "vendor",
            ".venv",
            "venv",
            "__pycache__",
            ".idea",
            ".vscode",
            "coverage",
            ".next",
            ".nuxt",
            "out",
        ];
        while let Some((dir, depth)) = stack.pop() {
            if depth > 12 || out.len() >= max_files {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if path.is_dir() {
                    if skip_dirs.contains(&name.as_str()) || name.starts_with('.') && name != ".env"
                    {
                        continue;
                    }
                    stack.push((path, depth + 1));
                } else if path.is_file() {
                    out.push(path);
                    if out.len() >= max_files {
                        break;
                    }
                }
            }
        }
        out
    }

    pub(super) fn tool_repo_map(&self, args: &Value) -> Result<String, String> {
        let root = self.resolve_task_path(&a_str(args, "path"))?;
        let limit = a_limit(args, 100, 200) as usize;
        let files = Self::walk_source_files(&root, 5000);
        let mut lang_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut manifests = Vec::new();
        let mut entry_files = Vec::new();
        let mut config_files = Vec::new();
        let mut route_candidates = Vec::new();
        let mut frameworks: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let route_re = Regex::new(
            r#"(?i)(?:(?:app|router|server|api)\.(?:get|post|put|delete|patch|all|use)\(\s*['"]([^'"]+)|@(?:Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?['"]([^'"]+)|@\w+\.route\(\s*['"]([^'"]+)|(?:HandleFunc|Handle)\(\s*['"]([^'"]+)|Route::(?:get|post|put|delete|patch)\(\s*['"]([^'"]+))"#,
        )
        .ok();
        let manifest_names = [
            "package.json",
            "go.mod",
            "requirements.txt",
            "pom.xml",
            "Cargo.toml",
            "composer.json",
            "Gemfile",
            "build.gradle",
            "pubspec.yaml",
            "pyproject.toml",
        ];
        let src_exts = [
            "js", "ts", "tsx", "jsx", "py", "go", "java", "php", "cs", "rb", "kt", "c", "cpp",
            "rs", "vue",
        ];
        let fw_map: &[(&str, &str)] = &[
            ("express", "express"),
            ("next", "nextjs"),
            ("koa", "koa"),
            ("fastify", "fastify"),
            ("@nestjs", "nestjs"),
            ("react", "react"),
            ("vue", "vue"),
            ("spring", "spring"),
            ("django", "django"),
            ("flask", "flask"),
            ("fastapi", "fastapi"),
            ("gin-gonic", "gin"),
            ("labstack/echo", "echo"),
            ("gofiber", "fiber"),
            ("laravel", "laravel"),
            ("rails", "rails"),
            ("Microsoft.AspNetCore", "aspnet"),
        ];
        for f in &files {
            let name = f
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let ext = f
                .extension()
                .map(|s| s.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !ext.is_empty() {
                *lang_counts.entry(ext.clone()).or_insert(0) += 1;
            }
            let lower_name = name.to_lowercase();
            if manifest_names.contains(&name.as_str()) {
                let text = std::fs::read_to_string(f).unwrap_or_default();
                let mut deps: Vec<String> = Vec::new();
                if name == "package.json" {
                    if let Ok(v) = serde_json::from_str::<Value>(&text) {
                        for key in ["dependencies", "devDependencies"] {
                            if let Some(obj) = v.get(key).and_then(|x| x.as_object()) {
                                for k in obj.keys() {
                                    deps.push(k.clone());
                                }
                            }
                        }
                    }
                } else {
                    for line in text.lines().take(400) {
                        let l = line.trim();
                        if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
                            continue;
                        }
                        let dep = if name == "go.mod" {
                            if let Some(rest) = l.strip_prefix("require ") {
                                rest.split_whitespace().next().unwrap_or("").to_string()
                            } else if l.contains(' ')
                                && l.contains('.')
                                && !l.starts_with("module")
                                && !l.starts_with("go ")
                            {
                                l.split_whitespace().next().unwrap_or("").to_string()
                            } else {
                                String::new()
                            }
                        } else if name == "requirements.txt" {
                            l.split(['=', '>', '<', '~', '!', '['])
                                .next()
                                .unwrap_or("")
                                .trim()
                                .to_string()
                        } else if l.contains('=') {
                            l.split('=')
                                .next()
                                .unwrap_or("")
                                .trim()
                                .trim_matches('"')
                                .to_string()
                        } else {
                            String::new()
                        };
                        if !dep.is_empty() && dep.len() < 80 {
                            deps.push(dep);
                        }
                    }
                }
                let lower_text = text.to_lowercase();
                for (needle, label) in fw_map {
                    if lower_text.contains(&needle.to_lowercase()) {
                        frameworks.insert((*label).to_string());
                    }
                }
                deps.truncate(120);
                manifests.push(json!({
                    "file": f.strip_prefix(&root).unwrap_or(f).display().to_string(),
                    "dependencies": deps,
                }));
            }
            if matches!(
                lower_name.as_str(),
                "main.go"
                    | "main.py"
                    | "app.py"
                    | "manage.py"
                    | "wsgi.py"
                    | "program.cs"
                    | "application.java"
                    | "server.js"
                    | "server.ts"
                    | "app.js"
                    | "app.ts"
                    | "index.js"
                    | "index.ts"
                    | "main.rs"
                    | "index.php"
            ) || lower_name.starts_with("main.")
            {
                entry_files.push(f.strip_prefix(&root).unwrap_or(f).display().to_string());
            }
            if lower_name.starts_with(".env")
                || lower_name.starts_with("config.")
                || lower_name.starts_with("settings.")
                || lower_name.starts_with("application.")
                || lower_name == "dockerfile"
                || lower_name.starts_with("docker-compose")
                || lower_name.ends_with(".pem")
                || lower_name.ends_with(".key")
            {
                config_files.push(f.strip_prefix(&root).unwrap_or(f).display().to_string());
            }
            if src_exts.contains(&ext.as_str()) && route_candidates.len() < limit * 3 {
                let Some(re) = route_re.as_ref() else {
                    continue;
                };
                if let Ok(meta) = std::fs::metadata(f) {
                    if meta.len() > 512 * 1024 {
                        continue;
                    }
                }
                let text = std::fs::read_to_string(f).unwrap_or_default();
                for (idx, line) in text.lines().enumerate() {
                    if let Some(c) = re.captures(line) {
                        let route = c
                            .get(1)
                            .or_else(|| c.get(2))
                            .or_else(|| c.get(3))
                            .or_else(|| c.get(4))
                            .or_else(|| c.get(5))
                            .map(|m| m.as_str().to_string())
                            .unwrap_or_default();
                        if !route.is_empty() {
                            route_candidates.push(json!({
                                "file": f.strip_prefix(&root).unwrap_or(f).display().to_string(),
                                "line": idx + 1,
                                "route": route,
                            }));
                            if route_candidates.len() >= limit * 2 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        let mut languages: Vec<Value> = lang_counts
            .into_iter()
            .map(|(ext, count)| json!({ "ext": ext, "count": count }))
            .collect();
        languages.sort_by(|a, b| {
            b["count"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["count"].as_i64().unwrap_or(0))
        });
        route_candidates.truncate(limit * 2);
        entry_files.truncate(limit);
        config_files.truncate(limit);
        Ok(json!({
            "root": root.display().to_string(),
            "fileCount": files.len(),
            "languages": languages,
            "frameworks": frameworks.into_iter().collect::<Vec<_>>(),
            "manifests": manifests.into_iter().take(limit).collect::<Vec<_>>(),
            "entryFiles": entry_files,
            "routeCandidates": route_candidates,
            "configFiles": config_files,
        })
        .to_string())
    }

    pub(super) fn tool_taint_spec(&self, args: &Value) -> Result<String, String> {
        let sources = arr_str(args, "sources");
        let sinks = arr_str(args, "sinks");
        if sources.is_empty() || sinks.is_empty() {
            return Err("sources 与 sinks 至少各需一项".into());
        }
        let sanitizers = arr_str(args, "sanitizers");
        let language = {
            let l = a_str(args, "language").to_lowercase();
            if l.is_empty() { "generic".into() } else { l }
        };
        let allowed = [
            "generic",
            "python",
            "javascript",
            "typescript",
            "java",
            "go",
            "php",
            "ruby",
            "csharp",
            "c",
            "cpp",
            "rust",
            "kotlin",
            "scala",
            "swift",
        ];
        if !allowed.contains(&language.as_str()) {
            return Err(format!("不支持的 language: {language}"));
        }
        let slug: String = {
            let raw = a_str(args, "id");
            let base = if raw.is_empty() {
                format!(
                    "ruoyi-taint-{}-{}",
                    language,
                    &sha256_hex(format!("{:?}|{:?}", sources, sinks).as_bytes())[..8]
                )
            } else {
                raw
            };
            base.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect()
        };
        let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
        let mut yaml = String::new();
        yaml.push_str("rules:\n");
        yaml.push_str(&format!("  - id: {slug}\n"));
        yaml.push_str("    mode: taint\n");
        yaml.push_str(&format!(
            "    message: \"Tainted data flows from source to sink ({} -> {})\"\n",
            truncate_chars(&sources.join(", "), 80),
            truncate_chars(&sinks.join(", "), 80)
        ));
        yaml.push_str("    severity: WARNING\n");
        yaml.push_str(&format!("    languages: [{}]\n", language));
        yaml.push_str("    pattern-sources:\n");
        for s in &sources {
            yaml.push_str(&format!("      - pattern: {}\n", q(s)));
        }
        yaml.push_str("    pattern-sinks:\n");
        for s in &sinks {
            yaml.push_str(&format!("      - pattern: {}\n", q(s)));
        }
        if !sanitizers.is_empty() {
            yaml.push_str("    pattern-sanitizers:\n");
            for s in &sanitizers {
                yaml.push_str(&format!("      - pattern: {}\n", q(s)));
            }
        }
        Ok(json!({
            "ruleId": slug,
            "language": language,
            "sources": sources,
            "sinks": sinks,
            "sanitizers": sanitizers,
            "yaml": yaml,
        })
        .to_string())
    }

    pub(super) async fn tool_sast_scan(&self, args: &Value) -> Result<String, String> {
        let root = self.resolve_task_path(&a_str(args, "path"))?;
        let timeout_s = a_i64(args, "timeout_s").clamp(10, 600) as u64;
        let Some(bin) = crate::hostenv::which_bin("semgrep") else {
            let hint = crate::hostenv::find_tool("semgrep")
                .map(crate::hostenv::install_hint)
                .unwrap_or_else(|| "安装 semgrep：pip install semgrep".into());
            return Ok(json!({
                "available": false,
                "hint": hint,
                "path": root.display().to_string(),
            })
            .to_string());
        };
        let mut cmd = tokio::process::Command::new(&bin);
        cmd.arg("--json").arg("--quiet").arg("--metrics").arg("off");
        let rules = a_str(args, "rules");
        let config = {
            let c = a_str(args, "config");
            if c.is_empty() { "auto".into() } else { c }
        };
        if !rules.trim().is_empty() {
            let tmp = self
                .workdir
                .join(format!("sast-rules-{}.yaml", now_millis()));
            let yaml = if rules.contains("rules:") {
                rules.clone()
            } else {
                format!(
                    "rules:\n  - id: ruoyi-custom\n    languages: [generic]\n    message: custom\n    severity: WARNING\n    pattern: {}\n",
                    rules.trim()
                )
            };
            std::fs::write(&tmp, yaml).map_err(|e| format!("写入规则文件失败: {e}"))?;
            cmd.arg("--config").arg(&tmp);
        } else {
            cmd.arg("--config").arg(&config);
        }
        cmd.arg(&root);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let out = match tokio::time::timeout(Duration::from_secs(timeout_s), cmd.output()).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => return Err(format!("执行 semgrep 失败: {e}")),
            Err(_) => return Err(format!("semgrep 超时（{timeout_s}s）")),
        };
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let parsed: Value = serde_json::from_str(&stdout).unwrap_or(Value::Null);
        if parsed.is_null() {
            return Ok(json!({
                "available": true,
                "ok": false,
                "returnCode": out.status.code(),
                "stderr": truncate_chars(&stderr, 2000),
            })
            .to_string());
        }
        let results = parsed
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut groups: std::collections::BTreeMap<String, Vec<Value>> =
            std::collections::BTreeMap::new();
        for r in &results {
            let rule = r["check_id"].as_str().unwrap_or("unknown").to_string();
            let path = r["path"]
                .as_str()
                .map(|p| {
                    p.strip_prefix(&root.display().to_string())
                        .unwrap_or(p)
                        .trim_start_matches(['/', '\\'])
                        .to_string()
                })
                .unwrap_or_default();
            let finding = json!({
                "path": path,
                "line": r.pointer("/start/line").and_then(|v| v.as_i64()).unwrap_or(0),
                "endLine": r.pointer("/end/line").and_then(|v| v.as_i64()).unwrap_or(0),
                "message": truncate_chars(r.pointer("/extra/message").and_then(|v| v.as_str()).unwrap_or(""), 400),
                "severity": r.pointer("/extra/severity").and_then(|v| v.as_str()).unwrap_or(""),
                "lines": truncate_chars(r.pointer("/extra/lines").and_then(|v| v.as_str()).unwrap_or(""), 600),
            });
            groups.entry(rule).or_default().push(finding);
        }
        let grouped: Vec<Value> = groups
            .into_iter()
            .map(|(rule, findings)| {
                json!({
                    "rule": rule,
                    "count": findings.len(),
                    "severity": findings.first().and_then(|f| f["severity"].as_str()).unwrap_or(""),
                    "findings": findings.into_iter().take(50).collect::<Vec<_>>(),
                })
            })
            .collect();
        Ok(wrap_untrusted(
            "sast_scan",
            &json!({
                "available": true,
                "ok": true,
                "returnCode": out.status.code(),
                "total": results.len(),
                "groups": grouped,
                "stderr": truncate_chars(&stderr, 500),
            })
            .to_string(),
        ))
    }

    pub(super) fn tool_code_trace(&self, args: &Value) -> Result<String, String> {
        let sink = a_str(args, "sink");
        if sink.trim().is_empty() {
            return Err("sink 必填（函数/表达式模式）".into());
        }
        let source = a_str(args, "source");
        let root = self.resolve_task_path(&a_str(args, "path"))?;
        let limit = a_limit(args, 50, 100) as usize;
        let sink_re =
            Regex::new(&sink).unwrap_or_else(|_| Regex::new(&regex::escape(&sink)).unwrap());
        let source_re = if source.trim().is_empty() {
            None
        } else {
            Some(
                Regex::new(&source)
                    .unwrap_or_else(|_| Regex::new(&regex::escape(&source)).unwrap()),
            )
        };
        let fn_re = Regex::new(
            r#"(?i)(?:^|\s)(?:func|function|def|fn|sub)\s+([A-Za-z_][A-Za-z0-9_]*)|(?:public|private|protected|static|async|export)?\s*(?:[\w<>\[\],]+\s+)+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{"#,
        )
        .ok();
        let src_exts = [
            "js", "ts", "tsx", "jsx", "py", "go", "java", "php", "cs", "rb", "kt", "c", "cpp", "rs",
        ];
        let files: Vec<std::path::PathBuf> = Self::walk_source_files(&root, 4000)
            .into_iter()
            .filter(|f| {
                f.extension()
                    .map(|e| src_exts.contains(&e.to_string_lossy().to_lowercase().as_str()))
                    .unwrap_or(false)
            })
            .collect();
        let mut contents: Vec<(String, Vec<String>)> = Vec::new();
        for f in &files {
            if let Ok(meta) = std::fs::metadata(f) {
                if meta.len() > 1024 * 1024 {
                    continue;
                }
            }
            if let Ok(text) = std::fs::read_to_string(f) {
                let rel = f.strip_prefix(&root).unwrap_or(f).display().to_string();
                contents.push((rel, text.lines().map(|l| l.to_string()).collect()));
            }
        }
        let mut hits = Vec::new();
        for (file, lines) in &contents {
            for (idx, line) in lines.iter().enumerate() {
                if !sink_re.is_match(line) {
                    continue;
                }
                let mut enclosing = String::new();
                if let Some(re) = &fn_re {
                    for back in (0..=idx.min(120)).rev() {
                        if let Some(c) = re.captures(&lines[idx - back]) {
                            enclosing = c
                                .get(1)
                                .or_else(|| c.get(2))
                                .map(|m| m.as_str().to_string())
                                .unwrap_or_default();
                            if !enclosing.is_empty() {
                                break;
                            }
                        }
                    }
                }
                let source_matched = source_re
                    .as_ref()
                    .map(|re| lines.iter().any(|l| re.is_match(l)))
                    .unwrap_or(false);
                let mut callers = Vec::new();
                if !enclosing.is_empty() {
                    let call_re =
                        Regex::new(&format!(r"\b{}\s*\(", regex::escape(&enclosing))).ok();
                    if let Some(cre) = call_re {
                        for (cfile, clines) in &contents {
                            for (cidx, cline) in clines.iter().enumerate() {
                                if cre.is_match(cline)
                                    && !cline.contains("func ")
                                    && !cline.contains("function ")
                                    && !cline.contains("def ")
                                {
                                    callers.push(json!({
                                        "file": cfile,
                                        "line": cidx + 1,
                                        "snippet": truncate_chars(cline.trim(), 160),
                                    }));
                                    if callers.len() >= 12 {
                                        break;
                                    }
                                }
                            }
                            if callers.len() >= 12 {
                                break;
                            }
                        }
                    }
                }
                hits.push(json!({
                    "file": file,
                    "line": idx + 1,
                    "snippet": truncate_chars(line.trim(), 200),
                    "function": enclosing,
                    "sourceMatched": source_matched,
                    "callers": callers,
                }));
                if hits.len() >= limit {
                    break;
                }
            }
            if hits.len() >= limit {
                break;
            }
        }
        Ok(wrap_untrusted(
            "code_trace",
            &json!({
                "sink": sink,
                "source": source,
                "filesScanned": contents.len(),
                "total": hits.len(),
                "hits": hits,
            })
            .to_string(),
        ))
    }

    pub(super) fn tool_patch_variants(&self, args: &Value) -> Result<String, String> {
        let root = self.resolve_task_path("")?;
        let diff = {
            let d = a_str(args, "diff");
            if !d.trim().is_empty() {
                d
            } else {
                let p = a_str(args, "path");
                if p.trim().is_empty() {
                    return Err("需要 diff 文本或 path（任务目录内的 diff 文件）".into());
                }
                let full = self.resolve_task_path(&p)?;
                std::fs::read_to_string(&full).map_err(|e| format!("读取 diff 文件失败: {e}"))?
            }
        };
        let limit = a_limit(args, 100, 200) as usize;
        let mut current_file = String::new();
        let mut files: Vec<String> = Vec::new();
        let mut added: Vec<Value> = Vec::new();
        let mut functions: Vec<String> = Vec::new();
        let mut new_line: i64 = 0;
        let fn_re = Regex::new(r"(?i)(?:func|function|def|fn|sub)\s+([A-Za-z_][A-Za-z0-9_]*)").ok();
        let route_re = Regex::new(r#"(?:['"](/[A-Za-z0-9_\-/{}.]+)['"])"#).ok();
        let ident_re = Regex::new(r"[A-Za-z_][A-Za-z0-9_]{3,}").ok();
        let mut ident_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for line in diff.lines() {
            if let Some(rest) = line.strip_prefix("+++ ") {
                let f = rest.trim_start_matches("b/").trim().to_string();
                if f != "/dev/null" && !f.is_empty() {
                    current_file = f.clone();
                    if !files.contains(&f) {
                        files.push(f);
                    }
                }
                continue;
            }
            if line.starts_with("--- ")
                || line.starts_with("diff --git")
                || line.starts_with("index ")
            {
                continue;
            }
            if line.starts_with("@@") {
                if let Some(pos) = line.find('+') {
                    let after = &line[pos + 1..];
                    let num: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                    new_line = num.parse::<i64>().unwrap_or(0);
                }
                continue;
            }
            if let Some(content) = line.strip_prefix('+') {
                if line.starts_with("+++") {
                    continue;
                }
                if let Some(re) = &fn_re {
                    if let Some(c) = re.captures(content) {
                        if let Some(m) = c.get(1) {
                            let f = m.as_str().to_string();
                            if !functions.contains(&f) {
                                functions.push(f);
                            }
                        }
                    }
                }
                if let Some(re) = &route_re {
                    for c in re.captures_iter(content) {
                        let r = format!("/{}", c[1].trim_start_matches('/'));
                        if r.len() > 1 && !functions.contains(&r) {
                            functions.push(r);
                        }
                    }
                }
                if let Some(re) = &ident_re {
                    for m in re.find_iter(content) {
                        let w = m.as_str().to_string();
                        if !matches!(
                            w.as_str(),
                            "true"
                                | "false"
                                | "null"
                                | "None"
                                | "const"
                                | "return"
                                | "function"
                                | "async"
                                | "await"
                                | "export"
                                | "import"
                                | "from"
                                | "self"
                                | "this"
                                | "string"
                                | "number"
                                | "public"
                                | "private"
                                | "static"
                        ) {
                            *ident_counts.entry(w).or_insert(0) += 1;
                        }
                    }
                }
                if added.len() < limit * 3 {
                    added.push(json!({
                        "file": current_file,
                        "line": new_line.max(0),
                        "content": truncate_chars(content.trim(), 200),
                    }));
                }
                new_line += 1;
            } else if line.starts_with('-') {
                // 删除行不推进新文件行号
            } else {
                // 上下文行：识别所在函数/路由，便于定位变体
                let content = line.strip_prefix(' ').unwrap_or(line);
                if let Some(re) = &fn_re {
                    if let Some(c) = re.captures(content) {
                        if let Some(m) = c.get(1) {
                            let f = m.as_str().to_string();
                            if !functions.contains(&f) {
                                functions.push(f);
                            }
                        }
                    }
                }
                if let Some(re) = &route_re {
                    for c in re.captures_iter(content) {
                        let r = format!("/{}", c[1].trim_start_matches('/'));
                        if r.len() > 1 && !functions.contains(&r) {
                            functions.push(r);
                        }
                    }
                }
                new_line += 1;
            }
        }
        let mut top_idents: Vec<(String, usize)> = ident_counts.into_iter().collect();
        top_idents.sort_by(|a, b| b.1.cmp(&a.1));
        top_idents.truncate(15);
        // 在任务源码中搜索变更标识符/函数/路由的兄弟出现（变体候选）
        let mut matches = Vec::new();
        let search_terms: Vec<String> = functions
            .iter()
            .take(12)
            .cloned()
            .chain(top_idents.iter().take(8).map(|(w, _)| w.clone()))
            .collect();
        if !search_terms.is_empty() {
            let src_files = Self::walk_source_files(&root, 1500);
            let re = Regex::new(
                &search_terms
                    .iter()
                    .map(|t| regex::escape(t))
                    .collect::<Vec<_>>()
                    .join("|"),
            )
            .ok();
            if let Some(re) = re {
                for f in src_files {
                    let ext = f
                        .extension()
                        .map(|e| e.to_string_lossy().to_lowercase())
                        .unwrap_or_default();
                    if ![
                        "js", "ts", "tsx", "jsx", "py", "go", "java", "php", "cs", "rb",
                    ]
                    .contains(&ext.as_str())
                    {
                        continue;
                    }
                    if let Ok(meta) = std::fs::metadata(&f) {
                        if meta.len() > 512 * 1024 {
                            continue;
                        }
                    }
                    if let Ok(text) = std::fs::read_to_string(&f) {
                        let rel = f.strip_prefix(&root).unwrap_or(&f).display().to_string();
                        for (idx, line) in text.lines().enumerate() {
                            if re.is_match(line) {
                                matches.push(json!({
                                    "file": rel,
                                    "line": idx + 1,
                                    "snippet": truncate_chars(line.trim(), 160),
                                }));
                                if matches.len() >= limit {
                                    break;
                                }
                            }
                        }
                    }
                    if matches.len() >= limit {
                        break;
                    }
                }
            }
        }
        Ok(wrap_untrusted(
            "patch_variants",
            &json!({
                "files": files,
                "addedLineCount": added.len(),
                "addedLines": added,
                "functions": functions,
                "topIdentifiers": top_idents.iter().map(|(w, c)| json!({"name": w, "count": c})).collect::<Vec<_>>(),
                "variantHints": [
                    "检查同一处理器/路由的其他参数入口是否也存在相同缺陷",
                    "检查同类端点（相邻路由、同模块复制代码）是否缺少同样的校验",
                    "检查删除行中被移除的校验逻辑是否在其他分支仍有遗漏",
                ],
                "matches": matches,
            })
            .to_string(),
        ))
    }

    // ==================== 技能 / MCP / 自定义工具 ====================

    pub(super) fn tool_create_skill(&self, args: &Value) -> Result<String, String> {
        let name = a_str(args, "name");
        let content = a_str(args, "content");
        if name.trim().is_empty() || content.trim().is_empty() {
            return Err("name 与 content 必填".into());
        }
        let exists = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_skill WHERE name = ?",
                &[json!(name.trim())],
            )
            .unwrap_or(0);
        if exists > 0 {
            return Err(format!(
                "技能 {} 已存在；请使用 update_skill_file 更新",
                name.trim()
            ));
        }
        let enabled = if args.get("enabled").is_some() {
            if a_bool(args, "enabled") { 1 } else { 0 }
        } else {
            1
        };
        let id = self
            .state
            .db
            .insert(
                "biz_skill",
                &[
                    ("name", json!(name.trim())),
                    ("category", json!(a_str(args, "category"))),
                    ("description", json!(a_str(args, "description"))),
                    ("content", json!(content)),
                    ("enabled", json!(enabled)),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "skill_created",
            &self.actor,
            &format!("创建技能 {}（#{id}）", name.trim()),
            json!({ "skillId": id }),
        );
        Ok(json!({ "skillId": id, "name": name.trim(), "enabled": enabled != 0 }).to_string())
    }

    pub(super) fn tool_update_skill_file(&self, args: &Value) -> Result<String, String> {
        let skill_id = a_i64(args, "skill_id");
        let name = a_str(args, "name");
        let row = if skill_id > 0 {
            self.state
                .db
                .query_one(
                    "SELECT skill_id AS id, name FROM biz_skill WHERE skill_id = ?",
                    &[json!(skill_id)],
                )
                .map_err(|e| e.to_string())?
        } else if !name.trim().is_empty() {
            self.state
                .db
                .query_one(
                    "SELECT skill_id AS id, name FROM biz_skill WHERE name = ?",
                    &[json!(name.trim())],
                )
                .map_err(|e| e.to_string())?
        } else {
            return Err("需要 skill_id 或 name".into());
        };
        let Some(row) = row else {
            return Err("技能不存在".into());
        };
        let id = row["id"].as_i64().unwrap_or(0);
        let mut cols: Vec<(&str, Value)> = vec![("update_time", json!(now_string()))];
        let content = a_str(args, "content");
        if !content.is_empty() {
            cols.push(("content", json!(content)));
        }
        let description = a_str(args, "description");
        if !description.is_empty() {
            cols.push(("description", json!(description)));
        }
        let category = a_str(args, "category");
        if !category.is_empty() {
            cols.push(("category", json!(category)));
        }
        if args.get("enabled").is_some() {
            cols.push((
                "enabled",
                json!(if a_bool(args, "enabled") { 1 } else { 0 }),
            ));
        }
        if cols.len() == 1 {
            return Err("没有可更新的字段（content/description/category/enabled）".into());
        }
        self.state
            .db
            .update("biz_skill", "skill_id", id, &cols)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "skillId": id, "name": row["name"], "updated": true }).to_string())
    }

    pub(super) async fn tool_create_mcp(&self, args: &Value) -> Result<String, String> {
        let name = a_str(args, "name");
        if name.trim().is_empty() {
            return Err("name 必填".into());
        }
        let transport = {
            let t = a_str(args, "transport").to_lowercase();
            if t.is_empty() { "stdio".into() } else { t }
        };
        if !matches!(
            transport.as_str(),
            "stdio" | "http" | "sse" | "streamable_http"
        ) {
            return Err("transport 仅支持 stdio/http/sse/streamable_http".into());
        }
        let args_str = match args.get("args") {
            Some(Value::Array(a)) => {
                let v: Vec<String> = a
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect();
                serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())
            }
            Some(Value::String(s)) => s.clone(),
            _ => "[]".into(),
        };
        let headers = match args.get("headers") {
            Some(Value::Object(o)) => serde_json::to_string(o).unwrap_or_else(|_| "{}".into()),
            Some(Value::String(s)) => s.clone(),
            _ => "{}".into(),
        };
        let enabled = if args.get("enabled").is_some() {
            if a_bool(args, "enabled") { 1 } else { 0 }
        } else {
            1
        };
        let id = self
            .state
            .db
            .insert(
                "biz_mcp_server",
                &[
                    ("name", json!(name.trim())),
                    ("transport", json!(transport)),
                    ("command", json!(a_str(args, "command"))),
                    ("args", json!(args_str)),
                    ("url", json!(a_str(args, "url"))),
                    ("headers", json!(headers)),
                    ("enabled", json!(enabled)),
                    ("status", json!("configured")),
                    ("last_check", json!("")),
                    ("tools", json!("[]")),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        let mut refresh_info = Value::Null;
        if enabled != 0 {
            match tokio::time::timeout(
                std::time::Duration::from_secs(25),
                crate::mcp::refresh(&self.state, id),
            )
            .await
            {
                Ok(Ok(v)) => refresh_info = v,
                Ok(Err(e)) => refresh_info = json!({ "ok": false, "error": e.msg }),
                Err(_) => {
                    refresh_info = json!({ "ok": false, "error": "工具发现超时（25s），可稍后调用 refresh_mcp" })
                }
            }
        }
        record_activity(
            &self.state,
            self.task_id,
            "mcp_created",
            &self.actor,
            &format!("注册 MCP 服务 {}（#{id}，{transport}）", name.trim()),
            json!({ "serverId": id }),
        );
        Ok(json!({
            "serverId": id,
            "name": name.trim(),
            "transport": transport,
            "enabled": enabled != 0,
            "toolCount": refresh_info.get("toolCount").and_then(|v| v.as_i64()).unwrap_or(0),
            "refresh": refresh_info
        })
        .to_string())
    }

    pub(super) async fn tool_update_mcp(&self, args: &Value) -> Result<String, String> {
        let id = a_i64(args, "server_id");
        if id <= 0 {
            return Err("server_id 必填".into());
        }
        let exists = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_mcp_server WHERE server_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        if exists == 0 {
            return Err(format!("MCP 服务 #{id} 不存在"));
        }
        let mut cols: Vec<(&str, Value)> = vec![("update_time", json!(now_string()))];
        let name = a_str(args, "name");
        if !name.is_empty() {
            cols.push(("name", json!(name)));
        }
        let transport = a_str(args, "transport").to_lowercase();
        if !transport.is_empty() {
            if !matches!(
                transport.as_str(),
                "stdio" | "http" | "sse" | "streamable_http"
            ) {
                return Err("transport 仅支持 stdio/http/sse/streamable_http".into());
            }
            cols.push(("transport", json!(transport)));
        }
        if args.get("command").is_some() {
            cols.push(("command", json!(a_str(args, "command"))));
        }
        if args.get("url").is_some() {
            cols.push(("url", json!(a_str(args, "url"))));
        }
        if let Some(v) = args.get("args") {
            let s = match v {
                Value::Array(a) => serde_json::to_string(
                    &a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect::<Vec<_>>(),
                )
                .unwrap_or_else(|_| "[]".into()),
                Value::String(s) => s.clone(),
                _ => "[]".into(),
            };
            cols.push(("args", json!(s)));
        }
        if let Some(v) = args.get("headers") {
            let s = match v {
                Value::Object(o) => serde_json::to_string(o).unwrap_or_else(|_| "{}".into()),
                Value::String(s) => s.clone(),
                _ => "{}".into(),
            };
            cols.push(("headers", json!(s)));
        }
        if args.get("enabled").is_some() {
            cols.push((
                "enabled",
                json!(if a_bool(args, "enabled") { 1 } else { 0 }),
            ));
        }
        if cols.len() == 1 {
            return Err("没有可更新的字段".into());
        }
        self.state
            .db
            .update("biz_mcp_server", "server_id", id, &cols)
            .map_err(|e| e.to_string())?;
        // 配置变更后淘汰旧长连接会话，并按需刷新 tools/list。
        self.state.mcp_pool.invalidate(id).await;
        let enabled_now = self
            .state
            .db
            .query_i64(
                "SELECT COALESCE(MAX(enabled), 0)::BIGINT FROM biz_mcp_server WHERE server_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        let mut refresh_info = Value::Null;
        if enabled_now != 0 {
            match tokio::time::timeout(
                std::time::Duration::from_secs(25),
                crate::mcp::refresh(&self.state, id),
            )
            .await
            {
                Ok(Ok(v)) => refresh_info = v,
                Ok(Err(e)) => refresh_info = json!({ "ok": false, "error": e.msg }),
                Err(_) => {
                    refresh_info = json!({ "ok": false, "error": "工具发现超时（25s），可稍后调用 refresh_mcp" })
                }
            }
        }
        Ok(json!({
            "serverId": id,
            "updated": true,
            "enabled": enabled_now != 0,
            "refresh": refresh_info
        })
        .to_string())
    }

    pub(super) fn tool_create_custom_tool(&self, args: &Value) -> Result<String, String> {
        let name = a_str(args, "name");
        if name.trim().is_empty() {
            return Err("name 必填".into());
        }
        let kind = {
            let k = a_str(args, "kind").trim().to_lowercase();
            if k.is_empty() { "http".into() } else { k }
        };
        let definition = match args.get("definition") {
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => "{}".into(),
        };
        let def_val: Value = serde_json::from_str(&definition)
            .map_err(|_| "definition 必须是合法 JSON".to_string())?;
        crate::agent_tools::validate_custom_tool_input(name.trim(), &kind, &def_val)?;
        let dup = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_custom_tool WHERE name = ?",
                &[json!(name.trim())],
            )
            .unwrap_or(0);
        if dup > 0 {
            return Err(format!("自定义工具名「{}」已存在", name.trim()));
        }
        let enabled = if args.get("enabled").is_some() {
            if a_bool(args, "enabled") { 1 } else { 0 }
        } else {
            1
        };
        let id = self
            .state
            .db
            .insert(
                "biz_custom_tool",
                &[
                    ("name", json!(name.trim())),
                    ("description", json!(a_str(args, "description"))),
                    ("kind", json!(kind)),
                    ("definition", json!(definition)),
                    ("enabled", json!(enabled)),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "custom_tool_created",
            &self.actor,
            &format!("创建自定义工具 {}（#{id}，{kind}）", name.trim()),
            json!({ "toolId": id }),
        );
        Ok(
            json!({ "toolId": id, "name": name.trim(), "kind": kind, "enabled": enabled != 0 })
                .to_string(),
        )
    }

    pub(super) fn tool_update_custom_tool(&self, args: &Value) -> Result<String, String> {
        let id = a_i64(args, "tool_id");
        if id <= 0 {
            return Err("tool_id 必填".into());
        }
        let exists = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_custom_tool WHERE tool_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        if exists == 0 {
            return Err(format!("自定义工具 #{id} 不存在"));
        }
        let cur = self
            .state
            .db
            .query_one(
                "SELECT name, kind, definition FROM biz_custom_tool WHERE tool_id = ?",
                &[json!(id)],
            )
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| json!({}));
        let mut cols: Vec<(&str, Value)> = vec![("update_time", json!(now_string()))];
        let mut merged_name = cur["name"].as_str().unwrap_or("").to_string();
        let mut merged_kind = cur["kind"].as_str().unwrap_or("http").to_string();
        let mut merged_def: Value = match &cur["definition"] {
            Value::String(s) => serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({})),
            other => other.clone(),
        };
        let name = a_str(args, "name");
        if !name.trim().is_empty() {
            merged_name = name.trim().to_string();
            cols.push(("name", json!(name.trim())));
        }
        if args.get("description").is_some() {
            cols.push(("description", json!(a_str(args, "description"))));
        }
        let kind = a_str(args, "kind").trim().to_lowercase();
        if !kind.is_empty() {
            merged_kind = kind.clone();
            cols.push(("kind", json!(kind)));
        }
        if let Some(v) = args.get("definition") {
            let s = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            merged_def = serde_json::from_str::<Value>(&s)
                .map_err(|_| "definition 必须是合法 JSON".to_string())?;
            cols.push(("definition", json!(s)));
        }
        crate::agent_tools::validate_custom_tool_input(&merged_name, &merged_kind, &merged_def)?;
        if merged_name != cur["name"].as_str().unwrap_or("") {
            let dup = self
                .state
                .db
                .query_i64(
                    "SELECT COUNT(*) FROM biz_custom_tool WHERE name = ? AND tool_id <> ?",
                    &[json!(merged_name), json!(id)],
                )
                .unwrap_or(0);
            if dup > 0 {
                return Err(format!("自定义工具名「{merged_name}」已存在"));
            }
        }
        if args.get("enabled").is_some() {
            cols.push((
                "enabled",
                json!(if a_bool(args, "enabled") { 1 } else { 0 }),
            ));
        }
        if cols.len() == 1 {
            return Err("没有可更新的字段".into());
        }
        self.state
            .db
            .update("biz_custom_tool", "tool_id", id, &cols)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "toolId": id, "updated": true }).to_string())
    }
}
