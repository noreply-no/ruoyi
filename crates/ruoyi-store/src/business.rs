//! ruoyi 业务表 CRUD：任务/目标/意图/资产/漏洞/证据/范围/拦截/Agent/LLM/会话/Harness/报告/消息/Token。

use crate::db::{Db, StoreError, decode_model};
use ruoyi_core::query::PageQuery;
use ruoyi_core::time::now_string;
use ruoyi_domain::*;
use serde_json::{Value, json};

struct W {
    clauses: Vec<String>,
    params: Vec<Value>,
}
impl W {
    fn new() -> Self {
        Self {
            clauses: vec!["1=1".into()],
            params: vec![],
        }
    }
    fn push(&mut self, clause: &str, val: Value) {
        self.clauses.push(clause.into());
        if clause.contains('?') {
            self.params.push(val);
        }
    }
    fn sql(&self) -> String {
        self.clauses.join(" AND ")
    }
}

const TASK_COLS: &str = "task_id AS taskId, task_name AS taskName, target, goal, description, status, mode, category, babel_tier AS babelTier, tokens_used AS tokensUsed, saved_tokens AS savedTokens, finding_count AS findingCount, asset_count AS assetCount, progress, stop_reason AS stopReason, create_by AS createBy, create_time AS createTime, update_time AS updateTime, remark";
const GOAL_COLS: &str = "goal_id AS goalId, task_id AS taskId, title, acceptance, status, goal_met AS goalMet, sort, create_time AS createTime, update_time AS updateTime";
const INTENT_COLS: &str = "intent_id AS intentId, task_id AS taskId, summary, state, stop_reason AS stopReason, asset_ids AS assetIds, parents, yields, tokens, worker, create_time AS createTime, update_time AS updateTime";
const ASSET_COLS: &str = "asset_id AS assetId, task_id AS taskId, host, ip, port, protocol, service, fingerprint, source, status, in_scope AS inScope, create_time AS createTime, update_time AS updateTime";
const FINDING_COLS: &str = "finding_id AS findingId, task_id AS taskId, asset_id AS assetId, title, severity, status, evidence_level AS evidenceLevel, cvss, cwe, fingerprint, summary, detail, remediation, evidence_ids AS evidenceIds, create_by AS createBy, create_time AS createTime, update_time AS updateTime";
const EVIDENCE_COLS: &str = "evidence_id AS evidenceId, task_id AS taskId, finding_id AS findingId, kind, title, content, sha256, create_time AS createTime";
const SCOPE_COLS: &str = "scope_id AS scopeId, task_id AS taskId, target, scope_type AS scopeType, state, source, remark, create_by AS createBy, create_time AS createTime, update_time AS updateTime";
const VIOLATION_COLS: &str =
    "violation_id AS violationId, task_id AS taskId, host, reason, create_time AS createTime";
const RULE_COLS: &str = "rule_id AS ruleId, task_id AS taskId, rule_name AS ruleName, rule_kind AS ruleKind, pattern, action, enabled, builtin, remark, match_type AS matchType, priority, timeout_seconds AS timeoutSeconds, create_time AS createTime, update_time AS updateTime";
const AGENT_COLS: &str = "agent_id AS agentId, agent_key AS agentKey, agent_name AS agentName, role, model, babel_tier AS babelTier, tools, prompt, enabled, description, create_time AS createTime, update_time AS updateTime";
const LLM_COLS: &str = "profile_id AS profileId, profile_name AS profileName, base_url AS baseUrl, api_key AS apiKey, model, is_default AS isDefault, status, remark, create_time AS createTime, format, preset_id AS presetId, proxy, max_tokens AS maxTokens, max_tokens_field AS maxTokensField, thinking_type AS thinkingType, reasoning_effort AS reasoningEffort, session_header_key AS sessionHeaderKey, user_agent AS userAgent, (strip_history_thinking <> 0) AS stripHistoryThinking, api_key_hint AS apiKeyHint, vision_mode AS visionMode, (vision <> 0) AS vision, vision_source AS visionSource";
const CONV_COLS: &str = "conversation_id AS conversationId, task_id AS taskId, title, (pinned <> 0) AS pinned, create_by AS createBy, create_time AS createTime, update_time AS updateTime";
const CONVMSG_COLS: &str = "message_id AS messageId, conversation_id AS conversationId, sender, receiver, channel, tier, envelope, content, create_time AS createTime";
const HARNESS_COLS: &str = "run_id AS runId, task_id AS taskId, status, turns, slow_model_calls AS slowModelCalls, fast_substitutions AS fastSubstitutions, saved_tokens AS savedTokens, baseline_tokens AS baselineTokens, actual_tokens AS actualTokens, saving_ratio AS savingRatio, model, transcript_path AS transcriptPath, report_json AS reportJson, create_time AS createTime";
const REPORT_COLS: &str = "report_id AS reportId, task_id AS taskId, title, content, status, finding_count AS findingCount, risk_level AS riskLevel, create_by AS createBy, create_time AS createTime";
const BABEL_COLS: &str = "message_id AS messageId, task_id AS taskId, sender, receiver, channel, tier, envelope, content, audit_passed AS auditPassed, create_time AS createTime";
const USAGE_COLS: &str = "usage_id AS usageId, task_id AS taskId, agent, model, prompt_tokens AS promptTokens, completion_tokens AS completionTokens, total_tokens AS totalTokens, saved_tokens AS savedTokens, create_time AS createTime";

fn sv(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn iv(v: &Value, k: &str) -> i64 {
    v.get(k).and_then(|x| x.as_i64()).unwrap_or(0)
}

impl Db {
    // ==================== 任务 ====================
    pub fn list_tasks(&self, page: &PageQuery) -> Result<(Vec<Task>, i64), StoreError> {
        self.list_tasks_scoped(page, None)
    }

    /// 按数据权限过滤的任务列表：`creators = None` 表示全部；`Some(list)` 仅返回这些创建者的任务。
    pub fn list_tasks_scoped(
        &self,
        page: &PageQuery,
        creators: Option<&[String]>,
    ) -> Result<(Vec<Task>, i64), StoreError> {
        let mut w = W::new();
        let archived = page
            .filter("archived")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false);
        w.push("archived = ?", json!(if archived { 1 } else { 0 }));
        if let Some(list) = creators {
            if list.is_empty() {
                return Ok((vec![], 0));
            }
            let ph = vec!["?"; list.len()].join(",");
            w.clauses.push(format!("create_by IN ({ph})"));
            for c in list {
                w.params.push(json!(c));
            }
        }
        if let Some(v) = page.filter("taskName") {
            w.push("task_name LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("status = ?", json!(v));
        }
        if let Some(v) = page.filter("mode") {
            w.push("mode = ?", json!(v));
        }
        if let Some(v) = page.filter("category") {
            w.push("category = ?", json!(v));
        }
        if let Some(v) = page.filter("target") {
            w.push("target LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = &page.begin_time {
            w.push("create_time >= ?", json!(v));
        }
        if let Some(v) = &page.end_time {
            w.push("create_time <= ?", json!(format!("{v} 23:59:59")));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM biz_task WHERE {}", w.sql()),
            &w.params,
        )?;
        let order = page.snake_order_clause(
            &["task_id", "create_time", "status", "progress"],
            "task_id DESC",
        );
        let sql = format!(
            "SELECT {TASK_COLS} FROM biz_task WHERE {} ORDER BY {} LIMIT ? OFFSET ?",
            w.sql(),
            order
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        let rows = self.query_json(&sql, &params)?;
        let items = rows
            .into_iter()
            .map(|r| decode_model::<Task>(r, &[]))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((items, total))
    }

    pub fn list_all_tasks(&self) -> Result<Vec<Task>, StoreError> {
        let rows = self.query_json(
            &format!("SELECT {TASK_COLS} FROM biz_task ORDER BY task_id DESC"),
            &[],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<Task>(r, &[]))
            .collect()
    }

    pub fn get_task(&self, task_id: i64) -> Result<Option<Task>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {TASK_COLS} FROM biz_task WHERE task_id = ?"),
            &[json!(task_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<Task>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn create_task(&self, t: &Task, actor: &str) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_task",
            &[
                ("task_name", json!(t.task_name)),
                ("target", json!(t.target)),
                ("goal", json!(t.goal)),
                ("description", json!(t.description)),
                (
                    "status",
                    json!(if t.status.is_empty() {
                        "pending".into()
                    } else {
                        t.status.clone()
                    }),
                ),
                (
                    "mode",
                    json!(if t.mode.is_empty() {
                        "llm".into()
                    } else {
                        t.mode.clone()
                    }),
                ),
                (
                    "category",
                    json!(if t.category.is_empty() {
                        "默认".into()
                    } else {
                        t.category.clone()
                    }),
                ),
                (
                    "babel_tier",
                    json!(if t.babel_tier.is_empty() {
                        "BT-L2".into()
                    } else {
                        t.babel_tier.clone()
                    }),
                ),
                ("tokens_used", json!(t.tokens_used)),
                ("saved_tokens", json!(t.saved_tokens)),
                ("finding_count", json!(0)),
                ("asset_count", json!(0)),
                ("progress", json!(t.progress)),
                ("create_by", json!(actor)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
                ("remark", json!(t.remark)),
            ],
        )
    }

    pub fn update_task(&self, t: &Task) -> Result<(), StoreError> {
        self.update(
            "biz_task",
            "task_id",
            t.task_id,
            &[
                ("task_name", json!(t.task_name)),
                ("target", json!(t.target)),
                ("goal", json!(t.goal)),
                ("description", json!(t.description)),
                ("status", json!(t.status)),
                ("mode", json!(t.mode)),
                ("category", json!(t.category)),
                ("babel_tier", json!(t.babel_tier)),
                ("progress", json!(t.progress)),
                ("remark", json!(t.remark)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_tasks(&self, ids: &[i64]) -> Result<(), StoreError> {
        for id in ids {
            for table in [
                "biz_goal",
                "biz_intent",
                "biz_asset",
                "biz_finding",
                "biz_finding_traffic",
                "biz_finding_retest",
                "biz_traffic",
                "biz_evidence",
                "biz_scope",
                "biz_scope_violation",
                "biz_harness_run",
                "biz_report",
                "biz_babel_message",
                "biz_token_usage",
                "biz_activity",
                "biz_graph_edge",
                "biz_graph_node",
            ] {
                self.delete_where(table, "task_id = ?", &[json!(id)])?;
            }
            // 清理任务关联关系（作为任务自身或作为其他任务的来源任务）
            self.delete_where(
                "biz_task_relation",
                "task_id = ? OR related_task_id = ?",
                &[json!(id), json!(id)],
            )?;
        }
        self.delete_ids("biz_task", "task_id", ids)?;
        Ok(())
    }

    pub fn set_task_status(
        &self,
        task_id: i64,
        status: &str,
        progress: Option<i64>,
    ) -> Result<(), StoreError> {
        let mut cols: Vec<(&str, Value)> = vec![
            ("status", json!(status)),
            ("update_time", json!(now_string())),
        ];
        if let Some(p) = progress {
            cols.push(("progress", json!(p)));
        }
        self.update("biz_task", "task_id", task_id, &cols)?;
        Ok(())
    }

    pub fn add_task_tokens(&self, task_id: i64, tokens: i64, saved: i64) -> Result<(), StoreError> {
        self.execute(
            "UPDATE biz_task SET tokens_used = tokens_used + ?, saved_tokens = saved_tokens + ?, update_time = ? WHERE task_id = ?",
            &[json!(tokens), json!(saved), json!(now_string()), json!(task_id)],
        )?;
        Ok(())
    }

    pub fn refresh_task_counts(&self, task_id: i64) -> Result<(), StoreError> {
        let assets = self.query_i64(
            "SELECT COUNT(*) FROM biz_asset WHERE task_id = ? AND status = 'active'",
            &[json!(task_id)],
        )?;
        let findings = self.query_i64(
            "SELECT COUNT(*) FROM biz_finding WHERE task_id = ? AND status <> 'false_positive'",
            &[json!(task_id)],
        )?;
        self.update(
            "biz_task",
            "task_id",
            task_id,
            &[
                ("asset_count", json!(assets)),
                ("finding_count", json!(findings)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    // ==================== 目标 ====================
    pub fn list_goals(&self, task_id: i64) -> Result<Vec<Goal>, StoreError> {
        let rows = self.query_json(
            &format!(
                "SELECT {GOAL_COLS} FROM biz_goal WHERE task_id = ? ORDER BY sort ASC, goal_id ASC"
            ),
            &[json!(task_id)],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<Goal>(r, &[]))
            .collect()
    }

    pub fn get_goal(&self, goal_id: i64) -> Result<Option<Goal>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {GOAL_COLS} FROM biz_goal WHERE goal_id = ?"),
            &[json!(goal_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<Goal>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn create_goal(&self, g: &Goal) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_goal",
            &[
                ("task_id", json!(g.task_id)),
                ("title", json!(g.title)),
                ("acceptance", json!(g.acceptance)),
                (
                    "status",
                    json!(if g.status.is_empty() {
                        "pending".into()
                    } else {
                        g.status.clone()
                    }),
                ),
                ("goal_met", json!(g.goal_met)),
                ("sort", json!(g.sort)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
    }

    pub fn update_goal(&self, g: &Goal) -> Result<(), StoreError> {
        self.update(
            "biz_goal",
            "goal_id",
            g.goal_id,
            &[
                ("title", json!(g.title)),
                ("acceptance", json!(g.acceptance)),
                ("status", json!(g.status)),
                ("goal_met", json!(g.goal_met)),
                ("sort", json!(g.sort)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_goals(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_goal", "goal_id", ids)?;
        Ok(())
    }

    // ==================== 意图 ====================
    pub fn list_intents(
        &self,
        task_id: i64,
        state: Option<&str>,
    ) -> Result<Vec<Intent>, StoreError> {
        let mut w = W::new();
        w.push("task_id = ?", json!(task_id));
        if let Some(st) = state {
            w.push("state = ?", json!(st));
        }
        let sql = format!(
            "SELECT {INTENT_COLS} FROM biz_intent WHERE {} ORDER BY intent_id ASC",
            w.sql()
        );
        let rows = self.query_json(&sql, &w.params)?;
        rows.into_iter()
            .map(|r| decode_model::<Intent>(r, &["assetIds", "parents", "yields"]))
            .collect()
    }

    pub fn get_intent(&self, intent_id: i64) -> Result<Option<Intent>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {INTENT_COLS} FROM biz_intent WHERE intent_id = ?"),
            &[json!(intent_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<Intent>(
                r,
                &["assetIds", "parents", "yields"],
            )?)),
            None => Ok(None),
        }
    }

    pub fn create_intent(&self, it: &Intent) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_intent",
            &[
                ("task_id", json!(it.task_id)),
                ("summary", json!(it.summary)),
                (
                    "state",
                    json!(if it.state.is_empty() {
                        "open".into()
                    } else {
                        it.state.clone()
                    }),
                ),
                ("stop_reason", json!(it.stop_reason)),
                ("asset_ids", json!(it.asset_ids)),
                ("parents", json!(it.parents)),
                ("yields", json!(it.yields)),
                ("tokens", json!(it.tokens)),
                ("worker", json!(it.worker)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
    }

    pub fn update_intent(&self, it: &Intent) -> Result<(), StoreError> {
        self.update(
            "biz_intent",
            "intent_id",
            it.intent_id,
            &[
                ("summary", json!(it.summary)),
                ("state", json!(it.state)),
                ("stop_reason", json!(it.stop_reason)),
                ("asset_ids", json!(it.asset_ids)),
                ("parents", json!(it.parents)),
                ("yields", json!(it.yields)),
                ("tokens", json!(it.tokens)),
                ("worker", json!(it.worker)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_intents(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_intent", "intent_id", ids)?;
        Ok(())
    }

    // ==================== 资产 ====================
    pub fn list_assets(&self, page: &PageQuery) -> Result<(Vec<Asset>, i64), StoreError> {
        let mut w = W::new();
        if let Some(v) = page.filter("taskId").and_then(|x| x.parse::<i64>().ok()) {
            w.push("task_id = ?", json!(v));
        }
        if let Some(v) = page.filter("host") {
            w.push("host LIKE ?", json!(format!("%{v}%")));
        }
        if let Some(v) = page.filter("status") {
            w.push("status = ?", json!(v));
        }
        if let Some(v) = page.filter("inScope") {
            w.push(
                "in_scope = ?",
                json!(if v == "true" || v == "1" { 1 } else { 0 }),
            );
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM biz_asset WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT {ASSET_COLS} FROM biz_asset WHERE {} ORDER BY asset_id DESC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        let rows = self.query_json(&sql, &params)?;
        let items = rows
            .into_iter()
            .map(|r| decode_model::<Asset>(r, &[]))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((items, total))
    }

    pub fn list_assets_by_task(&self, task_id: i64) -> Result<Vec<Asset>, StoreError> {
        let rows = self.query_json(
            &format!("SELECT {ASSET_COLS} FROM biz_asset WHERE task_id = ? ORDER BY asset_id ASC"),
            &[json!(task_id)],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<Asset>(r, &[]))
            .collect()
    }

    pub fn get_asset(&self, asset_id: i64) -> Result<Option<Asset>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {ASSET_COLS} FROM biz_asset WHERE asset_id = ?"),
            &[json!(asset_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<Asset>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn create_asset(&self, a: &Asset) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_asset",
            &[
                ("task_id", json!(a.task_id)),
                ("host", json!(a.host)),
                ("ip", json!(a.ip)),
                ("port", json!(a.port)),
                (
                    "protocol",
                    json!(if a.protocol.is_empty() {
                        "http".into()
                    } else {
                        a.protocol.clone()
                    }),
                ),
                ("service", json!(a.service)),
                ("fingerprint", json!(a.fingerprint)),
                (
                    "source",
                    json!(if a.source.is_empty() {
                        "manual".into()
                    } else {
                        a.source.clone()
                    }),
                ),
                (
                    "status",
                    json!(if a.status.is_empty() {
                        "active".into()
                    } else {
                        a.status.clone()
                    }),
                ),
                ("in_scope", json!(a.in_scope)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
    }

    pub fn update_asset(&self, a: &Asset) -> Result<(), StoreError> {
        self.update(
            "biz_asset",
            "asset_id",
            a.asset_id,
            &[
                ("host", json!(a.host)),
                ("ip", json!(a.ip)),
                ("port", json!(a.port)),
                ("protocol", json!(a.protocol)),
                ("service", json!(a.service)),
                ("fingerprint", json!(a.fingerprint)),
                ("status", json!(a.status)),
                ("in_scope", json!(a.in_scope)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_assets(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_asset", "asset_id", ids)?;
        Ok(())
    }

    // ==================== 漏洞 ====================
    pub fn list_findings(&self, page: &PageQuery) -> Result<(Vec<Finding>, i64), StoreError> {
        let mut w = W::new();
        if let Some(v) = page.filter("taskId").and_then(|x| x.parse::<i64>().ok()) {
            w.push("task_id = ?", json!(v));
        }
        if let Some(v) = page.filter("severity") {
            w.push("severity = ?", json!(v));
        }
        if let Some(v) = page.filter("status") {
            w.push("status = ?", json!(v));
        }
        if let Some(v) = page.filter("evidenceLevel") {
            w.push("evidence_level = ?", json!(v));
        }
        if let Some(v) = page.filter("keyword") {
            w.push(
                "(title LIKE ? OR detail LIKE ? OR summary LIKE ?)",
                json!(format!("%{v}%")),
            );
            w.params.push(json!(format!("%{v}%")));
            w.params.push(json!(format!("%{v}%")));
        }
        let total = self.query_i64(
            &format!("SELECT COUNT(*) FROM biz_finding WHERE {}", w.sql()),
            &w.params,
        )?;
        let sql = format!(
            "SELECT {FINDING_COLS} FROM biz_finding WHERE {} ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, finding_id DESC LIMIT ? OFFSET ?",
            w.sql()
        );
        let mut params = w.params.clone();
        params.push(json!(page.limit()));
        params.push(json!(page.offset()));
        let rows = self.query_json(&sql, &params)?;
        let items = rows
            .into_iter()
            .map(|r| decode_model::<Finding>(r, &["evidenceIds"]))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((items, total))
    }

    pub fn list_findings_by_task(&self, task_id: i64) -> Result<Vec<Finding>, StoreError> {
        let rows = self.query_json(
            &format!(
                "SELECT {FINDING_COLS} FROM biz_finding WHERE task_id = ? ORDER BY finding_id ASC"
            ),
            &[json!(task_id)],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<Finding>(r, &["evidenceIds"]))
            .collect()
    }

    pub fn get_finding(&self, finding_id: i64) -> Result<Option<Finding>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {FINDING_COLS} FROM biz_finding WHERE finding_id = ?"),
            &[json!(finding_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<Finding>(r, &["evidenceIds"])?)),
            None => Ok(None),
        }
    }

    pub fn create_finding(&self, f: &Finding) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_finding",
            &[
                ("task_id", json!(f.task_id)),
                ("asset_id", json!(f.asset_id)),
                ("title", json!(f.title)),
                (
                    "severity",
                    json!(if f.severity.is_empty() {
                        "medium".into()
                    } else {
                        f.severity.clone()
                    }),
                ),
                (
                    "status",
                    json!(if f.status.is_empty() {
                        "draft".into()
                    } else {
                        f.status.clone()
                    }),
                ),
                (
                    "evidence_level",
                    json!(if f.evidence_level.is_empty() {
                        "L2".into()
                    } else {
                        f.evidence_level.clone()
                    }),
                ),
                ("cvss", json!(f.cvss)),
                ("cwe", json!(f.cwe)),
                ("fingerprint", json!(f.fingerprint)),
                ("summary", json!(f.summary)),
                ("detail", json!(f.detail)),
                ("remediation", json!(f.remediation)),
                ("evidence_ids", json!(f.evidence_ids)),
                ("create_by", json!(f.create_by)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
    }

    pub fn update_finding(&self, f: &Finding) -> Result<(), StoreError> {
        self.update(
            "biz_finding",
            "finding_id",
            f.finding_id,
            &[
                ("asset_id", json!(f.asset_id)),
                ("title", json!(f.title)),
                ("severity", json!(f.severity)),
                ("status", json!(f.status)),
                ("evidence_level", json!(f.evidence_level)),
                ("cvss", json!(f.cvss)),
                ("cwe", json!(f.cwe)),
                ("fingerprint", json!(f.fingerprint)),
                ("summary", json!(f.summary)),
                ("detail", json!(f.detail)),
                ("remediation", json!(f.remediation)),
                ("evidence_ids", json!(f.evidence_ids)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_findings(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_finding", "finding_id", ids)?;
        Ok(())
    }

    pub fn finding_stats(&self, task_id: Option<i64>) -> Result<FindingStats, StoreError> {
        let mut stats = FindingStats::default();
        let rows = match task_id {
            Some(tid) => self.query_json("SELECT severity, COUNT(*) AS cnt FROM biz_finding WHERE task_id = ? GROUP BY severity", &[json!(tid)])?,
            None => self.query_json("SELECT severity, COUNT(*) AS cnt FROM biz_finding GROUP BY severity", &[])?,
        };
        for r in rows {
            let sev = r.get("severity").and_then(|x| x.as_str()).unwrap_or("");
            let cnt = r.get("cnt").and_then(|x| x.as_i64()).unwrap_or(0);
            match sev {
                "critical" => stats.critical = cnt,
                "high" => stats.high = cnt,
                "medium" => stats.medium = cnt,
                "low" => stats.low = cnt,
                _ => stats.info += cnt,
            }
            stats.total += cnt;
        }
        Ok(stats)
    }

    // ==================== 证据 ====================
    pub fn list_evidences(
        &self,
        task_id: Option<i64>,
        finding_id: Option<i64>,
    ) -> Result<Vec<Evidence>, StoreError> {
        let mut w = W::new();
        if let Some(t) = task_id {
            w.push("task_id = ?", json!(t));
        }
        if let Some(f) = finding_id {
            w.push("(finding_id = ? OR finding_id IS NULL)", json!(f));
        }
        let sql = format!(
            "SELECT {EVIDENCE_COLS} FROM biz_evidence WHERE {} ORDER BY evidence_id ASC",
            w.sql()
        );
        let rows = self.query_json(&sql, &w.params)?;
        rows.into_iter()
            .map(|r| decode_model::<Evidence>(r, &[]))
            .collect()
    }

    pub fn get_evidence(&self, evidence_id: i64) -> Result<Option<Evidence>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {EVIDENCE_COLS} FROM biz_evidence WHERE evidence_id = ?"),
            &[json!(evidence_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<Evidence>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn create_evidence(&self, e: &Evidence) -> Result<i64, StoreError> {
        self.insert(
            "biz_evidence",
            &[
                ("task_id", json!(e.task_id)),
                (
                    "finding_id",
                    match e.finding_id {
                        Some(v) => json!(v),
                        None => Value::Null,
                    },
                ),
                (
                    "kind",
                    json!(if e.kind.is_empty() {
                        "http".into()
                    } else {
                        e.kind.clone()
                    }),
                ),
                ("title", json!(e.title)),
                ("content", json!(e.content)),
                ("sha256", json!(e.sha256)),
                (
                    "create_time",
                    json!(if e.create_time.is_empty() {
                        now_string()
                    } else {
                        e.create_time.clone()
                    }),
                ),
            ],
        )
    }

    pub fn delete_evidences(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_evidence", "evidence_id", ids)?;
        Ok(())
    }

    // ==================== 范围 ====================
    pub fn list_scopes(&self, task_id: i64) -> Result<Vec<ScopeEntry>, StoreError> {
        let rows = self.query_json(
            &format!("SELECT {SCOPE_COLS} FROM biz_scope WHERE task_id = ? ORDER BY scope_id ASC"),
            &[json!(task_id)],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<ScopeEntry>(r, &[]))
            .collect()
    }

    pub fn get_scope(&self, scope_id: i64) -> Result<Option<ScopeEntry>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {SCOPE_COLS} FROM biz_scope WHERE scope_id = ?"),
            &[json!(scope_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<ScopeEntry>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn create_scope(&self, s: &ScopeEntry) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_scope",
            &[
                ("task_id", json!(s.task_id)),
                ("target", json!(s.target)),
                ("scope_type", json!(s.scope_type)),
                ("state", json!(s.state)),
                ("source", json!(s.source)),
                ("remark", json!(s.remark)),
                ("create_by", json!(s.create_by)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
    }

    pub fn update_scope(&self, s: &ScopeEntry) -> Result<(), StoreError> {
        self.update(
            "biz_scope",
            "scope_id",
            s.scope_id,
            &[
                ("target", json!(s.target)),
                ("scope_type", json!(s.scope_type)),
                ("state", json!(s.state)),
                ("source", json!(s.source)),
                ("remark", json!(s.remark)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn set_scope_state(&self, scope_id: i64, state: &str) -> Result<(), StoreError> {
        self.update(
            "biz_scope",
            "scope_id",
            scope_id,
            &[
                ("state", json!(state)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_scopes(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_scope", "scope_id", ids)?;
        Ok(())
    }

    pub fn insert_scope_violation(
        &self,
        task_id: i64,
        host: &str,
        reason: &str,
    ) -> Result<i64, StoreError> {
        self.insert(
            "biz_scope_violation",
            &[
                ("task_id", json!(task_id)),
                ("host", json!(host)),
                ("reason", json!(reason)),
                ("create_time", json!(now_string())),
            ],
        )
    }

    pub fn list_scope_violations(
        &self,
        task_id: i64,
        limit: i64,
    ) -> Result<Vec<ScopeViolation>, StoreError> {
        let rows = self.query_json(&format!("SELECT {VIOLATION_COLS} FROM biz_scope_violation WHERE task_id = ? ORDER BY violation_id DESC LIMIT ?"), &[json!(task_id), json!(limit)])?;
        rows.into_iter()
            .map(|r| decode_model::<ScopeViolation>(r, &[]))
            .collect()
    }

    // ==================== 拦截规则 ====================
    pub fn list_rules(&self, task_id: Option<i64>) -> Result<Vec<InterceptRule>, StoreError> {
        let rows = match task_id {
            Some(tid) => self.query_json(&format!("SELECT {RULE_COLS} FROM biz_intercept_rule WHERE task_id IS NULL OR task_id = ? ORDER BY rule_id ASC"), &[json!(tid)])?,
            None => self.query_json(&format!("SELECT {RULE_COLS} FROM biz_intercept_rule WHERE task_id IS NULL ORDER BY rule_id ASC"), &[])?,
        };
        rows.into_iter()
            .map(|r| decode_model::<InterceptRule>(r, &[]))
            .collect()
    }

    pub fn list_all_rules(&self) -> Result<Vec<InterceptRule>, StoreError> {
        let rows = self.query_json(
            &format!("SELECT {RULE_COLS} FROM biz_intercept_rule ORDER BY rule_id ASC"),
            &[],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<InterceptRule>(r, &[]))
            .collect()
    }

    pub fn get_rule(&self, rule_id: i64) -> Result<Option<InterceptRule>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {RULE_COLS} FROM biz_intercept_rule WHERE rule_id = ?"),
            &[json!(rule_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<InterceptRule>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn create_rule(&self, r: &InterceptRule) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_intercept_rule",
            &[
                (
                    "task_id",
                    match r.task_id {
                        Some(v) => json!(v),
                        None => Value::Null,
                    },
                ),
                ("rule_name", json!(r.rule_name)),
                ("rule_kind", json!(r.rule_kind)),
                ("pattern", json!(r.pattern)),
                ("action", json!(r.action)),
                ("enabled", json!(r.enabled)),
                ("builtin", json!(r.builtin)),
                ("remark", json!(r.remark)),
                (
                    "match_type",
                    json!(if r.match_type.is_empty() {
                        "glob".to_string()
                    } else {
                        r.match_type.clone()
                    }),
                ),
                (
                    "priority",
                    json!(if r.priority == 0 { 50 } else { r.priority }),
                ),
                ("timeout_seconds", json!(r.timeout_seconds)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
    }

    pub fn update_rule(&self, r: &InterceptRule) -> Result<(), StoreError> {
        self.update(
            "biz_intercept_rule",
            "rule_id",
            r.rule_id,
            &[
                ("rule_name", json!(r.rule_name)),
                ("rule_kind", json!(r.rule_kind)),
                ("pattern", json!(r.pattern)),
                ("action", json!(r.action)),
                ("enabled", json!(r.enabled)),
                ("remark", json!(r.remark)),
                (
                    "match_type",
                    json!(if r.match_type.is_empty() {
                        "glob".to_string()
                    } else {
                        r.match_type.clone()
                    }),
                ),
                (
                    "priority",
                    json!(if r.priority == 0 { 50 } else { r.priority }),
                ),
                ("timeout_seconds", json!(r.timeout_seconds)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_rules(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_intercept_rule", "rule_id", ids)?;
        Ok(())
    }

    pub fn toggle_rule(&self, rule_id: i64, enabled: bool) -> Result<(), StoreError> {
        self.update(
            "biz_intercept_rule",
            "rule_id",
            rule_id,
            &[
                ("enabled", json!(enabled)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    // ==================== Agent 档案 ====================
    pub fn list_agents(&self) -> Result<Vec<AgentProfile>, StoreError> {
        let rows = self.query_json(
            &format!("SELECT {AGENT_COLS} FROM biz_agent ORDER BY agent_id ASC"),
            &[],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<AgentProfile>(r, &["tools"]))
            .collect()
    }

    pub fn get_agent(&self, agent_key: &str) -> Result<Option<AgentProfile>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {AGENT_COLS} FROM biz_agent WHERE agent_key = ?"),
            &[json!(agent_key)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<AgentProfile>(r, &["tools"])?)),
            None => Ok(None),
        }
    }

    pub fn create_agent(&self, a: &AgentProfile) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_agent",
            &[
                ("agent_key", json!(a.agent_key)),
                ("agent_name", json!(a.agent_name)),
                ("role", json!(a.role)),
                ("model", json!(a.model)),
                ("babel_tier", json!(a.babel_tier)),
                ("tools", json!(a.tools)),
                ("prompt", json!(a.prompt)),
                ("enabled", json!(a.enabled)),
                ("description", json!(a.description)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
    }

    pub fn update_agent(&self, a: &AgentProfile) -> Result<(), StoreError> {
        self.update(
            "biz_agent",
            "agent_id",
            a.agent_id,
            &[
                ("agent_name", json!(a.agent_name)),
                ("role", json!(a.role)),
                ("model", json!(a.model)),
                ("babel_tier", json!(a.babel_tier)),
                ("tools", json!(a.tools)),
                ("prompt", json!(a.prompt)),
                ("enabled", json!(a.enabled)),
                ("description", json!(a.description)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_agents(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_agent", "agent_id", ids)?;
        Ok(())
    }

    pub fn update_agent_prompt(&self, agent_key: &str, prompt: &str) -> Result<(), StoreError> {
        self.execute(
            "UPDATE biz_agent SET prompt = ?, update_time = ? WHERE agent_key = ?",
            &[json!(prompt), json!(now_string()), json!(agent_key)],
        )?;
        Ok(())
    }

    // ==================== LLM 档案 ====================
    pub fn list_llm_profiles(&self) -> Result<Vec<LlmProfile>, StoreError> {
        let rows = self.query_json(
            &format!("SELECT {LLM_COLS} FROM biz_llm_profile ORDER BY profile_id ASC"),
            &[],
        )?;
        let mut out: Vec<LlmProfile> = rows
            .into_iter()
            .map(|r| decode_model::<LlmProfile>(r, &[]))
            .collect::<Result<Vec<_>, _>>()?;
        for p in out.iter_mut() {
            p.api_key = mask_secret(&p.api_key);
        }
        Ok(out)
    }

    pub fn list_llm_profiles_raw(&self) -> Result<Vec<LlmProfile>, StoreError> {
        let rows = self.query_json(
            &format!("SELECT {LLM_COLS} FROM biz_llm_profile ORDER BY profile_id ASC"),
            &[],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<LlmProfile>(r, &[]))
            .collect()
    }

    pub fn get_llm_profile(&self, profile_id: i64) -> Result<Option<LlmProfile>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {LLM_COLS} FROM biz_llm_profile WHERE profile_id = ?"),
            &[json!(profile_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<LlmProfile>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn active_llm_profile(&self) -> Result<Option<LlmProfile>, StoreError> {
        let row = self.query_one(&format!("SELECT {LLM_COLS} FROM biz_llm_profile WHERE is_default = 1 ORDER BY profile_id ASC LIMIT 1"), &[])?;
        match row {
            Some(r) => Ok(Some(decode_model::<LlmProfile>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn create_llm_profile(&self, p: &LlmProfile) -> Result<i64, StoreError> {
        let id = self.insert(
            "biz_llm_profile",
            &[
                ("profile_name", json!(p.profile_name)),
                ("base_url", json!(p.base_url)),
                ("api_key", json!(p.api_key)),
                ("model", json!(p.model)),
                ("is_default", json!(p.is_default)),
                (
                    "status",
                    json!(if p.status.is_empty() {
                        "0".into()
                    } else {
                        p.status.clone()
                    }),
                ),
                ("remark", json!(p.remark)),
                ("create_time", json!(now_string())),
                (
                    "format",
                    json!(if p.format.is_empty() {
                        "openai"
                    } else {
                        &p.format
                    }),
                ),
                ("preset_id", json!(p.preset_id)),
                ("proxy", json!(p.proxy)),
                ("max_tokens", json!(p.max_tokens)),
                ("max_tokens_field", json!(p.max_tokens_field)),
                ("thinking_type", json!(p.thinking_type)),
                ("reasoning_effort", json!(p.reasoning_effort)),
                ("session_header_key", json!(p.session_header_key)),
                ("user_agent", json!(p.user_agent)),
                ("strip_history_thinking", json!(p.strip_history_thinking)),
                ("api_key_hint", json!(p.api_key_hint)),
                ("vision_mode", json!(p.vision_mode)),
                ("vision", json!(p.vision)),
                ("vision_source", json!(p.vision_source)),
            ],
        )?;
        if p.is_default {
            self.set_active_llm_profile(id)?;
        }
        Ok(id)
    }

    pub fn update_llm_profile(&self, p: &LlmProfile) -> Result<(), StoreError> {
        let mut cols: Vec<(&str, Value)> = vec![
            ("profile_name", json!(p.profile_name)),
            ("base_url", json!(p.base_url)),
            ("model", json!(p.model)),
            ("status", json!(p.status)),
            ("remark", json!(p.remark)),
            (
                "format",
                json!(if p.format.is_empty() {
                    "openai"
                } else {
                    &p.format
                }),
            ),
            ("preset_id", json!(p.preset_id)),
            ("proxy", json!(p.proxy)),
            ("max_tokens", json!(p.max_tokens)),
            ("max_tokens_field", json!(p.max_tokens_field)),
            ("thinking_type", json!(p.thinking_type)),
            ("reasoning_effort", json!(p.reasoning_effort)),
            ("session_header_key", json!(p.session_header_key)),
            ("user_agent", json!(p.user_agent)),
            ("strip_history_thinking", json!(p.strip_history_thinking)),
            ("api_key_hint", json!(p.api_key_hint)),
            ("vision_mode", json!(p.vision_mode)),
            ("vision", json!(p.vision)),
            ("vision_source", json!(p.vision_source)),
        ];
        // 空 api_key 表示不修改
        if !p.api_key.is_empty() && !p.api_key.contains("****") {
            cols.push(("api_key", json!(p.api_key)));
        }
        self.update("biz_llm_profile", "profile_id", p.profile_id, &cols)?;
        Ok(())
    }

    pub fn delete_llm_profile(&self, profile_id: i64) -> Result<(), StoreError> {
        self.delete_ids("biz_llm_profile", "profile_id", &[profile_id])?;
        Ok(())
    }

    pub fn set_active_llm_profile(&self, profile_id: i64) -> Result<(), StoreError> {
        self.execute("UPDATE biz_llm_profile SET is_default = 0", &[])?;
        self.execute(
            "UPDATE biz_llm_profile SET is_default = 1 WHERE profile_id = ?",
            &[json!(profile_id)],
        )?;
        Ok(())
    }

    // ==================== 会话与消息 ====================
    pub fn list_conversations(&self) -> Result<Vec<Conversation>, StoreError> {
        let rows = self.query_json(
            &format!("SELECT {CONV_COLS} FROM biz_conversation ORDER BY conversation_id DESC"),
            &[],
        )?;
        rows.into_iter()
            .map(|r| decode_model::<Conversation>(r, &[]))
            .collect()
    }

    pub fn get_conversation(
        &self,
        conversation_id: i64,
    ) -> Result<Option<Conversation>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {CONV_COLS} FROM biz_conversation WHERE conversation_id = ?"),
            &[json!(conversation_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<Conversation>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn create_conversation(&self, c: &Conversation) -> Result<i64, StoreError> {
        let now = now_string();
        self.insert(
            "biz_conversation",
            &[
                (
                    "task_id",
                    match c.task_id {
                        Some(v) => json!(v),
                        None => Value::Null,
                    },
                ),
                ("title", json!(c.title)),
                ("create_by", json!(c.create_by)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
    }

    pub fn update_conversation_title(
        &self,
        conversation_id: i64,
        title: &str,
    ) -> Result<(), StoreError> {
        self.update(
            "biz_conversation",
            "conversation_id",
            conversation_id,
            &[
                ("title", json!(title)),
                ("update_time", json!(now_string())),
            ],
        )?;
        Ok(())
    }

    pub fn delete_conversations(&self, ids: &[i64]) -> Result<(), StoreError> {
        for id in ids {
            self.delete_where(
                "biz_conversation_message",
                "conversation_id = ?",
                &[json!(id)],
            )?;
        }
        self.delete_ids("biz_conversation", "conversation_id", ids)?;
        Ok(())
    }

    pub fn list_conversation_messages(
        &self,
        conversation_id: i64,
    ) -> Result<Vec<ConversationMessage>, StoreError> {
        let rows = self.query_json(&format!("SELECT {CONVMSG_COLS} FROM biz_conversation_message WHERE conversation_id = ? ORDER BY message_id ASC"), &[json!(conversation_id)])?;
        rows.into_iter()
            .map(|r| decode_model::<ConversationMessage>(r, &["envelope"]))
            .collect()
    }

    pub fn get_conversation_message(
        &self,
        message_id: i64,
    ) -> Result<Option<ConversationMessage>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {CONVMSG_COLS} FROM biz_conversation_message WHERE message_id = ?"),
            &[json!(message_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<ConversationMessage>(r, &["envelope"])?)),
            None => Ok(None),
        }
    }

    pub fn create_conversation_message(&self, m: &ConversationMessage) -> Result<i64, StoreError> {
        self.insert(
            "biz_conversation_message",
            &[
                ("conversation_id", json!(m.conversation_id)),
                ("sender", json!(m.sender)),
                ("receiver", json!(m.receiver)),
                ("channel", json!(m.channel)),
                ("tier", json!(m.tier)),
                ("envelope", json!(m.envelope)),
                ("content", json!(m.content)),
                (
                    "create_time",
                    json!(if m.create_time.is_empty() {
                        now_string()
                    } else {
                        m.create_time.clone()
                    }),
                ),
            ],
        )
    }

    // ==================== Harness 运行 ====================
    pub fn create_harness_run(&self, r: &HarnessRun) -> Result<i64, StoreError> {
        self.insert(
            "biz_harness_run",
            &[
                ("task_id", json!(r.task_id)),
                ("status", json!(r.status)),
                ("turns", json!(r.turns)),
                ("slow_model_calls", json!(r.slow_model_calls)),
                ("fast_substitutions", json!(r.fast_substitutions)),
                ("saved_tokens", json!(r.saved_tokens)),
                ("baseline_tokens", json!(r.baseline_tokens)),
                ("actual_tokens", json!(r.actual_tokens)),
                ("saving_ratio", json!(r.saving_ratio)),
                ("model", json!(r.model)),
                ("transcript_path", json!(r.transcript_path)),
                ("report_json", json!(r.report_json)),
                (
                    "create_time",
                    json!(if r.create_time.is_empty() {
                        now_string()
                    } else {
                        r.create_time.clone()
                    }),
                ),
            ],
        )
    }

    pub fn list_harness_runs(
        &self,
        task_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<HarnessRun>, StoreError> {
        let (sql, params) = match task_id {
            Some(tid) => (
                format!(
                    "SELECT {HARNESS_COLS} FROM biz_harness_run WHERE task_id = ? ORDER BY run_id DESC LIMIT ?"
                ),
                vec![json!(tid), json!(limit)],
            ),
            None => (
                format!("SELECT {HARNESS_COLS} FROM biz_harness_run ORDER BY run_id DESC LIMIT ?"),
                vec![json!(limit)],
            ),
        };
        let rows = self.query_json(&sql, &params)?;
        rows.into_iter()
            .map(|r| decode_model::<HarnessRun>(r, &["reportJson"]))
            .collect()
    }

    pub fn get_harness_run(&self, run_id: i64) -> Result<Option<HarnessRun>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {HARNESS_COLS} FROM biz_harness_run WHERE run_id = ?"),
            &[json!(run_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<HarnessRun>(r, &["reportJson"])?)),
            None => Ok(None),
        }
    }

    pub fn harness_aggregate(&self) -> Result<Value, StoreError> {
        let row = self.query_one(
            "SELECT COUNT(*) AS runs, COALESCE(SUM(slow_model_calls),0)::BIGINT AS slowCalls, COALESCE(SUM(fast_substitutions),0)::BIGINT AS fastSubs, COALESCE(SUM(saved_tokens),0)::BIGINT AS savedTokens, COALESCE(SUM(baseline_tokens),0)::BIGINT AS baselineTokens, COALESCE(SUM(actual_tokens),0)::BIGINT AS actualTokens FROM biz_harness_run",
            &[],
        )?;
        let mut v = row.unwrap_or_else(|| json!({}));
        let baseline = v
            .get("baselineTokens")
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
        let saved = v.get("savedTokens").and_then(|x| x.as_i64()).unwrap_or(0);
        let ratio = if baseline > 0 {
            (saved as f64 / baseline as f64 * 10000.0).round() / 10000.0
        } else {
            0.0
        };
        if let Some(obj) = v.as_object_mut() {
            obj.insert("savingRatio".into(), json!(ratio));
        }
        Ok(v)
    }

    // ==================== 报告 ====================
    pub fn create_report(&self, r: &ReportRecord) -> Result<i64, StoreError> {
        self.insert(
            "biz_report",
            &[
                ("task_id", json!(r.task_id)),
                ("title", json!(r.title)),
                ("content", json!(r.content)),
                (
                    "status",
                    json!(if r.status.is_empty() {
                        "draft".into()
                    } else {
                        r.status.clone()
                    }),
                ),
                ("finding_count", json!(r.finding_count)),
                ("risk_level", json!(r.risk_level)),
                ("create_by", json!(r.create_by)),
                (
                    "create_time",
                    json!(if r.create_time.is_empty() {
                        now_string()
                    } else {
                        r.create_time.clone()
                    }),
                ),
            ],
        )
    }

    pub fn list_reports(&self, task_id: Option<i64>) -> Result<Vec<ReportRecord>, StoreError> {
        let rows = match task_id {
            Some(tid) => self.query_json(
                &format!(
                    "SELECT {REPORT_COLS} FROM biz_report WHERE task_id = ? ORDER BY report_id DESC"
                ),
                &[json!(tid)],
            )?,
            None => self.query_json(
                &format!("SELECT {REPORT_COLS} FROM biz_report ORDER BY report_id DESC"),
                &[],
            )?,
        };
        rows.into_iter()
            .map(|r| decode_model::<ReportRecord>(r, &[]))
            .collect()
    }

    pub fn get_report(&self, report_id: i64) -> Result<Option<ReportRecord>, StoreError> {
        let row = self.query_one(
            &format!("SELECT {REPORT_COLS} FROM biz_report WHERE report_id = ?"),
            &[json!(report_id)],
        )?;
        match row {
            Some(r) => Ok(Some(decode_model::<ReportRecord>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn latest_report(&self, task_id: i64) -> Result<Option<ReportRecord>, StoreError> {
        let row = self.query_one(&format!("SELECT {REPORT_COLS} FROM biz_report WHERE task_id = ? ORDER BY report_id DESC LIMIT 1"), &[json!(task_id)])?;
        match row {
            Some(r) => Ok(Some(decode_model::<ReportRecord>(r, &[])?)),
            None => Ok(None),
        }
    }

    pub fn update_report_status(&self, report_id: i64, status: &str) -> Result<(), StoreError> {
        self.update(
            "biz_report",
            "report_id",
            report_id,
            &[("status", json!(status))],
        )?;
        Ok(())
    }

    pub fn delete_reports(&self, ids: &[i64]) -> Result<(), StoreError> {
        self.delete_ids("biz_report", "report_id", ids)?;
        Ok(())
    }

    // ==================== BabelTele 消息记录 ====================
    pub fn insert_babel_message(&self, m: &BabelMessageRecord) -> Result<i64, StoreError> {
        self.insert(
            "biz_babel_message",
            &[
                ("task_id", json!(m.task_id)),
                ("sender", json!(m.sender)),
                ("receiver", json!(m.receiver)),
                ("channel", json!(m.channel)),
                ("tier", json!(m.tier)),
                ("envelope", json!(m.envelope)),
                ("content", json!(m.content)),
                ("audit_passed", json!(m.audit_passed)),
                (
                    "create_time",
                    json!(if m.create_time.is_empty() {
                        now_string()
                    } else {
                        m.create_time.clone()
                    }),
                ),
            ],
        )
    }

    pub fn list_babel_messages(
        &self,
        task_id: Option<i64>,
        limit: i64,
    ) -> Result<Vec<BabelMessageRecord>, StoreError> {
        let (sql, params) = match task_id {
            Some(tid) => (
                format!(
                    "SELECT {BABEL_COLS} FROM biz_babel_message WHERE task_id = ? ORDER BY message_id DESC LIMIT ?"
                ),
                vec![json!(tid), json!(limit)],
            ),
            None => (
                format!(
                    "SELECT {BABEL_COLS} FROM biz_babel_message ORDER BY message_id DESC LIMIT ?"
                ),
                vec![json!(limit)],
            ),
        };
        let rows = self.query_json(&sql, &params)?;
        rows.into_iter()
            .map(|r| decode_model::<BabelMessageRecord>(r, &["envelope"]))
            .collect()
    }

    pub fn babel_aggregate(&self) -> Result<Value, StoreError> {
        let rows = self.query_json(
            "SELECT channel, COUNT(*) AS cnt FROM biz_babel_message GROUP BY channel",
            &[],
        )?;
        let mut agent = 0i64;
        let mut report = 0i64;
        let mut finding = 0i64;
        for r in rows {
            let cnt = r.get("cnt").and_then(|x| x.as_i64()).unwrap_or(0);
            match r.get("channel").and_then(|x| x.as_str()).unwrap_or("") {
                "agent" => agent = cnt,
                "report" => report = cnt,
                "finding_detail" => finding = cnt,
                _ => {}
            }
        }
        let tok_rows = self
            .query_json(
                "SELECT COALESCE(SUM(CAST(envelope::jsonb #>> '{params,message,metadata,source_tokens}' AS BIGINT)), 0)::BIGINT AS src, \
                 COALESCE(SUM(CAST(envelope::jsonb #>> '{params,message,metadata,encoded_tokens}' AS BIGINT)), 0)::BIGINT AS enc \
                 FROM biz_babel_message WHERE channel = 'agent'",
                &[],
            )
            .unwrap_or_default();
        let src = tok_rows
            .first()
            .and_then(|r| r.get("src"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let enc = tok_rows
            .first()
            .and_then(|r| r.get("enc"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let ratio = if src > 0 {
            ((1.0 - enc as f64 / src as f64) * 1000.0).round() / 1000.0
        } else {
            0.0
        };
        Ok(json!({
            "agentMessages": agent,
            "reportMessages": report,
            "findingMessages": finding,
            "total": agent + report + finding,
            "agentSourceTokens": src,
            "agentEncodedTokens": enc,
            "tokenSavingRatio": ratio,
        }))
    }

    // ==================== Token 用量 ====================
    pub fn insert_token_usage(&self, u: &TokenUsageRecord) -> Result<i64, StoreError> {
        self.insert(
            "biz_token_usage",
            &[
                ("task_id", json!(u.task_id)),
                ("agent", json!(u.agent)),
                ("model", json!(u.model)),
                ("prompt_tokens", json!(u.prompt_tokens)),
                ("completion_tokens", json!(u.completion_tokens)),
                ("total_tokens", json!(u.total_tokens)),
                ("saved_tokens", json!(u.saved_tokens)),
                (
                    "create_time",
                    json!(if u.create_time.is_empty() {
                        now_string()
                    } else {
                        u.create_time.clone()
                    }),
                ),
            ],
        )
    }

    pub fn list_token_usage(
        &self,
        task_id: Option<i64>,
    ) -> Result<Vec<TokenUsageRecord>, StoreError> {
        let rows = match task_id {
            Some(tid) => self.query_json(&format!("SELECT {USAGE_COLS} FROM biz_token_usage WHERE task_id = ? ORDER BY usage_id DESC"), &[json!(tid)])?,
            None => self.query_json(&format!("SELECT {USAGE_COLS} FROM biz_token_usage ORDER BY usage_id DESC LIMIT 500"), &[])?,
        };
        rows.into_iter()
            .map(|r| decode_model::<TokenUsageRecord>(r, &[]))
            .collect()
    }

    pub fn token_daily_stats(&self) -> Result<Vec<Value>, StoreError> {
        self.query_json(
            "SELECT substr(create_time,1,10) AS day, SUM(prompt_tokens)::BIGINT AS promptTokens, SUM(completion_tokens)::BIGINT AS completionTokens, SUM(total_tokens)::BIGINT AS totalTokens, SUM(saved_tokens)::BIGINT AS savedTokens, COUNT(*) AS calls FROM biz_token_usage GROUP BY substr(create_time,1,10) ORDER BY day DESC LIMIT 30",
            &[],
        )
    }

    pub fn token_summary(&self) -> Result<Value, StoreError> {
        self.query_one(
            "SELECT COALESCE(SUM(prompt_tokens),0)::BIGINT AS promptTokens, COALESCE(SUM(completion_tokens),0)::BIGINT AS completionTokens, COALESCE(SUM(total_tokens),0)::BIGINT AS totalTokens, COALESCE(SUM(saved_tokens),0)::BIGINT AS savedTokens, COUNT(*) AS calls FROM biz_token_usage",
            &[],
        )
        .map(|v| v.unwrap_or_else(|| json!({})))
    }

    // ==================== 仪表盘总览 ====================
    pub fn dashboard_overview(&self) -> Result<Value, StoreError> {
        let tasks = self.query_i64("SELECT COUNT(*) FROM biz_task", &[])?;
        let running = self.query_i64(
            "SELECT COUNT(*) FROM biz_task WHERE status = 'running'",
            &[],
        )?;
        let completed = self.query_i64(
            "SELECT COUNT(*) FROM biz_task WHERE status = 'completed'",
            &[],
        )?;
        let assets = self.query_i64(
            "SELECT COUNT(*) FROM biz_asset WHERE status = 'active'",
            &[],
        )?;
        let quarantined = self.query_i64(
            "SELECT COUNT(*) FROM biz_asset WHERE status = 'quarantined'",
            &[],
        )?;
        let stats = self.finding_stats(None)?;
        let reports = self.query_i64("SELECT COUNT(*) FROM biz_report", &[])?;
        let agents = self.query_i64("SELECT COUNT(*) FROM biz_agent", &[])?;
        let harness = self.harness_aggregate()?;
        let tokens = self.token_summary()?;
        let babel = self.babel_aggregate()?;
        Ok(json!({
            "tasks": { "total": tasks, "running": running, "completed": completed },
            "assets": { "active": assets, "quarantined": quarantined },
            "findings": stats,
            "reports": reports,
            "agents": agents,
            "harness": harness,
            "tokens": tokens,
            "babeltele": babel,
        }))
    }
}

fn mask_secret(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 8 {
        return "********".into();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{head}****{tail}")
}

#[allow(dead_code)]
fn _unused_helpers(v: &Value) -> (String, i64) {
    (sv(v, "k"), iv(v, "k"))
}
