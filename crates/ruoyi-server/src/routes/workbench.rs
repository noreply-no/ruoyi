//! P0 WebUI 工作台接口：任务聚合工作台、批量控制、任务级规则/资产/范围/目标/约束/意图/LLM、
//! 覆盖图、漏洞分组/深入验证/复测/资产树/导出、资产 DSL 搜索与统计、流量交换查看/清理/导出、
//! 可编辑系统设置与安全加固、MFA 恢复码。

use crate::auth::{CurrentUser, require};
use crate::engine::{budget_snapshot, record_activity, start_engine};
use crate::routes::tools::program_profile_of;
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_domain::{
    Asset, Goal, Intent, InterceptRule, ScopeEntry, check_asset, render_finding_detail_cn,
    validate_scope_entry,
};
use serde_json::{Value, json};
use std::collections::HashMap;

pub(crate) fn set_runtime_setting(
    state: &AppState,
    key: &str,
    value: &str,
    name: &str,
    user: &str,
) -> Result<(), ApiError> {
    let old_value = state.settings.lock().get(key).cloned().unwrap_or_default();
    let sensitive = crate::secret::is_sensitive_key(key);
    // 敏感键落库前加密（内存快照保持明文供业务使用）；审计记录脱敏
    let db_value = if sensitive {
        crate::secret::encrypt(&state.config, value)
    } else {
        value.to_string()
    };
    let exists = state
        .db
        .query_one(
            "SELECT config_id AS id FROM sys_config WHERE config_key = ?",
            &[json!(key)],
        )
        .map_err(db_err)?;
    if exists.is_some() {
        state
            .db
            .execute(
                "UPDATE sys_config SET config_value = ? WHERE config_key = ?",
                &[json!(db_value), json!(key)],
            )
            .map_err(db_err)?;
    } else {
        state
            .db
            .insert(
                "sys_config",
                &[
                    ("config_name", json!(name)),
                    ("config_key", json!(key)),
                    ("config_value", json!(db_value)),
                    ("config_type", json!("N")),
                    ("create_by", json!(user)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
    }
    state
        .settings
        .lock()
        .insert(key.to_string(), value.to_string());
    if old_value != value {
        let (ov, nv) = if sensitive {
            (
                crate::secret::mask_secret(&old_value),
                crate::secret::mask_secret(value),
            )
        } else {
            (
                crate::context::truncate_bytes(&old_value, 1000),
                crate::context::truncate_bytes(value, 1000),
            )
        };
        let _ = state.db.insert(
            "biz_config_audit",
            &[
                ("config_key", json!(key)),
                ("old_value", json!(ov)),
                ("new_value", json!(nv)),
                ("actor", json!(user)),
                ("create_time", json!(now_string())),
            ],
        );
    }
    Ok(())
}

fn ids_from_body(body: &Value) -> Vec<i64> {
    let arr = body
        .get("taskIds")
        .or_else(|| body.get("ids"))
        .or_else(|| body.get("task_ids"));
    match arr {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| {
                x.as_i64()
                    .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
            })
            .collect(),
        Some(Value::Number(n)) => n.as_i64().map(|v| vec![v]).unwrap_or_default(),
        Some(Value::String(s)) => s.split(',').filter_map(|x| x.trim().parse().ok()).collect(),
        _ => vec![],
    }
}

// ==================== 任务工作台聚合 ====================

pub async fn task_workbench(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    let extra = state
        .db
        .query_one("SELECT llm_profile_id AS llmProfileId, pinned, tags, max_rounds AS maxRounds, engine_rounds AS engineRounds, stop_reason AS stopReason, token_budget AS tokenBudget, usd_budget AS usdBudget, minute_budget AS minuteBudget, timeout_seconds AS timeoutSeconds, archived, archive_time AS archiveTime FROM biz_task WHERE task_id = ?", &[json!(task_id)])
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    let goals = state.db.list_goals(task_id).map_err(db_err)?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let evidences = state
        .db
        .list_evidences(Some(task_id), None)
        .map_err(db_err)?;
    let scopes = state.db.list_scopes(task_id).map_err(db_err)?;
    let violations = state
        .db
        .list_scope_violations(task_id, 50)
        .map_err(db_err)?;
    let quarantine = state
        .db
        .query_json("SELECT quarantine_id AS quarantineId, task_id AS taskId, asset, host, reason, create_time AS createTime FROM biz_asset_quarantine WHERE task_id = ? ORDER BY quarantine_id DESC LIMIT 100", &[json!(task_id)])
        .map_err(db_err)?;
    let rules = state.db.list_rules(Some(task_id)).map_err(db_err)?;
    let pending = state
        .db
        .query_json("SELECT pending_id AS pendingId, task_id AS taskId, kind, payload, payload_hash AS payloadHash, rule_id AS ruleId, rule_name AS ruleName, layer, action, state, requested_by AS requestedBy, create_time AS createTime FROM biz_intercept_pending WHERE task_id = ? AND state = 'pending' ORDER BY pending_id DESC", &[json!(task_id)])
        .map_err(db_err)?;
    let activities = state
        .db
        .query_json("SELECT activity_id AS activityId, seq, kind, actor, message, payload, create_time AS createTime FROM biz_activity WHERE task_id = ? ORDER BY seq DESC LIMIT 80", &[json!(task_id)])
        .map_err(db_err)?;
    let report_rows = state.db.list_reports(Some(task_id)).map_err(db_err)?;
    let reports: Vec<Value> = report_rows
        .into_iter()
        .map(|r| json!({ "reportId": r.report_id, "title": r.title, "riskLevel": r.risk_level, "findingCount": r.finding_count, "status": r.status, "createBy": r.create_by, "createTime": r.create_time }))
        .collect();
    let traffic_count = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_traffic WHERE task_id = ?",
            &[json!(task_id)],
        )
        .unwrap_or(0);
    let latest_run = state
        .db
        .list_harness_runs(Some(task_id), 1)
        .map_err(db_err)?
        .into_iter()
        .next()
        .map(|r| json!({ "runId": r.run_id, "status": r.status, "turns": r.turns, "slowModelCalls": r.slow_model_calls, "fastSubstitutions": r.fast_substitutions, "savedTokens": r.saved_tokens, "savingRatio": r.saving_ratio, "model": r.model, "createTime": r.create_time }));
    let artifacts = state
        .db
        .query_json("SELECT artifact_id AS artifactId, finding_id AS findingId, filename, content_type AS contentType, size, sha256, kind, create_by AS createBy, create_time AS createTime FROM biz_artifact WHERE task_id = ? ORDER BY artifact_id DESC LIMIT 100", &[json!(task_id)])
        .map_err(db_err)?;
    let credentials = state
        .db
        .query_json("SELECT credential_id AS credentialId, task_id AS taskId, name, role, username, login_url AS loginUrl, status, remark, create_time AS createTime FROM biz_credential WHERE task_id = ? ORDER BY credential_id DESC", &[json!(task_id)])
        .map_err(db_err)?;
    let constraints = state
        .db
        .query_json("SELECT constraint_id AS constraintId, task_id AS taskId, kind, content, enabled, create_time AS createTime FROM biz_constraint WHERE task_id = ? ORDER BY constraint_id", &[json!(task_id)])
        .map_err(db_err)?;
    let hints = state
        .db
        .query_json("SELECT hint_id AS hintId, task_id AS taskId, kind, content, actor, consumed, create_time AS createTime FROM biz_task_hint WHERE task_id = ? ORDER BY hint_id DESC LIMIT 50", &[json!(task_id)])
        .map_err(db_err)?;
    let program_profile = program_profile_of(&state, task_id);
    let egress_receipt = state
        .db
        .query_one("SELECT task_id AS taskId, role, capture, proxy_pool AS proxyPool, ua, receipt, create_time AS createTime FROM biz_task_egress WHERE task_id = ?", &[json!(task_id)])
        .map_err(db_err)?
        .map(|mut r| {
            if let Some(s) = r["receipt"].as_str() {
                if let Ok(v) = serde_json::from_str::<Value>(s) {
                    r["receipt"] = v;
                }
            }
            r
        });
    // 覆盖矩阵
    let mut covered_assets = 0usize;
    let mut matrix = Vec::new();
    for a in &assets {
        let covering: Vec<i64> = intents
            .iter()
            .filter(|i| i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id))
            .map(|i| i.intent_id)
            .collect();
        let done: Vec<i64> = intents
            .iter()
            .filter(|i| {
                (i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id)) && i.state == "done"
            })
            .map(|i| i.intent_id)
            .collect();
        let finding_count = findings.iter().filter(|f| f.asset_id == a.asset_id).count();
        let covered = !done.is_empty();
        if covered {
            covered_assets += 1;
        }
        matrix.push(json!({
            "assetId": a.asset_id, "host": a.host, "port": a.port, "protocol": a.protocol, "service": a.service,
            "status": a.status, "inScope": a.in_scope, "covered": covered,
            "intents": covering, "doneIntents": done, "findings": finding_count
        }));
    }
    let coverage = json!({
        "assetTotal": assets.len(),
        "coveredAssets": covered_assets,
        "coverageRatio": if assets.is_empty() { 0.0 } else { ((covered_assets as f64 / assets.len() as f64) * 1000.0).round() / 1000.0 },
        "matrix": matrix
    });
    let graph = crate::context::graph_json(&state, task_id);
    let engine = crate::engine::engine_status(&state, task_id).unwrap_or_else(|_| json!({}));
    let budget = budget_snapshot(&state, task_id, 0);
    let conversation = state
        .db
        .query_one("SELECT conversation_id AS conversationId, title, pinned, agent_key AS agentKey, update_time AS updateTime FROM biz_conversation WHERE task_id = ? ORDER BY pinned DESC, conversation_id DESC LIMIT 1", &[json!(task_id)])
        .map_err(db_err)?;
    let bound_pid = extra["llmProfileId"].as_i64().unwrap_or(0);
    let (_cpid, chain_ids, chain_active) = task_llm_chain(&state, task_id);
    let llm = task_llm_value(&state, task_id, bound_pid, &chain_ids, chain_active);
    // 关联任务（只读继承）：直接来源任务 + 其确认发现（对齐 findings-tab inherited 分组）
    let source_tasks = crate::context::list_source_tasks(&state, task_id);
    let source_task_ids: Vec<i64> = source_tasks
        .iter()
        .filter_map(|s| s["taskId"].as_i64())
        .collect();
    let mut inherited_findings: Vec<Value> = Vec::new();
    for sid in &source_task_ids {
        let rows = state
            .db
            .query_json(
                "SELECT finding_id AS findingId, task_id AS taskId, asset_id AS assetId, title, severity, status, evidence_level AS evidenceLevel, cvss, cwe, summary, create_time AS createTime FROM biz_finding WHERE task_id = ? ORDER BY finding_id DESC LIMIT 200",
                &[json!(sid)],
            )
            .unwrap_or_default();
        for mut row in rows {
            row["sourceTaskId"] = json!(sid);
            row["inherited"] = json!(true);
            inherited_findings.push(row);
        }
    }
    let mut task_json = serde_json::to_value(&task).unwrap_or(json!({}));
    if let Some(obj) = task_json.as_object_mut() {
        obj.insert("llmProfileId".into(), extra["llmProfileId"].clone());
        obj.insert("pinned".into(), extra["pinned"].clone());
        obj.insert("tags".into(), extra["tags"].clone());
        obj.insert("maxRounds".into(), extra["maxRounds"].clone());
        obj.insert("engineRounds".into(), extra["engineRounds"].clone());
        obj.insert("stopReason".into(), extra["stopReason"].clone());
        obj.insert("archived".into(), extra["archived"].clone());
        obj.insert("timeoutSeconds".into(), extra["timeoutSeconds"].clone());
    }
    json_ok(RuoYi::ok_data(json!({
        "task": task_json,
        "sourceTasks": source_tasks,
        "sourceTaskIds": source_task_ids,
        "inheritedFindings": inherited_findings,
        "goals": goals,
        "intents": intents,
        "assets": assets,
        "findings": findings,
        "evidences": evidences,
        "scopes": scopes,
        "scopeViolations": violations,
        "quarantine": quarantine,
        "interceptRules": rules,
        "pendingApprovals": pending,
        "activities": activities,
        "reports": reports,
        "trafficCount": traffic_count,
        "latestRun": latest_run,
        "artifacts": artifacts,
        "credentials": credentials,
        "constraints": constraints,
        "hints": hints,
        "programProfile": program_profile,
        "egressReceipt": egress_receipt,
        "coverage": coverage,
        "graph": graph,
        "engine": engine,
        "budget": budget,
        "conversation": conversation,
        "llm": llm
    })))
}

// ==================== 任务批量控制 ====================

pub async fn task_batch_control(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let action = body_str(&body, "action").to_lowercase();
    if !matches!(
        action.as_str(),
        "start" | "autopilot" | "pause" | "resume" | "stop" | "archive" | "restore" | "delete"
    ) {
        return Err(ApiError::bad_request(
            "action 仅支持 start/autopilot/pause/resume/stop/archive/restore/delete",
        ));
    }
    let perm = match action.as_str() {
        "start" | "autopilot" | "delete" | "archive" | "restore" => "business:task:run",
        _ => "business:task:edit",
    };
    require(&user, perm)?;
    let ids = ids_from_body(&body);
    if ids.is_empty() {
        return Err(ApiError::bad_request("taskIds 不能为空"));
    }
    let mut results = Vec::new();
    for id in ids {
        let res: Result<String, String> = match action.as_str() {
            "start" | "autopilot" => match start_engine(
                state.clone(),
                id,
                user.user_name.clone(),
                action == "autopilot",
            )
            .await
            {
                Ok(_) => Ok(if action == "autopilot" {
                    "已启动 autopilot".into()
                } else {
                    "已启动引擎".into()
                }),
                Err(e) => Err(e.msg),
            },
            "pause" => {
                if state.engine.set_pause(id, true) {
                    let _ = state.db.set_task_status(id, "paused", None);
                    record_activity(
                        &state,
                        id,
                        "engine_pause",
                        &user.user_name,
                        "批量暂停：引擎已暂停",
                        json!({}),
                    );
                    Ok("已暂停".into())
                } else {
                    Err("引擎未在运行".into())
                }
            }
            "resume" => {
                if state.engine.set_pause(id, false) {
                    let _ = state.db.set_task_status(id, "running", None);
                    record_activity(
                        &state,
                        id,
                        "engine_resume",
                        &user.user_name,
                        "批量恢复：引擎已恢复",
                        json!({}),
                    );
                    Ok("已恢复".into())
                } else {
                    Err("引擎未在运行".into())
                }
            }
            "stop" => {
                if state.engine.stop(id) {
                    record_activity(
                        &state,
                        id,
                        "engine_stop_request",
                        &user.user_name,
                        "批量停止：已发送停止信号",
                        json!({}),
                    );
                    Ok("停止信号已发送".into())
                } else {
                    let _ = state.db.set_task_status(id, "stopped", None);
                    Ok("任务未运行，已标记为停止".into())
                }
            }
            "archive" => {
                if state.engine.get(id).is_some() {
                    Err("任务运行中，请先停止".into())
                } else {
                    state
                        .db
                        .execute(
                            "UPDATE biz_task SET archived = 1, archive_time = ? WHERE task_id = ?",
                            &[json!(now_string()), json!(id)],
                        )
                        .map_err(db_err)
                        .map(|_| "已归档".to_string())
                        .map_err(|e| e.msg)
                }
            }
            "restore" => state
                .db
                .execute(
                    "UPDATE biz_task SET archived = 0, archive_time = '' WHERE task_id = ?",
                    &[json!(id)],
                )
                .map_err(db_err)
                .map(|_| "已恢复".to_string())
                .map_err(|e| e.msg),
            "delete" => {
                if state.engine.get(id).is_some() {
                    state.engine.stop(id);
                    Err("任务运行中，已发送停止信号；请稍后再删除".into())
                } else {
                    state
                        .db
                        .delete_tasks(&[id])
                        .map_err(db_err)
                        .map(|_| "已删除".to_string())
                        .map_err(|e| e.msg)
                }
            }
            _ => Err("不支持的操作".into()),
        };
        results.push(
            json!({ "taskId": id, "ok": res.is_ok(), "msg": res.clone().unwrap_or_else(|e| e) }),
        );
    }
    json_ok(RuoYi::ok_msg_data(
        &format!("批量操作 {action} 完成"),
        json!({ "action": action, "results": results }),
    ))
}

// ==================== 任务级拦截规则 ====================

pub async fn task_rules_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:intercept:list")?;
    let rules = state.db.list_rules(Some(task_id)).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        rules
            .into_iter()
            .map(|r| serde_json::to_value(r).unwrap_or(json!({})))
            .collect(),
    )))
}

pub async fn task_rule_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:intercept:edit")?;
    let name = body_str(&body, "ruleName");
    let pattern = body_str(&body, "pattern");
    if name.is_empty() || pattern.is_empty() {
        return Err(ApiError::bad_request("ruleName 与 pattern 不能为空"));
    }
    let kind = {
        let k = body_str(&body, "ruleKind");
        if k.is_empty() { "command".into() } else { k }
    };
    if !matches!(kind.as_str(), "command" | "http" | "asset" | "scope") {
        return Err(ApiError::bad_request(
            "ruleKind 仅支持 command/http/asset/scope",
        ));
    }
    let action = {
        let a = body_str(&body, "action");
        if a.is_empty() { "ask".into() } else { a }
    };
    if !matches!(action.as_str(), "allow" | "log" | "ask" | "block") {
        return Err(ApiError::bad_request("action 仅支持 allow/log/ask/block"));
    }
    let id = state
        .db
        .create_rule(&InterceptRule {
            task_id: Some(task_id),
            rule_name: name,
            rule_kind: kind,
            pattern,
            action,
            enabled: body
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            builtin: false,
            remark: body_str(&body, "remark"),
            create_time: now_string(),
            update_time: now_string(),
            ..Default::default()
        })
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "任务级规则已新增",
        json!({ "ruleId": id }),
    ))
}

pub async fn task_rule_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, rule_id)): Path<(i64, i64)>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:intercept:edit")?;
    let Some(mut r) = state.db.get_rule(rule_id).map_err(db_err)? else {
        return Err(ApiError::not_found("规则不存在"));
    };
    if r.task_id != Some(task_id) {
        return Err(ApiError::bad_request(
            "仅能修改本任务的任务级规则（内置/全局规则请到拦截规则页）",
        ));
    }
    if let Some(v) = body.get("ruleName").and_then(|x| x.as_str()) {
        r.rule_name = v.to_string();
    }
    if let Some(v) = body.get("ruleKind").and_then(|x| x.as_str()) {
        r.rule_kind = v.to_string();
    }
    if let Some(v) = body.get("pattern").and_then(|x| x.as_str()) {
        r.pattern = v.to_string();
    }
    if let Some(v) = body.get("action").and_then(|x| x.as_str()) {
        r.action = v.to_string();
    }
    if let Some(v) = body.get("enabled").and_then(|x| x.as_bool()) {
        r.enabled = v;
    }
    if let Some(v) = body.get("remark").and_then(|x| x.as_str()) {
        r.remark = v.to_string();
    }
    state.db.update_rule(&r).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn task_rule_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, rule_id)): Path<(i64, i64)>,
) -> ApiResp {
    require(&user, "business:intercept:edit")?;
    let Some(r) = state.db.get_rule(rule_id).map_err(db_err)? else {
        return Err(ApiError::not_found("规则不存在"));
    };
    if r.builtin {
        return Err(ApiError::warn("内置规则不可删除，可停用"));
    }
    if r.task_id != Some(task_id) {
        return Err(ApiError::bad_request("仅能删除本任务的任务级规则"));
    }
    state.db.delete_rules(&[rule_id]).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn task_rule_toggle(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, rule_id)): Path<(i64, i64)>,
) -> ApiResp {
    require(&user, "business:intercept:edit")?;
    let Some(r) = state.db.get_rule(rule_id).map_err(db_err)? else {
        return Err(ApiError::not_found("规则不存在"));
    };
    if r.task_id.is_some() && r.task_id != Some(task_id) {
        return Err(ApiError::bad_request("规则不属于该任务"));
    }
    let next = !r.enabled;
    state.db.toggle_rule(rule_id, next).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        if next { "已启用" } else { "已停用" },
        json!({ "ruleId": rule_id, "enabled": next }),
    ))
}

// ==================== 任务级资产 ====================

pub async fn task_assets_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:asset:list")?;
    let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        assets
            .into_iter()
            .map(|a| serde_json::to_value(a).unwrap_or(json!({})))
            .collect(),
    )))
}

pub async fn task_asset_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:asset:add")?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let host = body_str(&body, "host").trim().to_lowercase();
    if host.is_empty() {
        return Err(ApiError::bad_request("host 不能为空"));
    }
    let rules = state.db.list_rules(Some(task_id)).map_err(db_err)?;
    let d = check_asset(&rules, Some(task_id), &host);
    if d.matched && matches!(d.action.as_str(), "block" | "ask") {
        return Err(ApiError::warn(format!(
            "资产被拦截：{}（{}）",
            d.reason, d.rule_name
        )));
    }
    if let Some(hit) = crate::asset_guard::host_blocked(&state.db, &host, "") {
        return Err(ApiError::warn(format!(
            "资产被拦截：{}",
            crate::asset_guard::blocked_reason(&hit)
        )));
    }
    let port = body_i64(&body, "port");
    let exists = state
        .db
        .query_one(
            "SELECT asset_id AS id FROM biz_asset WHERE task_id = ? AND host = ? AND port = ?",
            &[json!(task_id), json!(host), json!(port)],
        )
        .map_err(db_err)?;
    if let Some(r) = exists {
        return json_ok(RuoYi::ok_msg_data(
            "资产已存在",
            json!({ "assetId": r["id"], "exists": true }),
        ));
    }
    let id = state
        .db
        .create_asset(&Asset {
            task_id,
            host: host.clone(),
            ip: {
                let ip = body_str(&body, "ip");
                if ip.is_empty() { host.clone() } else { ip }
            },
            port,
            protocol: {
                let p = body_str(&body, "protocol");
                if p.is_empty() { "http".into() } else { p }
            },
            service: body_str(&body, "service"),
            fingerprint: body_str(&body, "fingerprint"),
            source: {
                let s = body_str(&body, "source");
                if s.is_empty() { "manual".into() } else { s }
            },
            status: "active".into(),
            in_scope: body
                .get("inScope")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            create_time: now_string(),
            update_time: now_string(),
            ..Default::default()
        })
        .map_err(db_err)?;
    let _ = state.db.refresh_task_counts(task_id);
    let node = crate::context::upsert_graph_node(
        &state,
        task_id,
        "asset",
        &format!("asset-{id}"),
        &host,
        json!({ "assetId": id, "port": port }),
        id,
    );
    if let Ok(Some(goal)) = state.db.query_one(
        "SELECT node_id AS id FROM biz_graph_node WHERE task_id = ? AND kind = 'goal' LIMIT 1",
        &[json!(task_id)],
    ) {
        crate::context::add_graph_edge(
            &state,
            task_id,
            goal["id"].as_i64().unwrap_or(0),
            node,
            "covers",
        );
    }
    record_activity(
        &state,
        task_id,
        "asset_added",
        &user.user_name,
        &format!("新增资产 {host}:{port}"),
        json!({ "assetId": id }),
    );
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "assetId": id })))
}

pub async fn task_asset_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, asset_id)): Path<(i64, i64)>,
) -> ApiResp {
    require(&user, "business:asset:remove")?;
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_asset WHERE asset_id = ? AND task_id = ?",
            &[json!(asset_id), json!(task_id)],
        )
        .unwrap_or(0);
    if exists == 0 {
        return Err(ApiError::not_found("资产不存在"));
    }
    state.db.delete_assets(&[asset_id]).map_err(db_err)?;
    let _ = state.db.refresh_task_counts(task_id);
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn task_asset_refs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let rows: Vec<Value> = assets
        .iter()
        .map(|a| {
            let fs: Vec<Value> = findings.iter().filter(|f| f.asset_id == a.asset_id).map(|f| json!({ "findingId": f.finding_id, "title": f.title, "severity": f.severity })).collect();
            let its: Vec<i64> = intents.iter().filter(|i| i.asset_ids.contains(&a.asset_id)).map(|i| i.intent_id).collect();
            json!({ "assetId": a.asset_id, "host": a.host, "port": a.port, "findings": fs, "intents": its })
        })
        .collect();
    json_ok(RuoYi::ok_data(json!({ "taskId": task_id, "refs": rows })))
}

// ==================== 任务级范围 / 隔离区 / 越界 ====================

pub async fn task_scope_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:scope:list")?;
    let scopes = state.db.list_scopes(task_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        scopes
            .into_iter()
            .map(|s| serde_json::to_value(s).unwrap_or(json!({})))
            .collect(),
    )))
}

pub async fn task_scope_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:scope:add")?;
    let target = body_str(&body, "target");
    let scope_type = {
        let t = body_str(&body, "scopeType");
        if t.is_empty() { "domain".into() } else { t }
    };
    let normalized = validate_scope_entry(&target, &scope_type).map_err(ApiError::bad_request)?;
    let source = {
        let s = body_str(&body, "source");
        if s.is_empty() { "manual".into() } else { s }
    };
    let state_str = {
        let s = body_str(&body, "state");
        if !s.is_empty() {
            s
        } else if source == "agent" {
            "pending".into()
        } else {
            "approved".into()
        }
    };
    let id = state
        .db
        .create_scope(&ScopeEntry {
            task_id,
            target: normalized.clone(),
            scope_type,
            state: state_str.clone(),
            source,
            remark: body_str(&body, "remark"),
            create_by: user.user_name.clone(),
            create_time: now_string(),
            update_time: now_string(),
            ..Default::default()
        })
        .map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "scope_added",
        &user.user_name,
        &format!("新增范围 {normalized}（{state_str}）"),
        json!({ "scopeId": id }),
    );
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "scopeId": id, "state": state_str }),
    ))
}

pub async fn task_scope_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, scope_id)): Path<(i64, i64)>,
) -> ApiResp {
    require(&user, "business:scope:remove")?;
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_scope WHERE scope_id = ? AND task_id = ?",
            &[json!(scope_id), json!(task_id)],
        )
        .unwrap_or(0);
    if exists == 0 {
        return Err(ApiError::not_found("范围条目不存在"));
    }
    state.db.delete_scopes(&[scope_id]).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn task_scope_decide(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, scope_id, decision)): Path<(i64, i64, String)>,
    _body: Option<Json<Value>>,
) -> ApiResp {
    require(&user, "business:scope:approve")?;
    let Some(s) = state.db.get_scope(scope_id).map_err(db_err)? else {
        return Err(ApiError::not_found("范围条目不存在"));
    };
    if s.task_id != task_id {
        return Err(ApiError::bad_request("范围条目不属于该任务"));
    }
    let new_state = match decision.as_str() {
        "approve" => "approved",
        "reject" => "rejected",
        _ => return Err(ApiError::bad_request("decision 仅支持 approve/reject")),
    };
    state
        .db
        .set_scope_state(scope_id, new_state)
        .map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "scope_decided",
        &user.user_name,
        &format!(
            "范围 {} 已{}",
            s.target,
            if new_state == "approved" {
                "批准"
            } else {
                "拒绝"
            }
        ),
        json!({ "scopeId": scope_id }),
    );
    json_ok(RuoYi::ok_msg(if new_state == "approved" {
        "审批通过"
    } else {
        "已拒绝"
    }))
}

pub async fn task_quarantine_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT quarantine_id AS quarantineId, task_id AS taskId, asset, host, reason, create_time AS createTime FROM biz_asset_quarantine WHERE task_id = ? ORDER BY quarantine_id DESC LIMIT 200", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn task_quarantine_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, quarantine_id)): Path<(i64, i64)>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_where(
            "biz_asset_quarantine",
            "quarantine_id = ? AND task_id = ?",
            &[json!(quarantine_id), json!(task_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("已移出隔离区"))
}

pub async fn task_scope_violations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:scope:list")?;
    let rows = state
        .db
        .list_scope_violations(task_id, 200)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        rows.into_iter()
            .map(|v| serde_json::to_value(v).unwrap_or(json!({})))
            .collect(),
    )))
}

// ==================== 任务级目标 / 约束 ====================

pub async fn task_goals_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let goals = state.db.list_goals(task_id).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        goals
            .into_iter()
            .map(|g| serde_json::to_value(g).unwrap_or(json!({})))
            .collect(),
    )))
}

pub async fn task_goal_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let title = body_str(&body, "title");
    if title.is_empty() {
        return Err(ApiError::bad_request("title 不能为空"));
    }
    let id = state
        .db
        .create_goal(&Goal {
            task_id,
            title: title.clone(),
            acceptance: body_str(&body, "acceptance"),
            status: "pending".into(),
            sort: body_i64(&body, "sort"),
            create_time: now_string(),
            update_time: now_string(),
            ..Default::default()
        })
        .map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "goal_added",
        &user.user_name,
        &format!("新增验收目标：{title}"),
        json!({ "goalId": id }),
    );
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "goalId": id })))
}

pub async fn task_goal_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, goal_id)): Path<(i64, i64)>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(mut g) = state.db.get_goal(goal_id).map_err(db_err)? else {
        return Err(ApiError::not_found("目标不存在"));
    };
    if g.task_id != task_id {
        return Err(ApiError::bad_request("目标不属于该任务"));
    }
    if let Some(v) = body.get("title").and_then(|x| x.as_str()) {
        g.title = v.to_string();
    }
    if let Some(v) = body.get("acceptance").and_then(|x| x.as_str()) {
        g.acceptance = v.to_string();
    }
    if let Some(v) = body.get("status").and_then(|x| x.as_str()) {
        g.status = v.to_string();
    }
    if let Some(v) = body.get("sort").and_then(|x| x.as_i64()) {
        g.sort = v;
    }
    g.update_time = now_string();
    state.db.update_goal(&g).map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "goal_updated",
        &user.user_name,
        &format!("修改目标 #{}：{}", goal_id, g.title),
        json!({ "goalId": goal_id }),
    );
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn task_goal_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, goal_id)): Path<(i64, i64)>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(g) = state.db.get_goal(goal_id).map_err(db_err)? else {
        return Err(ApiError::not_found("目标不存在"));
    };
    if g.task_id != task_id {
        return Err(ApiError::bad_request("目标不属于该任务"));
    }
    state.db.delete_goals(&[goal_id]).map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "goal_deleted",
        &user.user_name,
        &format!("删除目标 #{}：{}", goal_id, g.title),
        json!({ "goalId": goal_id }),
    );
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn task_constraints_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT constraint_id AS constraintId, task_id AS taskId, kind, content, enabled, create_time AS createTime FROM biz_constraint WHERE task_id = ? ORDER BY constraint_id", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn task_constraint_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let content = body_str(&body, "content");
    if content.is_empty() {
        return Err(ApiError::bad_request("content 不能为空"));
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() { "note".into() } else { k }
    };
    let id = state
        .db
        .insert(
            "biz_constraint",
            &[
                ("task_id", json!(task_id)),
                ("kind", json!(kind)),
                ("content", json!(content)),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "constraintId": id }),
    ))
}

pub async fn task_constraint_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, constraint_id)): Path<(i64, i64)>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_constraint WHERE constraint_id = ? AND task_id = ?",
            &[json!(constraint_id), json!(task_id)],
        )
        .unwrap_or(0);
    if exists == 0 {
        return Err(ApiError::not_found("约束不存在"));
    }
    state
        .db
        .update(
            "biz_constraint",
            "constraint_id",
            constraint_id,
            &[
                ("kind", json!(body_str(&body, "kind"))),
                ("content", json!(body_str(&body, "content"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn task_constraint_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, constraint_id)): Path<(i64, i64)>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_where(
            "biz_constraint",
            "constraint_id = ? AND task_id = ?",
            &[json!(constraint_id), json!(task_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 任务级 LLM 绑定 ====================

/// 解析任务 LLM 配置链（biz_task.llm_profile_ids JSON 数组 + active_llm_profile_id）。
/// 返回 (绑定通道, 有序配置链, 当前生效通道)；兼容旧的单值 llm_profile_id。
pub(crate) fn task_llm_chain(state: &AppState, task_id: i64) -> (i64, Vec<i64>, i64) {
    let row = state
        .db
        .query_one(
            "SELECT llm_profile_id AS pid, llm_profile_ids AS ids, active_llm_profile_id AS active FROM biz_task WHERE task_id = ?",
            &[json!(task_id)],
        )
        .ok()
        .flatten();
    let Some(row) = row else {
        return (0, Vec::new(), 0);
    };
    let pid = row["pid"].as_i64().unwrap_or(0);
    let raw = row["ids"].as_str().unwrap_or("");
    let mut chain: Vec<i64> = serde_json::from_str::<Vec<i64>>(raw).unwrap_or_default();
    if chain.is_empty() && pid > 0 {
        chain.push(pid);
    }
    let mut active = row["active"].as_i64().unwrap_or(0);
    if !chain.contains(&active) {
        active = chain.first().copied().unwrap_or(0);
    }
    (pid, chain, active)
}

fn task_llm_value(
    state: &AppState,
    task_id: i64,
    bound_id: i64,
    chain_ids: &[i64],
    active_id: i64,
) -> Value {
    let profiles = state
        .db
        .query_json("SELECT profile_id AS profileId, profile_name AS profileName, model, role, base_url AS baseUrl, priority, status FROM biz_llm_profile ORDER BY priority DESC, is_default DESC, profile_id", &[])
        .unwrap_or_default();
    let safe: Vec<Value> = profiles
        .into_iter()
        .map(|p| {
            let mock = p["baseUrl"].as_str().map(|s| s.trim().is_empty()).unwrap_or(true);
            json!({ "profileId": p["profileId"], "profileName": p["profileName"], "model": p["model"], "role": p["role"], "mock": mock, "priority": p["priority"], "status": p["status"] })
        })
        .collect();
    let effective_active = if active_id > 0 { active_id } else { bound_id };
    let bound = if effective_active > 0 {
        safe.iter()
            .find(|p| p["profileId"].as_i64() == Some(effective_active))
            .cloned()
    } else {
        None
    };
    // 配置链解析结果（保持顺序；已删除的通道标记 missing，由前端提示）
    let chain: Vec<Value> = chain_ids
        .iter()
        .map(|id| {
            safe.iter()
                .find(|p| p["profileId"].as_i64() == Some(*id))
                .cloned()
                .unwrap_or_else(|| {
                    json!({ "profileId": id, "profileName": format!("配置 #{id}"), "model": "", "role": "", "mock": true, "status": "deleted", "missing": true })
                })
        })
        .collect();
    let by_role = |role: &str| -> Option<Value> {
        safe.iter()
            .find(|p| p["role"].as_str() == Some(role) && p["status"] == "0")
            .cloned()
            .or_else(|| safe.iter().find(|p| p["status"] == "0").cloned())
    };
    json!({
        "taskId": task_id,
        "boundProfileId": effective_active,
        "bound": bound,
        "profileIds": chain_ids,
        "activeProfileId": effective_active,
        "chain": chain,
        "resolution": {
            "planner": bound.clone().or_else(|| by_role("planner")),
            "worker": bound.clone().or_else(|| by_role("worker")),
            "mainagent": bound.clone().or_else(|| by_role("mainagent")),
            "judge": bound.clone().or_else(|| by_role("judge")),
            "note": if bound.is_some() { "任务级 LLM 配置链优先；当前生效通道不可用时按链顺序故障转移" } else { "未绑定任务级通道：按角色路由（role=planner/worker/mainagent/judge）后回退通用通道" }
        },
        "profiles": safe
    })
}

pub async fn task_llm_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let (pid, chain, active) = task_llm_chain(&state, task_id);
    json_ok(RuoYi::ok_data(task_llm_value(
        &state, task_id, pid, &chain, active,
    )))
}

pub async fn task_llm_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    // 支持 profileIds（有序配置链）+ activeProfileId，兼容旧的单值 profileId
    let mut raw_ids: Vec<i64> = Vec::new();
    if let Some(arr) = body.get("profileIds").and_then(|v| v.as_array()) {
        for v in arr {
            let id = v
                .as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                .unwrap_or(0);
            if id > 0 && !raw_ids.contains(&id) {
                raw_ids.push(id);
            }
        }
    } else if body.get("profileIds").is_some() {
        // 显式传入空数组 = 清空配置链
    } else if let Some(pid) = body.get("profileId").and_then(|v| v.as_i64()) {
        if pid > 0 {
            raw_ids.push(pid);
        }
    } else if body.get("profileId").is_none() {
        return Err(ApiError::bad_request(
            "请提供 profileIds（配置链数组）或 profileId",
        ));
    }
    for id in &raw_ids {
        let exists = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_llm_profile WHERE profile_id = ?",
                &[json!(id)],
            )
            .unwrap_or(0);
        if exists == 0 {
            return Err(ApiError::not_found(format!("LLM 通道 #{id} 不存在")));
        }
    }
    let mut active = body
        .get("activeProfileId")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if !raw_ids.contains(&active) {
        active = raw_ids.first().copied().unwrap_or(0);
    }
    let chain_json = if raw_ids.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&raw_ids).unwrap_or_default()
    };
    state
        .db
        .execute(
            "UPDATE biz_task SET llm_profile_id = ?::bigint, llm_profile_ids = ?::text, active_llm_profile_id = ?::bigint WHERE task_id = ?",
            &[json!(active), json!(chain_json), json!(active), json!(task_id)],
        )
        .map_err(db_err)?;
    let summary = if raw_ids.is_empty() {
        "解除任务级 LLM 配置链（按角色/通道池路由）".to_string()
    } else {
        format!(
            "任务级 LLM 配置链更新为 {} 项（当前生效 #{}）",
            raw_ids.len(),
            active
        )
    };
    record_activity(
        &state,
        task_id,
        "llm_binding",
        &user.user_name,
        &summary,
        json!({ "profileIds": raw_ids, "activeProfileId": active }),
    );
    json_ok(RuoYi::ok_msg_data(
        "任务级 LLM 配置链已保存",
        task_llm_value(&state, task_id, active, &raw_ids, active),
    ))
}

// ==================== 任务级意图控制 / 消息 ====================

pub async fn task_intents_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        intents
            .into_iter()
            .map(|i| serde_json::to_value(i).unwrap_or(json!({})))
            .collect(),
    )))
}

pub async fn task_intent_control(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, intent_id)): Path<(i64, i64)>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let action = body_str(&body, "action").to_lowercase();
    let Some(mut it) = state.db.get_intent(intent_id).map_err(db_err)? else {
        return Err(ApiError::not_found("意图不存在"));
    };
    if it.task_id != task_id {
        return Err(ApiError::bad_request("意图不属于该任务"));
    }
    match action.as_str() {
        "cancel" | "stop" => {
            if it.state == "done" {
                return Err(ApiError::warn("意图已完成，无法取消"));
            }
            it.state = "stopped".into();
            it.stop_reason = format!("operator cancelled by {}", user.user_name);
            state.db.update_intent(&it).map_err(db_err)?;
            record_activity(
                &state,
                task_id,
                "intent_cancelled",
                &user.user_name,
                &format!("取消意图 #{}：{}", intent_id, it.summary),
                json!({ "intentId": intent_id }),
            );
            json_ok(RuoYi::ok_msg("意图已取消"))
        }
        "rerun" => {
            it.state = "open".into();
            it.stop_reason.clear();
            it.worker.clear();
            state.db.update_intent(&it).map_err(db_err)?;
            record_activity(
                &state,
                task_id,
                "intent_rerun",
                &user.user_name,
                &format!("重跑意图 #{}：{}", intent_id, it.summary),
                json!({ "intentId": intent_id }),
            );
            json_ok(RuoYi::ok_msg("意图已重置为待执行"))
        }
        "pause" => {
            it.state = "pending".into();
            state.db.update_intent(&it).map_err(db_err)?;
            json_ok(RuoYi::ok_msg("意图已挂起（pending）"))
        }
        _ => Err(ApiError::bad_request(
            "action 仅支持 cancel/stop/rerun/pause",
        )),
    }
}

pub async fn task_intent_message(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, intent_id)): Path<(i64, i64)>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let content = body_str(&body, "content");
    if content.trim().is_empty() {
        return Err(ApiError::bad_request("content 不能为空"));
    }
    let Some(it) = state.db.get_intent(intent_id).map_err(db_err)? else {
        return Err(ApiError::not_found("意图不存在"));
    };
    if it.task_id != task_id {
        return Err(ApiError::bad_request("意图不属于该任务"));
    }
    let id = state
        .db
        .insert(
            "biz_task_hint",
            &[
                ("task_id", json!(task_id)),
                ("kind", json!("intent")),
                ("content", json!(format!("意图#{}：{}", intent_id, content))),
                ("actor", json!(user.user_name)),
                ("consumed", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    record_activity(
        &state,
        task_id,
        "intent_message",
        &user.user_name,
        &format!(
            "向意图 #{} 发送指令：{}",
            intent_id,
            crate::context::truncate_bytes(&content, 80)
        ),
        json!({ "intentId": intent_id, "hintId": id }),
    );
    json_ok(RuoYi::ok_msg_data(
        "指令已发送（下一轮规划/执行前注入）",
        json!({ "hintId": id }),
    ))
}

pub async fn task_intent_messages(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((task_id, _intent_id)): Path<(i64, i64)>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT hint_id AS hintId, kind, content, actor, consumed, create_time AS createTime FROM biz_task_hint WHERE task_id = ? AND kind = 'intent' ORDER BY hint_id DESC LIMIT 100", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn task_intents_rerun_blocked(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let mut n = 0;
    for mut it in intents {
        if matches!(it.state.as_str(), "blocked" | "exhausted" | "stopped") {
            it.state = "open".into();
            it.stop_reason.clear();
            state.db.update_intent(&it).map_err(db_err)?;
            n += 1;
        }
    }
    record_activity(
        &state,
        task_id,
        "intents_rerun",
        &user.user_name,
        &format!("重跑 {n} 条未完成意图"),
        json!({ "count": n }),
    );
    json_ok(RuoYi::ok_msg_data(
        &format!("已重置 {n} 条意图为待执行"),
        json!({ "rerun": n }),
    ))
}

// ==================== 覆盖图 ====================

pub async fn task_coverage_graph(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for a in &assets {
        let fs: Vec<&ruoyi_domain::Finding> = findings
            .iter()
            .filter(|f| f.asset_id == a.asset_id)
            .collect();
        let done: Vec<i64> = intents
            .iter()
            .filter(|i| {
                (i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id)) && i.state == "done"
            })
            .map(|i| i.intent_id)
            .collect();
        let state_str = if !fs.is_empty() {
            "finding"
        } else if !done.is_empty() {
            "done"
        } else if intents.iter().any(|i| {
            (i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id))
                && matches!(i.state.as_str(), "claimed" | "open")
        }) {
            "running"
        } else {
            "untested"
        };
        nodes.push(json!({
            "id": format!("asset-{}", a.asset_id),
            "kind": "asset",
            "label": format!("{}:{}", a.host, a.port),
            "assetId": a.asset_id,
            "host": a.host,
            "port": a.port,
            "protocol": a.protocol,
            "service": a.service,
            "coverage": state_str,
            "findings": fs.len(),
            "doneIntents": done.len()
        }));
        for f in &fs {
            let fid = format!("finding-{}", f.finding_id);
            nodes.push(json!({ "id": fid, "kind": "finding", "label": f.title, "severity": f.severity, "evidenceLevel": f.evidence_level }));
            edges.push(
                json!({ "from": format!("asset-{}", a.asset_id), "to": fid, "relation": "yields" }),
            );
        }
    }
    for it in &intents {
        let iid = format!("intent-{}", it.intent_id);
        nodes.push(json!({ "id": iid, "kind": "intent", "label": it.summary, "state": it.state }));
        let targets: Vec<&Asset> = if it.asset_ids.is_empty() {
            assets.iter().collect()
        } else {
            assets
                .iter()
                .filter(|a| it.asset_ids.contains(&a.asset_id))
                .collect()
        };
        for a in targets {
            edges.push(
                json!({ "from": iid, "to": format!("asset-{}", a.asset_id), "relation": "covers" }),
            );
        }
    }
    let covered = assets
        .iter()
        .filter(|a| {
            intents.iter().any(|i| {
                (i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id)) && i.state == "done"
            }) || findings.iter().any(|f| f.asset_id == a.asset_id)
        })
        .count();
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "assets": assets.len(),
            "covered": covered,
            "untested": assets.len().saturating_sub(covered),
            "intents": intents.len(),
            "findings": findings.len()
        }
    })))
}

// ==================== 漏洞工作台 ====================

pub async fn finding_groups(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:finding:list")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(t));
    }
    if let Some(s) = q.get("severity") {
        if !s.trim().is_empty() {
            where_sql.push_str(" AND severity = ?");
            params.push(json!(s.trim()));
        }
    }
    if let Some(s) = q.get("status") {
        if !s.trim().is_empty() {
            where_sql.push_str(" AND status = ?");
            params.push(json!(s.trim()));
        }
    }
    let group_by = q
        .get("groupBy")
        .cloned()
        .unwrap_or_else(|| "fingerprint".into());
    let rows = state
        .db
        .query_json(
            &format!("SELECT finding_id AS findingId, task_id AS taskId, asset_id AS assetId, title, severity, status, evidence_level AS evidenceLevel, cwe, fingerprint, cvss, create_time AS createTime FROM biz_finding WHERE {where_sql} ORDER BY finding_id DESC LIMIT 2000"),
            &params,
        )
        .map_err(db_err)?;
    let mut map: std::collections::BTreeMap<String, Vec<Value>> = std::collections::BTreeMap::new();
    for r in rows {
        let key = if group_by == "title" {
            r["title"].as_str().unwrap_or("").to_lowercase()
        } else if group_by == "cwe" {
            r["cwe"].as_str().unwrap_or("").to_uppercase()
        } else {
            let fp = r["fingerprint"].as_str().unwrap_or("");
            if fp.is_empty() {
                format!("id-{}", r["findingId"])
            } else {
                fp.to_string()
            }
        };
        map.entry(key).or_default().push(r);
    }
    let sev_rank = |s: &str| match s {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    };
    let mut groups: Vec<Value> = map
        .into_iter()
        .map(|(key, list)| {
            let first = &list[0];
            let max_sev = list
                .iter()
                .map(|f| f["severity"].as_str().unwrap_or("info"))
                .max_by_key(|s| sev_rank(s))
                .unwrap_or("info");
            let ids: Vec<i64> = list
                .iter()
                .filter_map(|f| f["findingId"].as_i64())
                .collect();
            let assets: Vec<i64> = list
                .iter()
                .filter_map(|f| f["assetId"].as_i64())
                .filter(|a| *a > 0)
                .collect();
            let tasks: Vec<i64> = {
                let mut v: Vec<i64> = list.iter().filter_map(|f| f["taskId"].as_i64()).collect();
                v.sort();
                v.dedup();
                v
            };
            json!({
                "key": key,
                "title": first["title"],
                "severity": max_sev,
                "count": list.len(),
                "findingIds": ids,
                "assetIds": assets,
                "taskIds": tasks,
                "statuses": list.iter().map(|f| f["status"].clone()).collect::<Vec<_>>(),
                "latestTime": first["createTime"],
                "items": list
            })
        })
        .collect();
    groups.sort_by(|a, b| {
        let sa = sev_rank(a["severity"].as_str().unwrap_or("info"));
        let sb = sev_rank(b["severity"].as_str().unwrap_or("info"));
        sb.cmp(&sa).then(
            b["count"]
                .as_i64()
                .unwrap_or(0)
                .cmp(&a["count"].as_i64().unwrap_or(0)),
        )
    });
    json_ok(RuoYi::ok_data(
        json!({ "groupBy": group_by, "total": groups.len(), "groups": groups }),
    ))
}

pub async fn finding_deepen(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:finding:edit")?;
    let Some(f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let extra = body_str(&body, "note");
    let summary = format!(
        "深度验证漏洞 #{}「{}」（{} / {} 证据）{}：补强可复现影响证据、对抗式复测并确认定级",
        finding_id,
        f.title,
        f.severity,
        f.evidence_level,
        if extra.is_empty() {
            String::new()
        } else {
            format!("；补充要求：{extra}")
        }
    );
    let assets = state.db.list_assets_by_task(f.task_id).unwrap_or_default();
    let asset_ids: Vec<i64> = if f.asset_id > 0 {
        vec![f.asset_id]
    } else {
        assets.iter().map(|a| a.asset_id).collect()
    };
    let id = state
        .db
        .create_intent(&Intent {
            task_id: f.task_id,
            summary: summary.clone(),
            state: "open".into(),
            asset_ids,
            ..Default::default()
        })
        .map_err(db_err)?;
    let _ = state.db.execute("UPDATE biz_finding SET status = 'confirmed', update_time = ? WHERE finding_id = ? AND status = 'draft'", &[json!(now_string()), json!(finding_id)]);
    record_activity(
        &state,
        f.task_id,
        "finding_deepen",
        &user.user_name,
        &format!("漏洞 #{} 发起深度验证，新增意图 #{}", finding_id, id),
        json!({ "findingId": finding_id, "intentId": id }),
    );
    json_ok(RuoYi::ok_msg_data(
        "已创建深度验证意图（引擎运行时执行）",
        json!({ "findingId": finding_id, "intentId": id, "summary": summary }),
    ))
}

pub async fn finding_retests_active(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    let task_filter = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if task_filter > 0 {
        where_sql.push_str(" AND r.task_id = ?");
        params.push(json!(task_filter));
    }
    let sql = format!(
        "SELECT r.retest_id AS retestId, r.finding_id AS findingId, r.task_id AS taskId, r.status, r.evidence_level AS evidenceLevel, r.note, r.create_by AS createBy, r.create_time AS createTime, f.title AS findingTitle, f.severity, f.status AS findingStatus FROM biz_finding_retest r LEFT JOIN biz_finding f ON f.finding_id = r.finding_id WHERE {where_sql} ORDER BY r.retest_id DESC LIMIT 200"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn finding_asset_tree(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:finding:list")?;
    let task_filter = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let assets = if task_filter > 0 {
        state.db.list_assets_by_task(task_filter).map_err(db_err)?
    } else {
        state
            .db
            .list_assets(&ruoyi_core::query::PageQuery {
                page_num: 1,
                page_size: 500,
                ..Default::default()
            })
            .map_err(db_err)?
            .0
    };
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if task_filter > 0 {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(task_filter));
    }
    let findings = state
        .db
        .query_json(&format!("SELECT finding_id AS findingId, task_id AS taskId, asset_id AS assetId, title, severity, status, evidence_level AS evidenceLevel FROM biz_finding WHERE {where_sql} ORDER BY finding_id DESC LIMIT 1000"), &params)
        .map_err(db_err)?;
    let hosts: std::collections::BTreeMap<String, Vec<&Asset>> = {
        let mut m: std::collections::BTreeMap<String, Vec<&Asset>> =
            std::collections::BTreeMap::new();
        for a in &assets {
            m.entry(a.host.clone()).or_default().push(a);
        }
        m
    };
    let tree: Vec<Value> = hosts
        .into_iter()
        .map(|(host, list)| {
            let ids: Vec<i64> = list.iter().map(|a| a.asset_id).collect();
            let fs: Vec<&Value> = findings.iter().filter(|f| ids.contains(&f["assetId"].as_i64().unwrap_or(0))).collect();
            json!({
                "host": host,
                "assetCount": list.len(),
                "assets": list.iter().map(|a| json!({ "assetId": a.asset_id, "port": a.port, "protocol": a.protocol, "service": a.service, "fingerprint": a.fingerprint, "status": a.status })).collect::<Vec<_>>(),
                "findingCount": fs.len(),
                "findings": fs
            })
        })
        .collect();
    json_ok(RuoYi::ok_data(
        json!({ "taskId": task_filter, "hosts": tree }),
    ))
}

pub async fn finding_export_zip(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:finding:query")?;
    let task_filter = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let findings = if task_filter > 0 {
        state
            .db
            .list_findings_by_task(task_filter)
            .map_err(db_err)?
    } else {
        state
            .db
            .list_findings(&ruoyi_core::query::PageQuery {
                page_num: 1,
                page_size: 500,
                ..Default::default()
            })
            .map_err(db_err)?
            .0
    };
    let evidences = state
        .db
        .list_evidences(
            if task_filter > 0 {
                Some(task_filter)
            } else {
                None
            },
            None,
        )
        .map_err(db_err)?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for f in &findings {
        let md = render_finding_detail_cn(f, &evidences);
        let name = format!(
            "F{}-{}.docx",
            f.finding_id,
            f.title
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                .take(24)
                .collect::<String>()
        );
        files.push((name, ruoyi_domain::markdown_to_docx(&f.title, &md)));
    }
    if files.is_empty() {
        return Err(ApiError::not_found("没有可导出的漏洞"));
    }
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let bytes = ruoyi_domain::build_stored_zip(&refs);
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/zip".to_string()),
            (
                CONTENT_DISPOSITION,
                format!(
                    "attachment; filename=\"ruoyi-findings-{}.zip\"",
                    if task_filter > 0 {
                        task_filter.to_string()
                    } else {
                        "all".into()
                    }
                ),
            ),
        ],
        bytes,
    )
        .into_response())
}

// ==================== 资产 DSL 搜索 / 统计 ====================

fn parse_asset_dsl(q: &str) -> Result<(String, Vec<Value>, Vec<String>), String> {
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = Vec::new();
    let mut clauses_desc = Vec::new();
    // 规范化紧凑写法（host~x / port>=0 / status=active）为空格分隔
    let compact = regex::Regex::new(r"(?i)\b(domain|host|hostname|ip|port|protocol|service|fingerprint|tech|status|source|inscope|in_scope|taskid|task_id|assetid|asset_id)\s*(>=|<=|!=|=|~|>|<)\s*").map_err(|e| e.to_string())?;
    let q_norm = compact.replace_all(q, "$1 $2 ").to_string();
    // 支持 OR（顶层），每段内 AND/空白 连接
    let joined = q_norm.split_whitespace().collect::<Vec<_>>().join(" ");
    let or_parts: Vec<String> = joined
        .split(" OR ")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if or_parts.is_empty() {
        return Ok((where_sql, params, clauses_desc));
    }
    let mut or_sqls: Vec<String> = Vec::new();
    for part in &or_parts {
        let normalized = part.replace(" AND ", " ").replace(" and ", " ");
        let tokens: Vec<&str> = normalized.split_whitespace().collect();
        let mut and_sqls: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < tokens.len() {
            // 支持 field op value（value 可带引号）或裸关键字
            if i + 2 < tokens.len() + 1 && i + 1 < tokens.len() {
                let field = tokens[i].to_lowercase();
                let op = tokens[i + 1];
                if matches!(
                    op,
                    "=" | "==" | "!=" | ">=" | "<=" | ">" | "<" | "~" | "contains"
                ) {
                    let mut val = tokens.get(i + 2).copied().unwrap_or("").to_string();
                    val = val.trim_matches('"').trim_matches('\'').to_string();
                    let col = match field.as_str() {
                        "domain" | "host" | "hostname" => Some("host"),
                        "ip" => Some("ip"),
                        "port" => Some("port"),
                        "protocol" => Some("protocol"),
                        "service" => Some("service"),
                        "fingerprint" | "tech" => Some("fingerprint"),
                        "status" => Some("status"),
                        "source" => Some("source"),
                        "inscope" | "in_scope" => Some("in_scope"),
                        "taskid" | "task_id" => Some("task_id"),
                        "assetid" | "asset_id" => Some("asset_id"),
                        _ => None,
                    };
                    let Some(col) = col else {
                        return Err(format!(
                            "不支持的 DSL 字段: {field}（支持 domain/host/ip/port/protocol/service/fingerprint/status/source/inScope/taskId）"
                        ));
                    };
                    if matches!(col, "port" | "in_scope" | "task_id" | "asset_id") {
                        let num: i64 = val
                            .parse()
                            .map_err(|_| format!("字段 {field} 需要数字值: {val}"))?;
                        let sql_op = match op {
                            "=" | "==" => "=",
                            "!=" => "<>",
                            ">=" => ">=",
                            "<=" => "<=",
                            ">" => ">",
                            "<" => "<",
                            _ => return Err(format!("数字字段不支持操作符 {op}")),
                        };
                        and_sqls.push(format!("{col} {sql_op} ?"));
                        params.push(json!(num));
                    } else {
                        match op {
                            "=" | "==" => {
                                and_sqls.push(format!("{col} = ?"));
                                params.push(json!(val));
                            }
                            "!=" => {
                                and_sqls.push(format!("{col} <> ?"));
                                params.push(json!(val));
                            }
                            "~" | "contains" => {
                                and_sqls.push(format!("{col} ILIKE ?"));
                                params.push(json!(format!("%{val}%")));
                            }
                            _ => return Err(format!("文本字段不支持操作符 {op}")),
                        }
                    }
                    clauses_desc.push(format!("{field} {op} {val}"));
                    i += 3;
                    continue;
                }
            }
            // 未知字段的紧凑表达式（badfield=1 / foo~bar）直接报错，避免误当关键字
            if let Ok(re) = regex::Regex::new(r"^([a-zA-Z_][a-zA-Z0-9_]*)(>=|<=|!=|=|~|>|<)(.+)$") {
                if let Some(c) = re.captures(tokens[i]) {
                    let f = c.get(1).map(|m| m.as_str()).unwrap_or("");
                    if !matches!(
                        f.to_lowercase().as_str(),
                        "domain"
                            | "host"
                            | "hostname"
                            | "ip"
                            | "port"
                            | "protocol"
                            | "service"
                            | "fingerprint"
                            | "tech"
                            | "status"
                            | "source"
                            | "inscope"
                            | "in_scope"
                            | "taskid"
                            | "task_id"
                            | "assetid"
                            | "asset_id"
                    ) {
                        return Err(format!(
                            "不支持的 DSL 字段: {f}（支持 domain/host/ip/port/protocol/service/fingerprint/status/source/inScope/taskId）"
                        ));
                    }
                }
            }
            // 裸关键字：host/ip/service/fingerprint 模糊匹配
            let kw = tokens[i].trim_matches('"').trim_matches('\'');
            if !kw.is_empty() {
                and_sqls.push(
                    "(host ILIKE ? OR ip ILIKE ? OR service ILIKE ? OR fingerprint ILIKE ?)".into(),
                );
                for _ in 0..4 {
                    params.push(json!(format!("%{kw}%")));
                }
                clauses_desc.push(format!("keyword {kw}"));
            }
            i += 1;
        }
        if !and_sqls.is_empty() {
            or_sqls.push(format!("({})", and_sqls.join(" AND ")));
        }
    }
    if !or_sqls.is_empty() {
        where_sql = format!("({})", or_sqls.join(" OR "));
    }
    Ok((where_sql, params, clauses_desc))
}

pub async fn asset_search(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:asset:list")?;
    let dsl = q.get("q").cloned().unwrap_or_default();
    let (where_sql, mut params, clauses) = parse_asset_dsl(&dsl).map_err(ApiError::bad_request)?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let offset = q
        .get("offset")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
        .max(0);
    let total = state
        .db
        .query_i64(
            &format!("SELECT COUNT(*) FROM biz_asset WHERE {where_sql}"),
            &params,
        )
        .unwrap_or(0);
    let sql = format!(
        "SELECT asset_id AS assetId, task_id AS taskId, host, ip, port, protocol, service, fingerprint, source, status, (in_scope <> 0) AS inScope, create_time AS createTime, update_time AS updateTime FROM biz_asset WHERE {where_sql} ORDER BY asset_id DESC LIMIT ? OFFSET ?"
    );
    params.push(json!(limit));
    params.push(json!(offset));
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "dsl": dsl, "clauses": clauses, "total": total, "rows": rows, "limit": limit, "offset": offset }),
    ))
}

pub async fn asset_counts(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:asset:list")?;
    let total = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_asset", &[])
        .unwrap_or(0);
    let active = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_asset WHERE status = 'active'",
            &[],
        )
        .unwrap_or(0);
    let quarantined = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_asset WHERE status = 'quarantined'",
            &[],
        )
        .unwrap_or(0);
    let in_scope = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_asset WHERE in_scope <> 0", &[])
        .unwrap_or(0);
    let by_protocol = state.db.query_json("SELECT protocol AS name, COUNT(*)::BIGINT AS count FROM biz_asset GROUP BY protocol ORDER BY count DESC", &[]).unwrap_or_default();
    let by_source = state.db.query_json("SELECT source AS name, COUNT(*)::BIGINT AS count FROM biz_asset GROUP BY source ORDER BY count DESC", &[]).unwrap_or_default();
    let by_task = state.db.query_json("SELECT a.task_id AS taskId, t.task_name AS taskName, COUNT(*)::BIGINT AS count FROM biz_asset a LEFT JOIN biz_task t ON t.task_id = a.task_id GROUP BY a.task_id, t.task_name ORDER BY count DESC LIMIT 20", &[]).unwrap_or_default();
    let hosts = state
        .db
        .query_i64("SELECT COUNT(DISTINCT host) FROM biz_asset", &[])
        .unwrap_or(0);
    json_ok(RuoYi::ok_data(json!({
        "total": total, "active": active, "quarantined": quarantined, "inScope": in_scope, "uniqueHosts": hosts,
        "byProtocol": by_protocol, "bySource": by_source, "byTask": by_task
    })))
}

// ==================== 流量工作台 ====================

pub async fn traffic_exchange(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let tid = q
        .get("trafficId")
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(|| ApiError::bad_request("缺少 trafficId"))?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT traffic_id AS trafficId, task_id AS taskId, session, method, url, host, path, status_code AS statusCode, req_headers AS reqHeaders, req_body AS reqBody, resp_headers AS respHeaders, resp_body AS respBody, resp_sha256 AS respSha256, elapsed_ms AS elapsedMs, source, evidence_role AS evidenceRole, create_time AS createTime FROM biz_traffic WHERE traffic_id = ?",
            &[json!(tid)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("流量记录不存在"));
    };
    let mut row = row;
    if let Some(obj) = row.as_object_mut() {
        for key in ["reqHeaders", "respHeaders"] {
            if let Some(Value::String(s)) = obj.get(key).cloned() {
                obj.insert(
                    key.to_string(),
                    serde_json::from_str(&s).unwrap_or(json!([])),
                );
            }
        }
    }
    let bindings = state
        .db
        .query_json("SELECT b.binding_id AS bindingId, b.finding_id AS findingId, b.role, b.note, f.title AS findingTitle FROM biz_finding_traffic b LEFT JOIN biz_finding f ON f.finding_id = b.finding_id WHERE b.traffic_id = ?", &[json!(tid)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "exchange": row, "bindings": bindings }),
    ))
}

pub async fn traffic_blob(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:task:query")?;
    let tid = q
        .get("trafficId")
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(|| ApiError::bad_request("缺少 trafficId"))?;
    let side = q.get("side").cloned().unwrap_or_else(|| "resp".into());
    let col = if side == "req" {
        "req_body"
    } else {
        "resp_body"
    };
    let row = state
        .db
        .query_one(
            &format!("SELECT {col} AS body FROM biz_traffic WHERE traffic_id = ?"),
            &[json!(tid)],
        )
        .map_err(db_err)?;
    let Some(r) = row else {
        return Err(ApiError::not_found("流量记录不存在"));
    };
    let body = r["body"].as_str().unwrap_or("").to_string();
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"traffic-{tid}-{side}.txt\""),
            ),
        ],
        body.into_bytes(),
    )
        .into_response())
}

pub async fn traffic_delete_host(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let host = q.get("host").cloned().unwrap_or_default();
    if task_id <= 0 || host.trim().is_empty() {
        return Err(ApiError::bad_request("taskId 与 host 不能为空"));
    }
    let _ = state.db.execute(
        "DELETE FROM biz_finding_traffic WHERE traffic_id IN (SELECT traffic_id FROM biz_traffic WHERE task_id = ? AND host = ?)",
        &[json!(task_id), json!(host.trim())],
    );
    let n = state
        .db
        .execute(
            "DELETE FROM biz_traffic WHERE task_id = ? AND host = ?",
            &[json!(task_id), json!(host.trim())],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        &format!("已删除主机 {host} 的 {n} 条流量"),
        json!({ "deleted": n }),
    ))
}

pub async fn traffic_delete_all(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    if task_id <= 0 {
        return Err(ApiError::bad_request("taskId 不能为空"));
    }
    let _ = state.db.execute(
        "DELETE FROM biz_finding_traffic WHERE task_id = ?",
        &[json!(task_id)],
    );
    let n = state
        .db
        .execute(
            "DELETE FROM biz_traffic WHERE task_id = ?",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        &format!("已清空任务流量 {n} 条"),
        json!({ "deleted": n }),
    ))
}

pub async fn traffic_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = Vec::new();
    if task_id > 0 {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(task_id));
    }
    let rows = state
        .db
        .query_json(
            &format!("SELECT traffic_id AS trafficId, task_id AS taskId, session, method, url, host, path, status_code AS statusCode, req_headers AS reqHeaders, req_body AS reqBody, resp_headers AS respHeaders, resp_body AS respBody, resp_sha256 AS respSha256, elapsed_ms AS elapsedMs, source, evidence_role AS evidenceRole, create_time AS createTime FROM biz_traffic WHERE {where_sql} ORDER BY traffic_id DESC LIMIT 1000000"),
            &params,
        )
        .map_err(db_err)?;
    let parsed: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                for k in ["reqHeaders", "respHeaders"] {
                    if let Some(Value::String(s)) = obj.get(k).cloned() {
                        obj.insert(k.to_string(), serde_json::from_str(&s).unwrap_or(json!([])));
                    }
                }
            }
            r
        })
        .collect();
    let body = serde_json::to_vec_pretty(&json!({ "taskId": task_id, "exportedAt": now_string(), "count": parsed.len(), "traffic": parsed })).unwrap_or_default();
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/json".to_string()),
            (
                CONTENT_DISPOSITION,
                format!(
                    "attachment; filename=\"ruoyi-traffic-{}.json\"",
                    if task_id > 0 {
                        task_id.to_string()
                    } else {
                        "all".into()
                    }
                ),
            ),
        ],
        body,
    )
        .into_response())
}

pub async fn cleanup_jobs_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT cleanup_id AS cleanupId, kind, detail, deleted, dry_run AS dryRun, create_by AS createBy, create_time AS createTime FROM biz_cleanup_log ORDER BY cleanup_id DESC LIMIT 100", &[])
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                let d = obj.get("dryRun").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
                obj.insert("dryRun".into(), json!(d));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn cleanup_job_retry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cleanup_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT kind, detail FROM biz_cleanup_log WHERE cleanup_id = ?",
            &[json!(cleanup_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("清理作业不存在"));
    };
    if row["kind"].as_str() != Some("traffic") {
        return Err(ApiError::bad_request("仅支持流量清理作业重试"));
    }
    let detail = row["detail"].as_str().unwrap_or("");
    let days: i64 = detail
        .split_whitespace()
        .find_map(|p| p.strip_prefix("days=").and_then(|v| v.parse::<i64>().ok()))
        .unwrap_or(0);
    if days <= 0 {
        return Err(ApiError::bad_request("无法从作业记录解析保留天数"));
    }
    let cutoff = (chrono::Local::now() - chrono::Duration::days(days))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let deleted = state
        .db
        .execute("DELETE FROM biz_traffic WHERE create_time < ? AND traffic_id NOT IN (SELECT traffic_id FROM biz_finding_traffic)", &[json!(cutoff)])
        .map_err(db_err)?;
    let new_id = state
        .db
        .insert(
            "biz_cleanup_log",
            &[
                ("kind", json!("traffic")),
                (
                    "detail",
                    json!(format!(
                        "retry of #{cleanup_id} cutoff={cutoff} days={days}"
                    )),
                ),
                ("deleted", json!(deleted as i64)),
                ("dry_run", json!(0)),
                ("create_by", json!(user.user_name)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        &format!("重试完成，清理 {deleted} 条超期流量"),
        json!({ "cleanupId": new_id, "deleted": deleted }),
    ))
}

// ==================== 可编辑系统设置 ====================

const EDITABLE_KEYS: &[(&str, &str)] = &[
    (
        "biz.search.provider",
        "联网搜索后端（deepseek/tavily/serper/brave/generic）",
    ),
    ("biz.search.base_url", "联网搜索网关地址"),
    ("biz.search.api_key", "联网搜索 API Key"),
    ("biz.search.deepseek_key", "DeepSeek 搜索 Key"),
    ("biz.search.tavily_key", "Tavily Key"),
    ("biz.search.serper_key", "Serper Key"),
    ("biz.search.brave_key", "Brave Key"),
    ("biz.vision.base_url", "视觉模型网关地址"),
    ("biz.vision.api_key", "视觉模型 API Key"),
    ("biz.vision.model", "视觉模型名称"),
    ("biz.llm.vision.profile_id", "视觉模型 LLM 通道 ID"),
    (
        "biz.scope.auto_approve",
        "范围自动审批策略（all/covered/off，默认 all）",
    ),
    (
        "biz.scope.enforce",
        "范围强制开关（true/false，默认 false=开放授权：所有 IPv4/IPv6/域名默认已授权）",
    ),
    (
        "biz.backup.plaintext",
        "明文显示/普通导出开关（true/false，默认 true：列表与普通导出不加密不脱敏；false 恢复脱敏。全量备份 /system/backup/export 始终明文全量，不受此开关影响）",
    ),
    ("biz.traffic.retention_days", "流量保留天数（0=关闭）"),
    ("biz.update.proxy", "版本更新专用代理（留空跟随回退链）"),
    ("biz.update.mirror", "版本更新下载镜像候选（逗号分隔）"),
    ("biz.scheduler.peak_valley", "峰谷调度配置 JSON"),
    (
        "sys.admin.hostAllow",
        "管理面 Host 白名单（逗号分隔，支持 * 与 *.suffix）",
    ),
    ("sys.admin.pathPrefix", "管理面路径前缀（需重启生效）"),
    ("sys.account.captchaEnabled", "登录验证码开关（true/false）"),
    ("biz.honeyguard.enabled", "蜜罐防线开关（true/false）"),
    (
        "biz.honeyguard.mode",
        "蜜罐防线动作（audit/ask/block，默认 block）",
    ),
    (
        "biz.opsec.identity_enabled",
        "OPSEC 扫描器统一 UA 开关（true/false）",
    ),
    (
        "biz.opsec.user_agent",
        "OPSEC 统一浏览器 UA（留空用内置默认）",
    ),
    ("biz.llmguard.enabled", "LLM 拒答守卫开关（true/false）"),
    ("biz.auto_gc.enabled", "自动 GC 开关（true/false）"),
    ("biz.auto_gc.days", "自动 GC 保留天数（1..3650）"),
    ("biz.enrich.enabled", "资产 DNS 自动补全开关（true/false）"),
    (
        "biz.vulnintel.auto_sync_minutes",
        "内置情报自动同步间隔分钟（0=关闭）",
    ),
    ("biz.llm.daily_budget_usd", "LLM 每日预算（USD，0=不限制）"),
    (
        "biz.alert.queue_threshold",
        "引擎队列积压告警阈值（0=关闭）",
    ),
    (
        "biz.artifact.max_count",
        "附件数量上限（每个任务，0=不限制）",
    ),
    ("biz.artifact.max_bytes", "附件容量上限（字节，0=不限制）"),
    ("biz.docpreview.max_pages", "文档预览最大页数（1-10）"),
    (
        "biz.opsec.lateral_enabled",
        "低可见横向 OPSEC 开关（true/false）",
    ),
    (
        "biz.opsec.lateral_min_interval_sec",
        "同资产横向动作最小间隔（秒，默认 90）",
    ),
    (
        "biz.opsec.lateral_jitter_pct",
        "横向动作间隔抖动（%，0-100，默认 30）",
    ),
    (
        "biz.opsec.lateral_max_per_host_day",
        "单资产每日横向动作上限（默认 3）",
    ),
    (
        "biz.opsec.lateral_high_noise_mode",
        "高噪声横向手法策略（block/allow，默认 block）",
    ),
    (
        "biz.roe.require_scope",
        "RoE 最小授权（fail-closed）：仅在 biz.scope.enforce=true 的严格模式下生效（true/false，默认 true）",
    ),
    (
        "biz.roe.window_start",
        "RoE 全局授权时间窗开始（YYYY-MM-DD HH:MM:SS，留空不限制）",
    ),
    (
        "biz.roe.window_end",
        "RoE 全局授权时间窗结束（YYYY-MM-DD HH:MM:SS，留空不限制）",
    ),
    (
        "biz.roe.max_rps",
        "RoE 全局请求速率上限（rps，0=不限制；与 Program Profile 取更严格者）",
    ),
    (
        "biz.install.proxy",
        "装机代理（用于工具安装；留空直连，支持 http:// / socks5://）",
    ),
    (
        "biz.egress.global_proxy",
        "全局出口代理（代理池为空时所有目标流量走它；留空直连，支持 http:// / https:// / socks5://）",
    ),
    (
        "biz.install.apt",
        "APT 安装源（空=系统默认 / tencent / tuna）",
    ),
    (
        "biz.install.pypi",
        "PyPI 安装源（空=系统默认 / tencent / tuna）",
    ),
];

pub async fn settings_full(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut items = Vec::new();
    let plain_mode = crate::routes::backup::plain_enabled(&state);
    for (key, label) in EDITABLE_KEYS {
        let default_val = if *key == "biz.backup.plaintext" {
            "true"
        } else {
            ""
        };
        let raw = state
            .settings
            .lock()
            .get(*key)
            .cloned()
            .unwrap_or_else(|| default_val.to_string());
        let val = if crate::secret::is_sensitive_key(key) && !plain_mode {
            crate::secret::mask_secret(&raw)
        } else {
            raw
        };
        items.push(json!({ "key": key, "label": label, "value": val }));
    }
    let pricing = state
        .db
        .query_json("SELECT model, input_per_m AS inputPerM, output_per_m AS outputPerM, cache_read_per_m AS cacheReadPerM FROM biz_model_price ORDER BY model", &[])
        .unwrap_or_default();
    let profiles = state
        .db
        .query_json("SELECT profile_id AS profileId, profile_name AS profileName, model, role, base_url AS baseUrl, is_default AS isDefault, status, priority FROM biz_llm_profile ORDER BY priority DESC, profile_id", &[])
        .unwrap_or_default();
    let profiles: Vec<Value> = profiles
        .into_iter()
        .map(|mut p| {
            let mock = p["baseUrl"]
                .as_str()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true);
            if let Some(o) = p.as_object_mut() {
                o.insert("mock".into(), json!(mock));
                o.remove("baseUrl");
            }
            p
        })
        .collect();
    let hostd = crate::hostenv::hostd_info(&state);
    let caps = crate::capabilities::capabilities(&state).await;
    json_ok(RuoYi::ok_data(json!({
        "items": items,
        "runtime": {
            "babelteleTier": state.config.babeltele_tier,
            "otelEndpoint": state.config.otel_endpoint,
            "updateUrl": state.config.update_url,
            "updateExec": state.config.update_exec,
            "hostdEnabled": state.config.hostd_enabled,
            "allowInstall": state.config.allow_install,
            "publicBaseUrl": state.config.public_base_url,
            "corsOrigins": state.config.cors_origins,
            "dataDir": state.config.data_dir.display().to_string(),
            "hostAllow": state.config.admin_host_allow,
            "pathPrefix": state.config.admin_path_prefix
        },
        "pricing": pricing,
        "llmProfiles": profiles,
        "hostd": hostd,
        "capabilities": caps,
        "note": "保存后立即写入 sys_config 并刷新运行期覆盖；Host 白名单即时生效，路径前缀与部分启动期配置需重启后端"
    })))
}

pub async fn settings_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let map = if let Some(items) = body.get("items").and_then(|v| v.as_object()) {
        items.clone()
    } else if let Some(obj) = body.as_object() {
        obj.clone()
    } else {
        return Err(ApiError::bad_request(
            "请求体应为 {key: value} 或 {items: {key: value}}",
        ));
    };
    let mut saved = Vec::new();
    let mut skipped = Vec::new();
    for (key, val) in map {
        if !EDITABLE_KEYS.iter().any(|(k, _)| *k == key.as_str()) {
            skipped.push(key);
            continue;
        }
        let sval = match &val {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        // 敏感键回传脱敏占位符时保持原值不变
        if crate::secret::is_sensitive_key(&key) && crate::secret::is_masked(&sval) {
            continue;
        }
        // 校验
        if key == "biz.scope.auto_approve" && !matches!(sval.as_str(), "all" | "covered" | "off") {
            return Err(ApiError::bad_request(
                "biz.scope.auto_approve 仅支持 all/covered/off",
            ));
        }
        if key == "biz.search.provider"
            && !sval.is_empty()
            && !matches!(
                sval.as_str(),
                "deepseek" | "tavily" | "serper" | "brave" | "generic"
            )
        {
            return Err(ApiError::bad_request(
                "biz.search.provider 仅支持 deepseek/tavily/serper/brave/generic",
            ));
        }
        if key == "biz.traffic.retention_days" && sval.parse::<i64>().is_err() {
            return Err(ApiError::bad_request(
                "biz.traffic.retention_days 必须为整数",
            ));
        }
        if key == "biz.honeyguard.mode" && !matches!(sval.as_str(), "audit" | "ask" | "block") {
            return Err(ApiError::bad_request(
                "biz.honeyguard.mode 仅支持 audit/ask/block",
            ));
        }
        if key == "biz.auto_gc.days"
            && sval
                .parse::<i64>()
                .map(|v| v < 1 || v > 3650)
                .unwrap_or(true)
        {
            return Err(ApiError::bad_request(
                "biz.auto_gc.days 需为 1..3650 的整数",
            ));
        }
        if key == "biz.vulnintel.auto_sync_minutes"
            && sval.parse::<i64>().map(|v| v < 0).unwrap_or(true)
        {
            return Err(ApiError::bad_request(
                "biz.vulnintel.auto_sync_minutes 需为非负整数",
            ));
        }
        if key == "biz.llm.daily_budget_usd"
            && sval
                .parse::<f64>()
                .map(|v| v < 0.0 || !v.is_finite())
                .unwrap_or(true)
        {
            return Err(ApiError::bad_request(
                "biz.llm.daily_budget_usd 需为非负数字",
            ));
        }
        if key == "biz.alert.queue_threshold" && sval.parse::<i64>().map(|v| v < 0).unwrap_or(true)
        {
            return Err(ApiError::bad_request(
                "biz.alert.queue_threshold 需为非负整数",
            ));
        }
        if matches!(
            key.as_str(),
            "biz.artifact.max_count" | "biz.artifact.max_bytes"
        ) && sval.parse::<i64>().map(|v| v < 0).unwrap_or(true)
        {
            return Err(ApiError::bad_request(format!("{key} 需为非负整数")));
        }
        if key == "biz.docpreview.max_pages"
            && sval
                .parse::<i64>()
                .map(|v| !(1..=10).contains(&v))
                .unwrap_or(true)
        {
            return Err(ApiError::bad_request(
                "biz.docpreview.max_pages 需为 1-10 的整数",
            ));
        }
        if matches!(
            key.as_str(),
            "biz.honeyguard.enabled"
                | "biz.scope.enforce"
                | "biz.backup.plaintext"
                | "biz.opsec.identity_enabled"
                | "biz.opsec.lateral_enabled"
                | "biz.roe.require_scope"
                | "biz.llmguard.enabled"
                | "biz.auto_gc.enabled"
                | "biz.enrich.enabled"
        ) && !matches!(sval.as_str(), "true" | "false")
        {
            return Err(ApiError::bad_request(format!("{key} 仅支持 true/false")));
        }
        if key == "biz.roe.max_rps"
            && sval
                .parse::<f64>()
                .map(|v| !(0.0..=1000.0).contains(&v))
                .unwrap_or(true)
        {
            return Err(ApiError::bad_request("biz.roe.max_rps 需为 0-1000 的数字"));
        }
        if matches!(key.as_str(), "biz.roe.window_start" | "biz.roe.window_end")
            && !sval.is_empty()
            && !(sval.len() == 19
                && sval.as_bytes()[4] == b'-'
                && sval.as_bytes()[7] == b'-'
                && sval.as_bytes()[10] == b' '
                && sval.as_bytes()[13] == b':'
                && sval.as_bytes()[16] == b':')
        {
            return Err(ApiError::bad_request(format!(
                "{key} 需为 YYYY-MM-DD HH:MM:SS 或留空"
            )));
        }
        if key == "biz.opsec.lateral_high_noise_mode" && !matches!(sval.as_str(), "block" | "allow")
        {
            return Err(ApiError::bad_request(
                "biz.opsec.lateral_high_noise_mode 仅支持 block/allow",
            ));
        }
        if key == "biz.opsec.lateral_min_interval_sec"
            && sval
                .parse::<i64>()
                .map(|v| !(0..=86400).contains(&v))
                .unwrap_or(true)
        {
            return Err(ApiError::bad_request(
                "biz.opsec.lateral_min_interval_sec 需为 0-86400 的整数",
            ));
        }
        if key == "biz.opsec.lateral_jitter_pct"
            && sval
                .parse::<i64>()
                .map(|v| !(0..=100).contains(&v))
                .unwrap_or(true)
        {
            return Err(ApiError::bad_request(
                "biz.opsec.lateral_jitter_pct 需为 0-100 的整数",
            ));
        }
        if key == "biz.opsec.lateral_max_per_host_day"
            && sval
                .parse::<i64>()
                .map(|v| !(0..=100).contains(&v))
                .unwrap_or(true)
        {
            return Err(ApiError::bad_request(
                "biz.opsec.lateral_max_per_host_day 需为 0-100 的整数",
            ));
        }
        if key == "biz.scheduler.peak_valley"
            && !sval.is_empty()
            && serde_json::from_str::<Value>(&sval).is_err()
        {
            return Err(ApiError::bad_request(
                "biz.scheduler.peak_valley 必须为合法 JSON",
            ));
        }
        if matches!(key.as_str(), "biz.install.apt" | "biz.install.pypi")
            && !matches!(sval.as_str(), "" | "tencent" | "tuna")
        {
            return Err(ApiError::bad_request(format!(
                "{key} 仅支持 空 / tencent / tuna"
            )));
        }
        if key == "biz.install.proxy" && !sval.is_empty() {
            let lower = sval.to_ascii_lowercase();
            if !(lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("socks5://")
                || lower.starts_with("socks5h://"))
            {
                return Err(ApiError::bad_request(
                    "biz.install.proxy 需以 http:// / https:// / socks5:// 开头",
                ));
            }
        }
        if key == "biz.egress.global_proxy" && !sval.is_empty() {
            let lower = sval.to_ascii_lowercase();
            if !(lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("socks5://")
                || lower.starts_with("socks5h://"))
            {
                return Err(ApiError::bad_request(
                    "biz.egress.global_proxy 需以 http:// / https:// / socks5:// 开头",
                ));
            }
        }
        let label = EDITABLE_KEYS
            .iter()
            .find(|(k, _)| *k == key.as_str())
            .map(|(_, l)| *l)
            .unwrap_or("");
        set_runtime_setting(&state, &key, &sval, label, &user.user_name)?;
        saved.push(key);
    }
    if !saved.is_empty() {
        crate::audit::record(
            &state,
            &user.user_name,
            "settings_update",
            &saved.join(","),
            json!({ "keys": saved }),
        );
    }
    json_ok(RuoYi::ok_msg_data(
        &format!("已保存 {} 项设置", saved.len()),
        json!({ "saved": saved, "skipped": skipped }),
    ))
}

pub async fn settings_security_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    if let Some(v) = body.get("hostAllow").and_then(|x| x.as_str()) {
        set_runtime_setting(
            &state,
            "sys.admin.hostAllow",
            v.trim(),
            "管理面 Host 白名单",
            &user.user_name,
        )?;
    }
    let mut restart = false;
    if let Some(v) = body.get("pathPrefix").and_then(|x| x.as_str()) {
        let p = v.trim().trim_end_matches('/');
        if !p.is_empty() && !p.starts_with('/') {
            return Err(ApiError::bad_request("pathPrefix 必须以 / 开头"));
        }
        set_runtime_setting(
            &state,
            "sys.admin.pathPrefix",
            p,
            "管理面路径前缀",
            &user.user_name,
        )?;
        restart = true;
    }
    json_ok(RuoYi::ok_msg_data(
        if restart {
            "安全设置已保存（路径前缀需重启后端生效，Host 白名单即时生效）"
        } else {
            "安全设置已保存（Host 白名单即时生效）"
        },
        json!({ "restartRequired": restart }),
    ))
}

pub async fn settings_web_search_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let q = {
        let s = body_str(&body, "query");
        if s.is_empty() {
            "ruoyi penetration testing".into()
        } else {
            s
        }
    };
    let v = crate::capabilities::web_search(&state, &q, 3, false).await?;
    json_ok(RuoYi::ok_data(v))
}

// ==================== MFA 恢复码 ====================

const RECOVERY_CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn gen_recovery_code() -> String {
    let mut out = String::new();
    let seed = format!(
        "{}-{}-{}",
        ruoyi_core::time::now_millis(),
        uuid::Uuid::new_v4().simple(),
        std::process::id()
    );
    let hash = sha256_hex(seed.as_bytes());
    for i in 0..8 {
        let b = hash.as_bytes()[i % hash.len()] as usize;
        out.push(RECOVERY_CHARSET[b % RECOVERY_CHARSET.len()] as char);
        if i == 3 {
            out.push('-');
        }
    }
    out
}

pub async fn mfa_recovery_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let row = state
        .db
        .query_one("SELECT mfa_enabled AS enabled, mfa_recovery_codes AS codes FROM sys_user WHERE user_id = ?", &[json!(user.user_id)])
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    let codes: Vec<String> = row["codes"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    json_ok(RuoYi::ok_data(json!({
        "mfaEnabled": row["enabled"].as_i64().unwrap_or(0) != 0,
        "remaining": codes.len(),
        "note": "恢复码仅在生成时明文展示一次；每个恢复码只能使用一次"
    })))
}

pub async fn mfa_recovery_regenerate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut plain = Vec::new();
    let mut hashes = Vec::new();
    for _ in 0..8 {
        let code = gen_recovery_code();
        hashes.push(sha256_hex(code.as_bytes()));
        plain.push(code);
    }
    state
        .db
        .execute(
            "UPDATE sys_user SET mfa_recovery_codes = ? WHERE user_id = ?",
            &[json!(hashes), json!(user.user_id)],
        )
        .map_err(db_err)?;
    record_activity(
        &state,
        0,
        "mfa_recovery_regenerated",
        &user.user_name,
        "重新生成 MFA 恢复码（8 个，仅展示一次）",
        json!({}),
    );
    json_ok(RuoYi::ok_msg_data(
        "恢复码已重新生成（仅本次明文展示）",
        json!({ "codes": plain, "count": plain.len() }),
    ))
}
