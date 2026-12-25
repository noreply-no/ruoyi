//! 自主任务引擎接口：启动 / 状态 / 暂停 / 恢复 / 停止 / 计划评审 / autopilot / 意图取消与重跑。

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, db_err, json_ok};
use axum::extract::{Path, State};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_domain::Intent;
use serde_json::{Value, json};

fn intents_from_body(body: &Value) -> Vec<String> {
    body.get("intents")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    x.as_str()
                        .or_else(|| x.get("summary").and_then(|s| s.as_str()))
                })
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// POST /business/task/{task_id}/start — 启动后台自主推进引擎（立即返回，进度轮询 /engine）
pub async fn engine_start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:run")?;
    let v = crate::engine::start_engine(state, task_id, user.user_name.clone(), false).await?;
    json_ok(RuoYi::ok_msg_data("自主推进引擎已启动", v))
}

/// POST /business/task/{task_id}/autopilot — 一键自主推进（autopilot 模式下对未达成目标补一条补充验证意图）
pub async fn autopilot(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:run")?;
    let v = crate::engine::start_engine(state, task_id, user.user_name.clone(), true).await?;
    json_ok(RuoYi::ok_msg_data("autopilot 已启动", v))
}

/// GET /business/task/{task_id}/engine — 查询引擎运行态、意图进度、目标与活动流水
pub async fn engine_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let v = crate::engine::engine_status(&state, task_id)?;
    json_ok(RuoYi::ok_data(v))
}

/// POST /business/task/{task_id}/engine/pause
pub async fn engine_pause(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if !state.engine.set_pause(task_id, true) {
        return Err(ApiError::warn("任务引擎未在运行，无法暂停"));
    }
    let _ = state.db.set_task_status(task_id, "paused", None);
    // 标记为用户暂停：服务重启/接棒时不得自动恢复（对齐原版 paused_by_user 语义）。
    let _ = state.db.execute(
        "UPDATE biz_task SET stop_reason = 'paused_by_user' WHERE task_id = ?",
        &[json!(task_id)],
    );
    crate::engine::record_activity(
        &state,
        task_id,
        "engine_pause",
        &user.user_name,
        "引擎已暂停（当前意图完成后挂起）",
        json!({}),
    );
    json_ok(RuoYi::ok_msg("引擎已暂停"))
}

/// POST /business/task/{task_id}/engine/resume
pub async fn engine_resume(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if !state.engine.set_pause(task_id, false) {
        return Err(ApiError::warn(
            "任务引擎未在运行；请使用 /business/task/{id}/start 重新启动",
        ));
    }
    let _ = state.db.set_task_status(task_id, "running", None);
    let _ = state.db.execute(
        "UPDATE biz_task SET stop_reason = '' WHERE task_id = ?",
        &[json!(task_id)],
    );
    crate::engine::record_activity(
        &state,
        task_id,
        "engine_resume",
        &user.user_name,
        "引擎已恢复",
        json!({}),
    );
    json_ok(RuoYi::ok_msg("引擎已恢复"))
}

/// POST /business/task/{task_id}/engine/stop
pub async fn engine_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if state.engine.stop(task_id) {
        crate::engine::record_activity(
            &state,
            task_id,
            "engine_stop_request",
            &user.user_name,
            "运营者请求停止引擎",
            json!({}),
        );
        json_ok(RuoYi::ok_msg("停止信号已发送"))
    } else {
        let _ = state.db.set_task_status(task_id, "stopped", None);
        json_ok(RuoYi::ok_msg("任务当前未在运行，已标记为已停止"))
    }
}

/// GET /business/task/{task_id}/plan-review — 查看待执行意图与约束
pub async fn plan_review_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let constraints = state
        .db
        .query_json("SELECT constraint_id AS constraintId, kind, content, enabled FROM biz_constraint WHERE task_id = ? ORDER BY constraint_id", &[json!(task_id)])
        .map_err(db_err)?;
    let engine = crate::engine::engine_status(&state, task_id)?;
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "intents": intents,
        "constraints": constraints,
        "engineRunning": engine["running"],
        "phase": engine["phase"]
    })))
}

/// POST /business/task/{task_id}/plan-review — 提交/修改计划（意图列表），可选立即批准并启动引擎
pub async fn plan_review_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    if state.engine.get(task_id).is_some() {
        return Err(ApiError::warn("任务引擎正在运行，无法修改计划"));
    }
    let summaries = intents_from_body(&body);
    if !summaries.is_empty() {
        // 仅替换未完成的 open/pending 意图
        let existing = state.db.list_intents(task_id, None).map_err(db_err)?;
        let ids: Vec<i64> = existing
            .into_iter()
            .filter(|i| i.state == "open" || i.state == "pending")
            .map(|i| i.intent_id)
            .collect();
        state.db.delete_intents(&ids).map_err(db_err)?;
        let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
        let asset_ids: Vec<i64> = assets.iter().map(|a| a.asset_id).collect();
        for s in &summaries {
            state
                .db
                .create_intent(&Intent {
                    task_id,
                    summary: s.clone(),
                    state: "open".into(),
                    asset_ids: asset_ids.clone(),
                    ..Default::default()
                })
                .map_err(db_err)?;
        }
        crate::engine::record_activity(
            &state,
            task_id,
            "plan_reviewed",
            &user.user_name,
            &format!("运营者审阅并提交了 {} 条意图", summaries.len()),
            json!({ "intents": summaries }),
        );
    }
    let approve = body
        .get("approve")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let started = if approve {
        Some(
            crate::engine::start_engine(state.clone(), task_id, user.user_name.clone(), false)
                .await?,
        )
    } else {
        None
    };
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let _ = task;
    json_ok(RuoYi::ok_msg_data(
        if approve {
            "计划已批准并启动引擎"
        } else {
            "计划已保存（待批准）"
        },
        json!({ "intents": intents, "started": started }),
    ))
}

/// POST /business/intent/{intent_id}/cancel — 取消单条意图（claimed/open → stopped）
pub async fn intent_cancel(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(intent_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(mut it) = state.db.get_intent(intent_id).map_err(db_err)? else {
        return Err(ApiError::not_found("意图不存在"));
    };
    if it.state == "done" {
        return Err(ApiError::warn("意图已完成，无法取消"));
    }
    it.state = "stopped".into();
    it.stop_reason = format!("operator cancelled by {}", user.user_name);
    state.db.update_intent(&it).map_err(db_err)?;
    crate::engine::record_activity(
        &state,
        it.task_id,
        "intent_cancelled",
        &user.user_name,
        &format!("取消意图 #{}：{}", it.intent_id, it.summary),
        json!({ "intentId": intent_id }),
    );
    json_ok(RuoYi::ok_msg("意图已取消"))
}

/// POST /business/task/{task_id}/intents/rerun — 批量重跑 blocked/exhausted/stopped 意图
pub async fn intents_rerun(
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
    crate::engine::record_activity(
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
