//! 低可见横向移动 HTTP 接口（全部基于真实运行数据，无演示数据）。
//! - 策略：`sys_config` 的 `biz.opsec.lateral_*`
//! - 授权：任务 scope + Program Profile
//! - 节奏与历史：`biz_lateral_event`（OPSEC 守卫在每次横向命令执行前实时写入）

use axum::Json;
use axum::extract::{Extension, Query, State};
use serde_json::{Value, json};
use std::collections::HashMap;

use crate::auth::CurrentUser;
use crate::lateral_opsec as lo;
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, json_ok};
use ruoyi_core::response::RuoYi;

/// GET /business/lateral/overview — 策略 + 手法画像 + 今日统计 + 最近事件
pub async fn overview(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    json_ok(RuoYi::ok_data(json!({
        "policy": lo::policy_json(&state),
        "techniques": lo::techniques_json(),
        "stats": lo::stats(&state, 0),
        "events": lo::recent_events(&state, 0, 60),
    })))
}

/// GET /business/lateral/events?taskId=&limit= — 横向事件历史（真实守卫记录）
pub async fn events(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(60);
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "stats": lo::stats(&state, task_id),
        "events": lo::recent_events(&state, task_id, limit),
    })))
}

/// POST /business/lateral/plan — 生成低可见横向执行计划（逐目标节奏 + 推荐手法 + 检查单）
pub async fn plan(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let task_id = body_i64(&body, "taskId");
    let technique = body_str(&body, "technique");
    let targets: Vec<String> = body
        .get("targets")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    json_ok(RuoYi::ok_data(lo::plan(
        &state, task_id, &targets, &technique,
    )))
}

/// GET /business/sandbox/status — 沙箱执行底座运行态
pub async fn sandbox_status(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    json_ok(RuoYi::ok_data(crate::sandbox::status(&state).await))
}

/// POST /business/sandbox/reset — 销毁任务沙箱容器（下次执行自动重建）
pub async fn sandbox_reset(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let task_id = body_i64(&body, "taskId");
    if task_id <= 0 {
        return Err(ruoyi_core::response::ApiError::bad_request("缺少 taskId"));
    }
    crate::sandbox::cleanup(&state, task_id).await;
    json_ok(RuoYi::ok_data(json!({ "taskId": task_id, "reset": true })))
}
