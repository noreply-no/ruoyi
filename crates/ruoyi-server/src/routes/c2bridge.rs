//! Sliver C2 集成桥与 C2 出口配置接口。
//!
//! 对齐 Pojun：
//! - `GET /api/sliver/status` -> `/business/sliver/status`
//! - `POST /api/sliver/profile` -> `/business/sliver/profile`
//! - `GET/PUT /api/c2/config` -> `/business/c2/config`
//!
//! 监听器接口复用 `/business/listener/*`（见 `routes/p2.rs` 与 `c2_relay.rs`）。

use crate::auth::{CurrentUser, require};
use crate::c2_relay;
use crate::sliver;
use crate::state::AppState;
use crate::util::{ApiResp, body_str, json_ok};
use axum::extract::State;
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use serde_json::Value;

/// `GET /business/sliver/status` — sliver-client / sliver-server 安装状态与使用配方。
pub async fn sliver_status(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(sliver::status_payload()))
}

/// `POST /business/sliver/profile` — 生成自定义 c2profile JSON 与导入/生成命令（纯计算，不落盘）。
pub async fn sliver_profile(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    match sliver::build_profile_response(&body) {
        Ok(v) => json_ok(RuoYi::ok_data(v)),
        Err(e) => Err(ApiError::bad_request(e)),
    }
}

/// `GET /business/c2/config` — 读取 C2 出口配置（绝不返回密码明文，仅 `has_pass`）。
pub async fn c2_config_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let cfg = c2_relay::load_c2_config(&state);
    json_ok(RuoYi::ok_data(c2_relay::public_c2_config(&cfg)))
}

/// `PUT /business/c2/config` — 更新 C2 出口配置（密码字段省略=不变，`""`=清空）。
pub async fn c2_config_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let actor = {
        let u = body_str(&body, "actor");
        if u.is_empty() {
            user.user_name.clone()
        } else {
            u
        }
    };
    match c2_relay::save_c2_config(&state, &body, &actor) {
        Ok(v) => json_ok(RuoYi::ok_msg_data("C2 出口配置已保存", v)),
        Err(e) => Err(ApiError::bad_request(e)),
    }
}
