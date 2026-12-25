//! 若依统一响应体与业务错误码。
//!
//! 对齐 `ruoyi-api.md`：
//! - 普通响应：`{"msg": "操作成功", "code": 200, "data": {}}`
//! - 登录/用户信息/验证码等「平铺字段」响应：在 `msg/code` 同级追加字段
//! - 分页响应：`{"total": 100, "rows": [...], "code": 200, "msg": "查询成功"}`

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

/// 若依状态码。
pub mod code {
    pub const SUCCESS: i32 = 200;
    pub const BAD_REQUEST: i32 = 400;
    pub const UNAUTHORIZED: i32 = 401;
    pub const FORBIDDEN: i32 = 403;
    pub const NOT_FOUND: i32 = 404;
    pub const ERROR: i32 = 500;
    pub const WARN: i32 = 601;
}

/// 业务错误：`IntoResponse` 时按若依习惯返回 HTTP 200 + 业务 `code`，
/// 前端拦截器读取 `code` 字段做统一处理。
#[derive(Debug, Clone, thiserror::Error)]
#[error("{msg}")]
pub struct ApiError {
    pub code: i32,
    pub msg: String,
}

impl ApiError {
    pub fn new(code: i32, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
        }
    }
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(code::BAD_REQUEST, msg)
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(code::UNAUTHORIZED, msg)
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(code::FORBIDDEN, msg)
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(code::NOT_FOUND, msg)
    }
    pub fn error(msg: impl Into<String>) -> Self {
        Self::new(code::ERROR, msg)
    }
    pub fn warn(msg: impl Into<String>) -> Self {
        Self::new(code::WARN, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({ "msg": self.msg, "code": self.code });
        (StatusCode::OK, Json(body)).into_response()
    }
}

/// 若依风格响应构造器。
pub struct RuoYi;

impl RuoYi {
    /// `{"msg":"操作成功","code":200}`
    pub fn ok() -> Value {
        json!({ "msg": "操作成功", "code": code::SUCCESS })
    }

    /// `{"msg":"操作成功","code":200,"data":...}`
    pub fn ok_data<T: serde::Serialize>(data: T) -> Value {
        json!({ "msg": "操作成功", "code": code::SUCCESS, "data": serde_json::to_value(data).unwrap_or(Value::Null) })
    }

    pub fn ok_msg(msg: &str) -> Value {
        json!({ "msg": msg, "code": code::SUCCESS })
    }

    pub fn ok_msg_data<T: serde::Serialize>(msg: &str, data: T) -> Value {
        json!({ "msg": msg, "code": code::SUCCESS, "data": serde_json::to_value(data).unwrap_or(Value::Null) })
    }

    /// 平铺字段响应：`ok_extra(json!({"token": "..."}))` -> `{"msg":"操作成功","code":200,"token":"..."}`
    pub fn ok_extra(extra: Value) -> Value {
        let mut map = Map::new();
        map.insert("msg".into(), Value::String("操作成功".into()));
        map.insert("code".into(), Value::from(code::SUCCESS));
        if let Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        Value::Object(map)
    }

    /// 分页表格响应：`{"total": total, "rows": rows, "code": 200, "msg": "查询成功"}`
    pub fn table(rows: Value, total: i64) -> Value {
        json!({
            "total": total,
            "rows": rows,
            "code": code::SUCCESS,
            "msg": "查询成功"
        })
    }

    pub fn err(code: i32, msg: &str) -> Value {
        json!({ "msg": msg, "code": code })
    }
}

/// 允许 handler 直接返回 `Result<Value, ApiError>` 或 `ApiResult<T>`。
pub type ApiResult = Result<Value, ApiError>;
