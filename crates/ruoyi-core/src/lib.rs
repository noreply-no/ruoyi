//! ruoyi-core — 若依（RuoYi）风格的基础设施类型。
//!
//! 提供统一响应体 `{msg, code, data}`、分页表格 `{total, rows, code, msg}`、
//! 业务错误码、PBKDF2 口令散列、HS512 JWT、分页查询参数解析与全局配置。

pub mod config;
pub mod crypto;
pub mod query;
pub mod response;
pub mod time;
pub mod totp;

pub use config::AppConfig;
pub use query::PageQuery;
pub use response::{ApiError, RuoYi};
