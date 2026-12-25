//! 时间工具：统一使用 `YYYY-MM-DD HH:MM:SS` 字符串（若依 API 风格）。

use chrono::{Local, TimeZone};

pub fn now_string() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn format_ts(ts_millis: i64) -> String {
    match Local.timestamp_millis_opt(ts_millis) {
        chrono::LocalResult::Single(dt) => dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        _ => now_string(),
    }
}

pub fn today_string() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

pub fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}
