//! 统一敏感操作审计（biz_audit_log）：用户/角色/权限/Token/任务/导出/设置等关键动作留痕。

use crate::state::AppState;
use ruoyi_core::time::now_string;
use serde_json::{Value, json};

/// 写入一条审计日志（best-effort，不阻断业务）。detail 中的敏感字段会被脱敏。
pub fn record(state: &AppState, actor: &str, action: &str, target: &str, detail: Value) {
    let detail = crate::secret::mask_json_secrets(&detail);
    let detail_s = if let Some(s) = detail.as_str() {
        s.to_string()
    } else {
        detail.to_string()
    };
    let _ = state.db.insert(
        "biz_audit_log",
        &[
            ("actor", json!(actor)),
            ("action", json!(action)),
            ("target", json!(target)),
            (
                "detail",
                json!(crate::context::truncate_bytes(&detail_s, 2000)),
            ),
            ("create_time", json!(now_string())),
        ],
    );
}

/// 对请求体做审计摘要：移除 password / secret / token 等敏感字段，避免明文落审计表。
pub fn sanitize_body(body: &Value) -> Value {
    let mut v = crate::secret::mask_json_secrets(body);
    if let Some(obj) = v.as_object_mut() {
        for k in [
            "password",
            "newPassword",
            "oldPassword",
            "token",
            "apiKey",
            "secret",
        ] {
            if obj.contains_key(k) {
                obj.insert(k.to_string(), json!("******"));
            }
        }
    }
    v
}
