//! 守卫与原生回执（HarnessMM `localGuard` / `receiptGuard` 的 Rust 移植）。
//!
//! 守卫只允许确定性字段：`return_code` / `stdout_contains` / `stdout_equals` /
//! `stderr_empty` / `json_equals`。任何无法判定的守卫都必须回到慢路径（请求模型）。

use ruoyi_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct JsonEquals {
    pub path: Vec<String>,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Guard {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_contains: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_equals: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_empty: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_equals: Option<JsonEquals>,
}

impl Guard {
    pub fn is_empty(&self) -> bool {
        self.return_code.is_none()
            && self.stdout_contains.is_none()
            && self.stdout_equals.is_none()
            && self.stderr_empty.is_none()
            && self.json_equals.is_none()
    }
}

/// 原生工具回执：工具执行的不可变结果，CCS 证书通过哈希绑定它。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub call_id: String,
    pub tool: String,
    pub arguments: Value,
    pub is_error: bool,
    pub return_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub native_result_sha256: String,
    pub elapsed_ms: u64,
    /// 是否真正执行（共享父节点抑制时可为 false）
    pub executed: bool,
}

impl Receipt {
    pub fn new(
        call_id: &str,
        tool: &str,
        arguments: &Value,
        return_code: i32,
        stdout: &str,
        stderr: &str,
        elapsed_ms: u64,
    ) -> Self {
        let hash = sha256_hex(
            serde_json::to_string(&json!({
                "return_code": return_code,
                "stdout": stdout,
                "stderr": stderr
            }))
            .unwrap_or_default()
            .as_bytes(),
        );
        Self {
            call_id: call_id.to_string(),
            tool: tool.to_string(),
            arguments: arguments.clone(),
            is_error: false,
            return_code,
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
            native_result_sha256: hash,
            elapsed_ms,
            executed: true,
        }
    }

    /// 供 `json_equals` 守卫解析的结构化结果。
    pub fn as_result_json(&self) -> Value {
        json!({
            "return_code": self.return_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardResult {
    pub known: bool,
    pub eligible: bool,
    pub reason: String,
    pub fields: Map<String, Value>,
}

impl GuardResult {
    fn unknown(reason: &str) -> Self {
        Self {
            known: false,
            eligible: false,
            reason: reason.into(),
            fields: Map::new(),
        }
    }
    fn false_(reason: &str, fields: Map<String, Value>) -> Self {
        Self {
            known: true,
            eligible: false,
            reason: reason.into(),
            fields,
        }
    }
}

/// 完整本地守卫求值（移植自 HarnessMM `localGuard`）。
pub fn local_guard(guard: &Guard, receipt: &Receipt) -> GuardResult {
    if guard.is_empty() {
        return GuardResult::unknown("invalid_guard");
    }
    if receipt.is_error {
        return GuardResult::false_("native_error", Map::new());
    }
    let mut fields = Map::new();
    if let Some(expected) = guard.return_code {
        fields.insert("return_code".into(), json!(receipt.return_code));
        if receipt.return_code != expected {
            return GuardResult::false_("guard_false", fields);
        }
    }
    if let Some(ref literal) = guard.stdout_contains {
        if literal.is_empty() {
            return GuardResult::unknown("invalid_guard");
        }
        let ok = receipt.stdout.contains(literal.as_str());
        fields.insert(
            "stdout_contains".into(),
            json!({ "literal": literal, "matched": ok }),
        );
        if !ok {
            return GuardResult::false_("guard_false", fields);
        }
    }
    if let Some(ref literal) = guard.stdout_equals {
        if literal.is_empty() {
            return GuardResult::unknown("invalid_guard");
        }
        let ok = receipt.stdout == *literal;
        fields.insert(
            "stdout_equals".into(),
            json!({ "literal": literal, "matched": ok }),
        );
        if !ok {
            return GuardResult::false_("guard_false", fields);
        }
    }
    if let Some(expected_empty) = guard.stderr_empty {
        let ok = receipt.stderr.is_empty() == expected_empty;
        fields.insert(
            "stderr_empty".into(),
            json!({ "expected": expected_empty, "matched": ok }),
        );
        if !ok {
            return GuardResult::false_("guard_false", fields);
        }
    }
    if let Some(ref je) = guard.json_equals {
        if je.path.is_empty()
            || je
                .path
                .iter()
                .any(|k| matches!(k.as_str(), "__proto__" | "prototype" | "constructor"))
        {
            return GuardResult::unknown("invalid_guard");
        }
        let Ok(mut cur) = serde_json::from_str::<Value>(&receipt.stdout) else {
            return GuardResult::unknown("non_json_receipt");
        };
        for key in &je.path {
            match cur.get(key) {
                Some(v) => cur = v.clone(),
                None => return GuardResult::unknown("required_field_missing"),
            }
        }
        let ok = cur == je.value;
        fields.insert("json_equals".into(), json!({ "matched": ok }));
        if !ok {
            return GuardResult::false_("guard_false", fields);
        }
    }
    GuardResult {
        known: true,
        eligible: true,
        reason: "admitted".into(),
        fields,
    }
}

/// 简化版回执守卫（移植自 `receiptGuard`）：只接受 return_code/stdout_contains/stdout_equals。
pub fn receipt_guard(condition: &Value, receipt: &Receipt) -> GuardResult {
    let Some(obj) = condition.as_object() else {
        return GuardResult::unknown("invalid_condition");
    };
    if obj.is_empty() {
        return GuardResult::unknown("invalid_condition");
    }
    if obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "return_code" | "stdout_contains" | "stdout_equals"
        )
    }) {
        return GuardResult::unknown("invalid_condition");
    }
    if receipt.is_error {
        return GuardResult::false_("native_error", Map::new());
    }
    let mut fields = Map::new();
    for (key, expected) in obj {
        match key.as_str() {
            "return_code" => {
                let Some(code) = expected.as_i64() else {
                    return GuardResult::unknown("invalid_condition");
                };
                if code != 0 {
                    return GuardResult::unknown("invalid_condition");
                }
                fields.insert("return_code".into(), json!(receipt.return_code));
                if receipt.return_code != 0 {
                    return GuardResult::false_("guard_false", fields);
                }
            }
            "stdout_contains" | "stdout_equals" => {
                let Some(literal) = expected.as_str() else {
                    return GuardResult::unknown("invalid_condition");
                };
                if literal.is_empty() {
                    return GuardResult::unknown("invalid_condition");
                }
                let ok = if key == "stdout_contains" {
                    receipt.stdout.contains(literal)
                } else {
                    receipt.stdout == literal
                };
                fields.insert(key.clone(), json!({ "literal": literal, "matched": ok }));
                if !ok {
                    return GuardResult::false_("guard_false", fields);
                }
            }
            _ => return GuardResult::unknown("invalid_condition"),
        }
    }
    GuardResult {
        known: true,
        eligible: true,
        reason: "admitted".into(),
        fields,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_admits_matching_receipt() {
        let receipt = Receipt::new("c1", "bash", &json!({}), 0, "{\"status\":\"UP\"}", "", 12);
        let guard = Guard {
            return_code: Some(0),
            stdout_contains: Some("\"status\":\"UP\"".into()),
            ..Default::default()
        };
        let r = local_guard(&guard, &receipt);
        assert!(r.known && r.eligible);

        let bad = Guard {
            return_code: Some(1),
            ..Default::default()
        };
        let r2 = local_guard(&bad, &receipt);
        assert!(r2.known && !r2.eligible);
        assert_eq!(r2.reason, "guard_false");
    }

    #[test]
    fn json_equals_guard_checks_nested_path() {
        let receipt = Receipt::new(
            "c2",
            "bash",
            &json!({}),
            0,
            "{\"data\":{\"userId\":2,\"ok\":true}}",
            "",
            5,
        );
        let guard = Guard {
            json_equals: Some(JsonEquals {
                path: vec!["data".into(), "userId".into()],
                value: json!(2),
            }),
            ..Default::default()
        };
        assert!(local_guard(&guard, &receipt).eligible);
        let guard_bad = Guard {
            json_equals: Some(JsonEquals {
                path: vec!["data".into(), "userId".into()],
                value: json!(3),
            }),
            ..Default::default()
        };
        let r = local_guard(&guard_bad, &receipt);
        assert!(r.known && !r.eligible);
    }
}
