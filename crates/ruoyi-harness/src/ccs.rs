//! 认证回调替换（Certified Callback Substitution, CCS）——移植自 HarnessMM。
//!
//! CCS 用决策库中已存参数的原生工具调用替换「模型慢调用 + 工具调用」对，
//! 并签发 `certified-native-substitution/v1` 证书，把原生回执哈希与被绕过的
//! 慢回调 ID 绑定在一起，保证替换可审计、可复现。

use crate::gdr::Candidate;
use crate::guard::{Guard, Receipt};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

pub const CERT_SCHEMA: &str = "certified-native-substitution/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubstitutionCertificate {
    pub schema: String,
    pub bank_sha256: String,
    pub candidate_id: String,
    pub decision_id: String,
    pub bypassed_slow_callback_id: String,
    pub predecessor_callback_id: Option<String>,
    pub call_id: String,
    pub tool: String,
    pub arguments: Value,
    pub guard: Guard,
    pub native_receipt_sha256: String,
    pub native_result_sha256: String,
    pub native_action_hash: String,
    /// 反事实慢调用次数（本次替换绕过了 1 次慢模型调用）
    pub slow_counterfactual: u32,
    /// 慢路径干预次数（0 = 未发生回退）
    pub slow_intervention: u32,
    pub valid_substitution: bool,
    pub created_at: String,
}

#[derive(Debug)]
struct PendingSubstitution {
    candidate: Candidate,
    bank_sha256: String,
    decision_id: String,
    bypassed_slow_callback_id: String,
    predecessor_callback_id: Option<String>,
}

#[derive(Debug, Default)]
pub struct SubstitutionLedger {
    pending: HashMap<String, PendingSubstitution>,
    completed: HashSet<String>,
    certificates: Vec<SubstitutionCertificate>,
    slow_sequence: Vec<String>,
}

impl SubstitutionLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一次待验证的替换（对应 HarnessMM `jev/compiled-native-action`）。
    pub fn register(
        &mut self,
        call_id: &str,
        candidate: &Candidate,
        bank_sha256: &str,
        decision_id: &str,
        bypassed_slow_callback_id: &str,
    ) -> Result<(), String> {
        if self.pending.contains_key(call_id) || self.completed.contains(call_id) {
            return Err(format!(
                "duplicate compiled substitution for call {call_id}"
            ));
        }
        let predecessor = if candidate.after == "root" {
            None
        } else {
            Some(candidate.after.clone())
        };
        self.pending.insert(
            call_id.to_string(),
            PendingSubstitution {
                candidate: candidate.clone(),
                bank_sha256: bank_sha256.to_string(),
                decision_id: decision_id.to_string(),
                bypassed_slow_callback_id: bypassed_slow_callback_id.to_string(),
                predecessor_callback_id: predecessor,
            },
        );
        Ok(())
    }

    /// 观察工具回执并签发证书（对应 HarnessMM `observeTool`）。
    pub fn observe_tool(
        &mut self,
        call_id: &str,
        tool: &str,
        arguments: &Value,
        receipt: &Receipt,
    ) -> Result<SubstitutionCertificate, String> {
        let Some(item) = self.pending.remove(call_id) else {
            return Err(format!("no pending substitution for call {call_id}"));
        };
        if tool != item.candidate.tool {
            return Err(format!(
                "substitution tool mismatch: expected {}, got {tool}",
                item.candidate.tool
            ));
        }
        if arguments != &item.candidate.arguments {
            return Err("substitution arguments differ from stored candidate arguments".into());
        }
        if !receipt.executed {
            return Err("substitution receipt was not executed natively".into());
        }
        let native_action_hash = sha256_hex(
            serde_json::to_string(&json!([tool, arguments]))
                .unwrap_or_default()
                .as_bytes(),
        );
        let cert = SubstitutionCertificate {
            schema: CERT_SCHEMA.into(),
            bank_sha256: item.bank_sha256,
            candidate_id: item.candidate.label,
            decision_id: item.decision_id,
            bypassed_slow_callback_id: item.bypassed_slow_callback_id,
            predecessor_callback_id: item.predecessor_callback_id,
            call_id: call_id.to_string(),
            tool: tool.to_string(),
            arguments: arguments.clone(),
            guard: item.candidate.guard,
            native_receipt_sha256: receipt.native_result_sha256.clone(),
            native_result_sha256: receipt.native_result_sha256.clone(),
            native_action_hash,
            slow_counterfactual: 1,
            slow_intervention: 0,
            valid_substitution: true,
            created_at: now_string(),
        };
        self.completed.insert(call_id.to_string());
        self.certificates.push(cert.clone());
        Ok(cert)
    }

    pub fn record_slow_call(&mut self, attempt_id: &str) {
        self.slow_sequence.push(attempt_id.to_string());
    }

    pub fn certificates(&self) -> &[SubstitutionCertificate] {
        &self.certificates
    }

    pub fn slow_calls(&self) -> &[String] {
        &self.slow_sequence
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gdr::Candidate;
    use crate::guard::Guard;

    #[test]
    fn issues_certificate_for_matching_receipt() {
        let cand = Candidate {
            label: "A".into(),
            after: "root".into(),
            guard: Guard {
                return_code: Some(0),
                ..Default::default()
            },
            tool: "bash".into(),
            arguments: json!({"command": "echo ok"}),
            dependency_ids: vec![],
            expected_local_cost_tokens: 0,
            bypassable: true,
        };
        let mut ledger = SubstitutionLedger::new();
        ledger
            .register("call-2", &cand, "bankhash", "decision-1", "slow-1")
            .unwrap();
        let receipt = Receipt::new("call-2", "bash", &cand.arguments, 0, "ok", "", 4);
        let cert = ledger
            .observe_tool("call-2", "bash", &cand.arguments, &receipt)
            .unwrap();
        assert_eq!(cert.schema, CERT_SCHEMA);
        assert!(cert.valid_substitution);
        assert_eq!(cert.bypassed_slow_callback_id, "slow-1");
        assert_eq!(cert.native_receipt_sha256, receipt.native_result_sha256);
        assert_eq!(ledger.certificates().len(), 1);

        // 参数不一致必须拒绝签发
        ledger
            .register("call-3", &cand, "bankhash", "decision-2", "slow-2")
            .unwrap();
        let bad = ledger.observe_tool("call-3", "bash", &json!({"command": "rm -rf /"}), &receipt);
        assert!(bad.is_err());
    }
}
