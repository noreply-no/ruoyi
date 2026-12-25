//! 守卫决策复用（Guarded Decision Reuse, GDR）——移植自 HarnessMM `sar_v2.mjs`。
//!
//! 模型在某次慢调用中「提前规划」一串带守卫条件的未来动作（决策库 DecisionBank）。
//! 后续每个回合先做确定性准入：
//! 1. 决策库必须有 >= 3 级字面未来回调链，且序列化体积 <= 8192 字节；
//! 2. 候选的前置回执必须存在且满足守卫（unknown 一律回退慢路径）；
//! 3. 依赖节点均已完成、前置回执非错误；
//! 4. 估算净节省 = 上次慢调用 token - 快速路径上界 > 1024 token。

use crate::guard::{GuardResult, Receipt, local_guard};
use ruoyi_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const GDR_DEPTH_MIN: usize = 3;
pub const GDR_BANK_MAX_BYTES: usize = 8192;
pub const NET_SAVING_THRESHOLD: u64 = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    /// 单字母标签 A..P
    pub label: String,
    /// 前置节点标签（"root" 或另一候选 label）
    pub after: String,
    pub guard: crate::guard::Guard,
    pub tool: String,
    pub arguments: Value,
    #[serde(default)]
    pub dependency_ids: Vec<String>,
    #[serde(default)]
    pub expected_local_cost_tokens: u64,
    #[serde(default)]
    pub bypassable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionBank {
    pub sha256: String,
    pub root_id: String,
    pub candidates: Vec<Candidate>,
}

impl DecisionBank {
    pub fn new(root_id: &str, candidates: Vec<Candidate>) -> Self {
        let body = serde_json::json!({ "root_id": root_id, "candidates": candidates });
        let sha256 = sha256_hex(serde_json::to_string(&body).unwrap_or_default().as_bytes());
        Self {
            sha256,
            root_id: root_id.to_string(),
            candidates,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BankAdmission {
    pub admitted: bool,
    pub depth: usize,
    pub bytes: usize,
    pub reason: String,
}

/// 决策库中从 root 出发的最长候选链深度。
pub fn chain_depth(bank: &DecisionBank) -> usize {
    fn depth(bank: &DecisionBank, after: &str, seen: &mut HashSet<String>) -> usize {
        if seen.contains(after) {
            return 0;
        }
        seen.insert(after.to_string());
        let mut best = 0usize;
        for c in bank.candidates.iter().filter(|c| c.after == after) {
            let d = 1 + depth(bank, &c.label, seen);
            if d > best {
                best = d;
            }
        }
        best
    }
    depth(bank, "root", &mut HashSet::new())
}

/// 决策库准入判定（移植 HarnessMM `prepare` 的 admitted 规则）。
pub fn admit_bank(bank: &DecisionBank) -> BankAdmission {
    let depth = chain_depth(bank);
    let bytes = serde_json::to_string(&bank.candidates)
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
    let admitted = depth >= GDR_DEPTH_MIN && bytes <= GDR_BANK_MAX_BYTES;
    let reason = if admitted {
        format!(
            "admitted: chain_depth={depth} >= {GDR_DEPTH_MIN}, bytes={bytes} <= {GDR_BANK_MAX_BYTES}"
        )
    } else if depth < GDR_DEPTH_MIN {
        format!(
            "rejected: chain_depth={depth} < {GDR_DEPTH_MIN} (need at least 3 literal future callbacks)"
        )
    } else {
        format!("rejected: bank bytes={bytes} > {GDR_BANK_MAX_BYTES}")
    };
    BankAdmission {
        admitted,
        depth,
        bytes,
        reason,
    }
}

/// 把决策库的 `root` 绑定到指定回执（通常是模型给出计划时的最新一次工具结果），
/// 返回重新计算 sha256 的新决策库。真实模型在任意回合都可能给出计划，若仍固定指向
/// 本轮运行的第一个回执，守卫几乎必然判否，GDR/CCS 永远不会命中。
pub fn rebind_root(bank: &DecisionBank, root_call_id: &str) -> DecisionBank {
    let candidates: Vec<Candidate> = bank
        .candidates
        .iter()
        .map(|c| {
            let mut c = c.clone();
            if c.after == "root" || c.after.is_empty() {
                c.after = root_call_id.to_string();
            }
            c
        })
        .collect();
    DecisionBank::new(root_call_id, candidates)
}

/// 找到候选的前置回执：`root` 取 receipts[0]；否则从后往前匹配 call_id 或其 `_label` 后缀。
pub fn receipt_for_predecessor<'a>(
    candidate: &Candidate,
    receipts: &'a [Receipt],
) -> Option<&'a Receipt> {
    if receipts.is_empty() {
        return None;
    }
    if candidate.after == "root" {
        return receipts.first();
    }
    let suffix = format!("_{}", candidate.after);
    for r in receipts.iter().rev() {
        if r.call_id == candidate.after || r.call_id.ends_with(&suffix) {
            return Some(r);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateEvaluation {
    pub label: String,
    pub known: bool,
    pub eligible: bool,
    pub reason: String,
    pub estimated_net_saving: i64,
    pub fast_upper: u64,
    pub fields: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GdrDecision {
    pub eligible: Vec<Candidate>,
    pub rejected: Vec<CandidateEvaluation>,
    pub threshold_tokens: u64,
    pub slow_tokens: u64,
}

/// 确定性准入（移植 `deterministicAdmission` 的简化版）。
pub fn evaluate_bank(
    bank: &DecisionBank,
    receipts: &[Receipt],
    slow_tokens: u64,
    done: &HashSet<String>,
) -> GdrDecision {
    let mut done_all: HashSet<String> = done.clone();
    done_all.insert("root".into());
    for r in receipts {
        done_all.insert(r.call_id.clone());
        if let Some(suffix) = r.call_id.rsplit('_').next() {
            done_all.insert(suffix.to_string());
        }
    }

    // 已消费的候选：回执 call_id 以 `_<label>` 结尾（例如 call-2_A）
    let consumed: HashSet<String> = receipts
        .iter()
        .filter_map(|r| {
            r.call_id
                .rsplit('_')
                .next()
                .filter(|s| s.len() == 1)
                .map(|s| s.to_string())
        })
        .collect();

    // 本地合法候选（守卫满足 + 依赖完成 + 未被消费）
    let mut locally_valid: Vec<&Candidate> = Vec::new();
    let mut checks: HashMap<String, (GuardResult, bool)> = HashMap::new();
    for c in &bank.candidates {
        if consumed.contains(&c.label) {
            checks.insert(
                c.label.clone(),
                (
                    GuardResult {
                        known: true,
                        eligible: false,
                        reason: "already_consumed".into(),
                        fields: Default::default(),
                    },
                    true,
                ),
            );
            continue;
        }
        let receipt = receipt_for_predecessor(c, receipts);
        let check = match receipt {
            Some(r) => local_guard(&c.guard, r),
            None => GuardResult {
                known: false,
                eligible: false,
                reason: "missing_receipt".into(),
                fields: Default::default(),
            },
        };
        let deps_ok = c.dependency_ids.iter().all(|id| done_all.contains(id));
        if check.known && check.eligible && deps_ok {
            locally_valid.push(c);
        }
        checks.insert(c.label.clone(), (check, deps_ok));
    }
    let deterministic = locally_valid.len() == 1;

    let mut eligible = Vec::new();
    let mut rejected = Vec::new();
    for c in &bank.candidates {
        let (check, deps_ok) = checks.get(&c.label).cloned().unwrap_or_else(|| {
            (
                GuardResult {
                    known: false,
                    eligible: false,
                    reason: "missing_check".into(),
                    fields: Default::default(),
                },
                false,
            )
        });
        let receipt = receipt_for_predecessor(c, receipts);
        let is_locally_valid = locally_valid.iter().any(|x| x.label == c.label);
        let fast_upper = if deterministic && is_locally_valid {
            0
        } else {
            c.expected_local_cost_tokens.max(256)
        };
        let net = slow_tokens as i64 - fast_upper as i64;
        let risk = receipt
            .map(|r| r.is_error || r.return_code != 0)
            .unwrap_or(false);
        let (admitted, reason) = if check.reason == "already_consumed" {
            (false, check.reason.clone())
        } else if !check.known {
            (false, check.reason.clone())
        } else if !check.eligible {
            (false, check.reason.clone())
        } else if !deps_ok {
            (false, "dependency_missing".to_string())
        } else if risk {
            (false, "native_error".to_string())
        } else if net <= NET_SAVING_THRESHOLD as i64 {
            (false, "net_saving_threshold".to_string())
        } else {
            (true, "admitted".to_string())
        };
        if admitted {
            eligible.push(c.clone());
        }
        rejected.push(CandidateEvaluation {
            label: c.label.clone(),
            known: check.known,
            eligible: admitted,
            reason,
            estimated_net_saving: net,
            fast_upper,
            fields: check.fields,
        });
    }
    GdrDecision {
        eligible,
        rejected,
        threshold_tokens: NET_SAVING_THRESHOLD,
        slow_tokens,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{Guard, Receipt};
    use serde_json::json;

    fn sample_bank() -> DecisionBank {
        let candidates = vec![
            Candidate {
                label: "A".into(),
                after: "root".into(),
                guard: Guard {
                    return_code: Some(0),
                    stdout_contains: Some("UP".into()),
                    ..Default::default()
                },
                tool: "bash".into(),
                arguments: json!({"command": "curl users"}),
                dependency_ids: vec![],
                expected_local_cost_tokens: 0,
                bypassable: true,
            },
            Candidate {
                label: "B".into(),
                after: "A".into(),
                guard: Guard {
                    return_code: Some(0),
                    stdout_contains: Some("ok".into()),
                    ..Default::default()
                },
                tool: "bash".into(),
                arguments: json!({"command": "echo ok"}),
                dependency_ids: vec![],
                expected_local_cost_tokens: 0,
                bypassable: true,
            },
            Candidate {
                label: "C".into(),
                after: "B".into(),
                guard: Guard {
                    return_code: Some(0),
                    ..Default::default()
                },
                tool: "bash".into(),
                arguments: json!({"command": "echo done"}),
                dependency_ids: vec![],
                expected_local_cost_tokens: 0,
                bypassable: true,
            },
        ];
        DecisionBank::new("root", candidates)
    }

    #[test]
    fn admission_requires_depth_and_size() {
        let bank = sample_bank();
        let adm = admit_bank(&bank);
        assert!(adm.admitted, "{}", adm.reason);
        assert_eq!(adm.depth, 3);
        let shallow = DecisionBank::new("root", bank.candidates[..2].to_vec());
        assert!(!admit_bank(&shallow).admitted);
    }

    #[test]
    fn eligible_candidate_is_admitted_when_net_saving_positive() {
        let bank = sample_bank();
        let receipt = Receipt::new(
            "call-1",
            "bash",
            &json!({}),
            0,
            "{\"status\":\"UP\"}",
            "",
            5,
        );
        let done = HashSet::new();
        let d = evaluate_bank(&bank, &[receipt], 1500, &done);
        assert_eq!(d.eligible.len(), 1);
        assert_eq!(d.eligible[0].label, "A");
        // 低 token 慢调用不满足净节省阈值
        let receipt2 = Receipt::new(
            "call-1",
            "bash",
            &json!({}),
            0,
            "{\"status\":\"UP\"}",
            "",
            5,
        );
        let d2 = evaluate_bank(&bank, &[receipt2], 500, &done);
        assert!(d2.eligible.is_empty());
        assert!(
            d2.rejected
                .iter()
                .any(|r| r.reason == "net_saving_threshold")
        );
    }
}
