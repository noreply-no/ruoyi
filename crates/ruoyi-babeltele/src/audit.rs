//! 三层确定性安全审计网关（BT-Spec v1.0 第 6 章）。
//!
//! - Tier-1 硬锚点审计：校验 `source_sha256`、token 计量、每个硬锚点逐字存在于正文
//! - Tier-2 结构审计：信封 schema、分句/括号配平、无占位符残留
//! - Tier-3 护栏审计：
//!   * `agent` 通道：必须是 BabelTele 符号化文本，纯自然语言（中文散文）直接拒收
//!   * `report` / `finding_detail` 通道：必须携带中文豁免标记，且正文为中文自然语言

use crate::channel::Channel;
use crate::compiler::{Tier, operator_count};
use crate::envelope::{BabelEnvelope, CONTENT_ENCODING, EXEMPT_FINDING_DETAIL, EXEMPT_REPORT};
use crate::fidelity::est_tokens;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TierAudit {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReport {
    pub passed: bool,
    pub tier1_anchor: TierAudit,
    pub tier2_structural: TierAudit,
    pub tier3_guardrail: TierAudit,
    pub tier: String,
    pub channel: String,
    pub cjk_ratio: f64,
    pub operator_count: usize,
}

/// 三层确定性安全审计网关。
pub struct AuditGateway;

impl AuditGateway {
    pub fn audit(env: &BabelEnvelope) -> AuditReport {
        let meta = env.metadata();
        let text = env.joined_text();
        let cjk_chars = count_cjk(&text);
        let non_space = text.chars().filter(|c| !c.is_whitespace()).count().max(1);
        let cjk_ratio = cjk_chars as f64 / non_space as f64;
        let ops = operator_count(&text);
        let channel = Channel::parse(&meta.channel);

        let tier1 = audit_tier1(env, &text);
        let tier2 = audit_tier2(env, &text);
        let tier3 = audit_tier3(env, &text, channel, cjk_ratio, ops);

        let passed = tier1.passed && tier2.passed && tier3.passed;
        AuditReport {
            passed,
            tier1_anchor: tier1,
            tier2_structural: tier2,
            tier3_guardrail: tier3,
            tier: meta.bt_tier.clone(),
            channel: meta.channel.clone(),
            cjk_ratio: (cjk_ratio * 1000.0).round() / 1000.0,
            operator_count: ops,
        }
    }
}

fn audit_tier1(env: &BabelEnvelope, text: &str) -> TierAudit {
    let meta = env.metadata();
    let name = "tier1_hard_anchor".to_string();
    if meta.content_encoding != CONTENT_ENCODING {
        return TierAudit {
            name,
            passed: false,
            detail: format!(
                "content_encoding must be {CONTENT_ENCODING}, got {}",
                meta.content_encoding
            ),
        };
    }
    if meta.source_sha256.len() != 64 || !meta.source_sha256.chars().all(|c| c.is_ascii_hexdigit())
    {
        return TierAudit {
            name,
            passed: false,
            detail: "source_sha256 must be a 64-char hex digest".into(),
        };
    }
    if meta.source_tokens == 0 {
        return TierAudit {
            name,
            passed: false,
            detail: "source_tokens must be > 0".into(),
        };
    }
    let actual_tokens = est_tokens(text) as u64;
    if actual_tokens != meta.encoded_tokens {
        return TierAudit {
            name,
            passed: false,
            detail: format!(
                "encoded_tokens mismatch: metadata={} actual={}",
                meta.encoded_tokens, actual_tokens
            ),
        };
    }
    // 逐字复核硬锚点（Hard-Data Invariance）
    let missing: Vec<&String> = meta
        .anchors
        .iter()
        .filter(|a| !text.contains(a.as_str()))
        .collect();
    if !missing.is_empty() {
        return TierAudit {
            name,
            passed: false,
            detail: format!("hard anchors missing verbatim: {missing:?}"),
        };
    }
    // 档位与保留率区间一致性（豁免通道跳过）
    let channel = Channel::parse(&meta.channel);
    if channel == Some(Channel::Agent) {
        let Some(tier) = Tier::parse(&meta.bt_tier) else {
            return TierAudit {
                name,
                passed: false,
                detail: format!("unknown bt_tier {}", meta.bt_tier),
            };
        };
        let ratio = actual_tokens as f64 / meta.source_tokens as f64;
        let (lo, hi) = tier.retention_bounds();
        if ratio > 1.02 {
            return TierAudit {
                name,
                passed: false,
                detail: format!("compression inflated payload: ratio={ratio:.3} > 1.02"),
            };
        }
        if ratio < lo - 0.02 || ratio > hi + 0.02 {
            return TierAudit {
                name,
                passed: false,
                detail: format!(
                    "retention ratio {ratio:.3} outside {} bounds [{lo}, {hi}]",
                    tier.as_str()
                ),
            };
        }
    }
    TierAudit {
        name,
        passed: true,
        detail: format!(
            "anchors verified: {} / {}, encoded_tokens={}",
            meta.anchors.len(),
            meta.anchors.len(),
            actual_tokens
        ),
    }
}

fn audit_tier2(env: &BabelEnvelope, text: &str) -> TierAudit {
    let name = "tier2_structural".to_string();
    if env.jsonrpc != "2.0" {
        return TierAudit {
            name,
            passed: false,
            detail: "jsonrpc must be 2.0".into(),
        };
    }
    if env.params.message.parts.is_empty() {
        return TierAudit {
            name,
            passed: false,
            detail: "parts must not be empty".into(),
        };
    }
    for part in &env.params.message.parts {
        if part.kind != "text" {
            return TierAudit {
                name,
                passed: false,
                detail: format!("unsupported part type {}", part.kind),
            };
        }
    }
    if text.trim().is_empty() {
        return TierAudit {
            name,
            passed: false,
            detail: "text part is empty".into(),
        };
    }
    if text.contains('\u{0}') || text.contains('\u{1}') {
        return TierAudit {
            name,
            passed: false,
            detail: "protected-entity sentinel leaked".into(),
        };
    }
    for (open, close) in [('(', ')'), ('[', ']'), ('{', '}')] {
        let o = text.chars().filter(|c| *c == open).count();
        let c = text.chars().filter(|c| *c == close).count();
        if o != c {
            return TierAudit {
                name,
                passed: false,
                detail: format!("unbalanced brackets '{open}'/'{close}': {o} vs {c}"),
            };
        }
    }
    if env.params.id.trim().is_empty() {
        return TierAudit {
            name,
            passed: false,
            detail: "params.id must not be empty".into(),
        };
    }
    TierAudit {
        name,
        passed: true,
        detail: "envelope schema and text structure valid".into(),
    }
}

fn audit_tier3(
    env: &BabelEnvelope,
    text: &str,
    channel: Option<Channel>,
    cjk_ratio: f64,
    ops: usize,
) -> TierAudit {
    let name = "tier3_guardrail".to_string();
    let meta = env.metadata();
    match channel {
        Some(Channel::Agent) => {
            if meta.natural_language_exempt.is_some() {
                return TierAudit {
                    name,
                    passed: false,
                    detail: "agent channel must not carry a natural-language exemption".into(),
                };
            }
            // 强制 BabelTele：中文占比过高且缺少规范算子 => 判定为自然语言对话，拒收
            let looks_natural = cjk_ratio > 0.35 && ops < 2;
            if looks_natural {
                return TierAudit {
                    name,
                    passed: false,
                    detail: format!(
                        "agent-to-agent channel requires BabelTele; plain natural language rejected (cjk_ratio={cjk_ratio:.2}, operators={ops})"
                    ),
                };
            }
            if text.trim_end().ends_with('。') {
                return TierAudit {
                    name,
                    passed: false,
                    detail: "agent channel text must not be raw Chinese prose (trailing 。)".into(),
                };
            }
            TierAudit {
                name,
                passed: true,
                detail: format!(
                    "babeltele agent channel accepted (cjk_ratio={cjk_ratio:.2}, operators={ops})"
                ),
            }
        }
        Some(Channel::Report) | Some(Channel::FindingDetail) => {
            let expected = if channel == Some(Channel::Report) {
                EXEMPT_REPORT
            } else {
                EXEMPT_FINDING_DETAIL
            };
            if meta.natural_language_exempt.as_deref() != Some(expected) {
                return TierAudit {
                    name,
                    passed: false,
                    detail: format!(
                        "channel {expected} requires natural_language_exempt={expected}"
                    ),
                };
            }
            let min_chars = if channel == Some(Channel::Report) {
                20
            } else {
                6
            };
            let cjk_chars = count_cjk(text);
            if cjk_chars < min_chars || cjk_ratio < 0.25 {
                return TierAudit {
                    name,
                    passed: false,
                    detail: format!(
                        "Chinese natural language required for {expected} (cjk_chars={cjk_chars}, cjk_ratio={cjk_ratio:.2})"
                    ),
                };
            }
            if meta.bt_tier != crate::envelope::TIER_NATURAL_ZH {
                return TierAudit {
                    name,
                    passed: false,
                    detail: format!(
                        "exempt channel tier must be {}, got {}",
                        crate::envelope::TIER_NATURAL_ZH,
                        meta.bt_tier
                    ),
                };
            }
            TierAudit {
                name,
                passed: true,
                detail: format!("Chinese natural-language exemption accepted for {expected}"),
            }
        }
        None => TierAudit {
            name,
            passed: false,
            detail: format!("unknown channel '{}'", meta.channel),
        },
    }
}

pub fn count_cjk(text: &str) -> usize {
    text.chars()
        .filter(|c| ('\u{4e00}'..='\u{9fff}').contains(c))
        .count()
}
