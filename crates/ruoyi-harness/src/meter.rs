//! Token 账本与成本估算：记录慢路径调用、GDR 命中、CCS 替换与节省量。

use ruoyi_core::time::now_string;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

impl Usage {
    pub fn new(prompt_tokens: u64, completion_tokens: u64) -> Self {
        Self {
            prompt_tokens,
            completion_tokens,
            total_tokens: prompt_tokens + completion_tokens,
        }
    }
    pub fn add(&mut self, other: &Usage) {
        self.prompt_tokens += other.prompt_tokens;
        self.completion_tokens += other.completion_tokens;
        self.total_tokens += other.total_tokens;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    /// slow_model_call | fast_substitution | tool_call | gdr_hit
    pub kind: String,
    pub label: String,
    pub tokens: u64,
    pub saved_tokens: u64,
    pub detail: String,
    pub at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenLedger {
    pub entries: Vec<LedgerEntry>,
    pub slow_model_calls: u64,
    pub slow_tokens: u64,
    pub fast_substitutions: u64,
    pub bypassed_slow_calls: u64,
    pub gdr_hits: u64,
    pub tool_calls: u64,
    pub saved_tokens: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    /// 无 GDR/CCS 时的慢路径 token 估算基线
    pub baseline_tokens: u64,
    /// 实际消耗（慢调用 + 快速路径选择器）token
    pub actual_tokens: u64,
    /// 最近一次慢路径调用的 token 数（CCS 替换节省估算基准，避免按累计值重复计费）
    #[serde(default)]
    pub last_slow_tokens: u64,
    /// 上下文瘦身节省的 token（工具回执截断，本会进入下一回合上下文）
    #[serde(default)]
    pub context_saved_tokens: u64,
    /// 历史工具输出折叠（SMFT）在慢调用提示词里省下的 token（按每次慢调用累计）
    #[serde(default)]
    pub prompt_saved_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostEstimate {
    pub model: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub prompt_cost_usd: f64,
    pub completion_cost_usd: f64,
    pub total_cost_usd: f64,
}

/// 每百万 token 参考价（美元）：(输入, 输出)。仅用于演示估算。
pub fn price_per_million(model: &str) -> (f64, f64) {
    let m = model.to_lowercase();
    if m.contains("mock") || m.is_empty() {
        (0.0, 0.0)
    } else if m.contains("deepseek") {
        (0.27, 1.10)
    } else if m.contains("claude") {
        (3.0, 15.0)
    } else if m.contains("gpt") {
        (2.5, 10.0)
    } else {
        (1.0, 3.0)
    }
}

impl TokenLedger {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, kind: &str, label: &str, tokens: u64, saved_tokens: u64, detail: &str) {
        let seq = self.entries.len() as u64 + 1;
        self.entries.push(LedgerEntry {
            seq,
            kind: kind.into(),
            label: label.into(),
            tokens,
            saved_tokens,
            detail: detail.into(),
            at: now_string(),
        });
    }

    /// 记录一次慢路径模型调用。
    pub fn record_slow_call(&mut self, label: &str, usage: Usage, detail: &str) {
        self.slow_model_calls += 1;
        self.slow_tokens += usage.total_tokens;
        self.last_slow_tokens = usage.total_tokens;
        self.prompt_tokens += usage.prompt_tokens;
        self.completion_tokens += usage.completion_tokens;
        self.actual_tokens += usage.total_tokens;
        self.baseline_tokens += usage.total_tokens;
        self.push("slow_model_call", label, usage.total_tokens, 0, detail);
    }

    /// 记录一次 CCS 快速替换：绕过了 1 次慢调用，估算节省 `saved_tokens`。
    pub fn record_substitution(&mut self, label: &str, saved_tokens: u64, detail: &str) {
        self.fast_substitutions += 1;
        self.bypassed_slow_calls += 1;
        self.saved_tokens += saved_tokens;
        self.baseline_tokens += saved_tokens;
        self.push("fast_substitution", label, 0, saved_tokens, detail);
    }

    /// 记录一次上下文瘦身（工具回执截断）：被截掉的文本本会进入下一回合上下文。
    pub fn record_context_trim(&mut self, label: &str, saved_tokens: u64, detail: &str) {
        if saved_tokens == 0 {
            return;
        }
        self.context_saved_tokens += saved_tokens;
        self.saved_tokens += saved_tokens;
        self.baseline_tokens += saved_tokens;
        self.push("context_trim", label, 0, saved_tokens, detail);
    }

    /// 记录一次上下文折叠（SMFT）在提示词里省下的 token：被折叠的历史工具输出
    /// 原本每回合都会随 transcript 重发，折叠后本轮少发 `saved_tokens`。
    pub fn record_prompt_saving(&mut self, label: &str, saved_tokens: u64, detail: &str) {
        if saved_tokens == 0 {
            return;
        }
        self.prompt_saved_tokens += saved_tokens;
        self.saved_tokens += saved_tokens;
        self.baseline_tokens += saved_tokens;
        self.push("prompt_fold", label, 0, saved_tokens, detail);
    }

    /// 记录一次 GDR 准入命中。
    pub fn record_gdr_hit(&mut self, label: &str, detail: &str) {
        self.gdr_hits += 1;
        self.push("gdr_hit", label, 0, 0, detail);
    }

    /// 记录一次工具执行。
    pub fn record_tool(&mut self, label: &str, detail: &str) {
        self.tool_calls += 1;
        self.push("tool_call", label, 0, 0, detail);
    }

    pub fn saving_ratio(&self) -> f64 {
        if self.baseline_tokens == 0 {
            0.0
        } else {
            (self.saved_tokens as f64 / self.baseline_tokens as f64 * 10000.0).round() / 10000.0
        }
    }

    pub fn cost_estimate(&self, model: &str) -> CostEstimate {
        let (pin, pout) = price_per_million(model);
        let prompt_cost = self.prompt_tokens as f64 / 1_000_000.0 * pin;
        let completion_cost = self.completion_tokens as f64 / 1_000_000.0 * pout;
        CostEstimate {
            model: model.to_string(),
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            prompt_cost_usd: (prompt_cost * 1_000_000.0).round() / 1_000_000.0,
            completion_cost_usd: (completion_cost * 1_000_000.0).round() / 1_000_000.0,
            total_cost_usd: ((prompt_cost + completion_cost) * 1_000_000.0).round() / 1_000_000.0,
        }
    }

    pub fn summary_json(&self, model: &str) -> serde_json::Value {
        serde_json::json!({
            "slow_model_calls": self.slow_model_calls,
            "slow_tokens": self.slow_tokens,
            "fast_substitutions": self.fast_substitutions,
            "bypassed_slow_calls": self.bypassed_slow_calls,
            "gdr_hits": self.gdr_hits,
            "tool_calls": self.tool_calls,
            "saved_tokens": self.saved_tokens,
            "last_slow_tokens": self.last_slow_tokens,
            "context_saved_tokens": self.context_saved_tokens,
            "prompt_saved_tokens": self.prompt_saved_tokens,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "baseline_tokens": self.baseline_tokens,
            "actual_tokens": self.actual_tokens,
            "saving_ratio": self.saving_ratio(),
            "cost": self.cost_estimate(model),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_tracks_savings() {
        let mut l = TokenLedger::new();
        l.record_slow_call("turn-1", Usage::new(900, 260), "slow");
        l.record_substitution("A", 1160, "ccs");
        l.record_substitution("B", 1160, "ccs");
        assert_eq!(l.slow_model_calls, 1);
        assert_eq!(l.fast_substitutions, 2);
        assert_eq!(l.saved_tokens, 2320);
        assert_eq!(l.baseline_tokens, 3480);
        assert!((l.saving_ratio() - 0.6667).abs() < 0.001);
        let cost = l.cost_estimate("deepseek-chat");
        assert!(cost.total_cost_usd > 0.0);
        assert_eq!(l.cost_estimate("mock-model").total_cost_usd, 0.0);
    }

    #[test]
    fn context_trim_counts_toward_saved_tokens() {
        let mut l = TokenLedger::new();
        l.record_slow_call("turn-1", Usage::new(1000, 200), "slow");
        assert_eq!(l.last_slow_tokens, 1200);
        l.record_context_trim("http_request", 800, "call-1");
        assert_eq!(l.context_saved_tokens, 800);
        assert_eq!(l.saved_tokens, 800);
        assert_eq!(l.baseline_tokens, 2000);
        // 0 节省不产生账本噪音
        l.record_context_trim("bash", 0, "call-2");
        assert_eq!(l.entries.len(), 2);
    }
}
