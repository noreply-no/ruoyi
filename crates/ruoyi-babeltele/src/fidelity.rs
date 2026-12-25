//! 硬数据保真闸门与 BPE 近似 token 估算。

use crate::entity::extract_entities;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};

static CJK: Lazy<Regex> = Lazy::new(|| Regex::new(r"[\u{4e00}-\u{9fff}]").unwrap());
static LATIN: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z0-9_]+").unwrap());

/// 近似 token 估算（确定性、与 Python 参考实现一致）：
/// 每个 CJK 字符计 1 token，每个拉丁词/数字串计 1.3 token（向上取整）。
/// 标点与分隔符不计费，避免分句反而让密度指标变差。
pub fn est_tokens(text: &str) -> usize {
    let cjk = CJK.find_iter(text).count();
    let latin = LATIN.find_iter(text).count();
    cjk + ((latin as f64) * 1.3).ceil() as usize
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FidelityReport {
    pub entities_src: usize,
    pub entities_dst: usize,
    pub entity_retention: f64,
    pub missing: Vec<String>,
    pub added: Vec<String>,
    pub tokens_src: usize,
    pub tokens_dst: usize,
    pub compression: f64,
    pub chars_src: usize,
    pub chars_dst: usize,
    pub passed: bool,
}

/// 比较原文与压缩结果：硬数据实体保留率必须为 1.0 才通过。
pub fn fidelity_check(src: &str, dst: &str) -> FidelityReport {
    let src_ents = extract_entities(src, true);
    let dst_ents = extract_entities(dst, true);
    let missing: Vec<String> = src_ents
        .iter()
        .filter(|e| !dst_ents.iter().any(|d| d == *e))
        .cloned()
        .collect();
    let added: Vec<String> = dst_ents
        .iter()
        .filter(|e| !src_ents.iter().any(|d| d == *e))
        .cloned()
        .collect();
    let src_tok = est_tokens(src);
    let dst_tok = est_tokens(dst);
    let total = src_ents.len().max(1) as f64;
    let retention = 1.0 - (missing.len() as f64) / total;
    let retention = if src_ents.is_empty() { 1.0 } else { retention };
    FidelityReport {
        entities_src: src_ents.len(),
        entities_dst: dst_ents.len(),
        entity_retention: (retention * 1000.0).round() / 1000.0,
        passed: missing.is_empty(),
        missing: missing.into_iter().take(20).collect(),
        added: added.into_iter().take(20).collect(),
        tokens_src: src_tok,
        tokens_dst: dst_tok,
        compression: ((dst_tok as f64) / (src_tok.max(1) as f64) * 1000.0).round() / 1000.0,
        chars_src: src.chars().count(),
        chars_dst: dst.chars().count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_estimate_is_deterministic() {
        assert_eq!(est_tokens("你好"), 2);
        assert_eq!(est_tokens("SQL 注入"), 2 + 2); // SQL=1 词 *1.3 -> 2, 注入=2
    }

    #[test]
    fn fidelity_detects_missing_entity() {
        let src = "访问 http://a.example.com/login 端口 8080";
        let dst = "访问 端口 8080";
        let r = fidelity_check(src, dst);
        assert!(!r.passed);
        assert!(r.entity_retention < 1.0);
        assert!(r.missing.iter().any(|m| m.contains("http://")));
    }
}
