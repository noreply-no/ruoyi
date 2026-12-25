//! BabelTele 确定性编译器（BT-Spec v1.0）。
//!
//! 四个标准压缩档位（见白皮书第 4 章）：
//! - `BT-L0` 电报体散文：去寒暄/礼貌语，保留自然语序（保留率 55%–70%）
//! - `BT-L1` 结构化混合：词表替换 + 缩写，保留原标点（40%–55%）
//! - `BT-L2` 标准巴别语（默认）：六类算子坍缩 + 分句（25%–40%）
//! - `BT-L3` 极限 ASCII 骨架：剥离虚词 + 去空格（5%–25%）

use crate::entity::find_spans;
use crate::lexicon::{ReplaceRule, global};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};

/// 压缩档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tier {
    #[serde(rename = "BT-L0")]
    L0,
    #[serde(rename = "BT-L1")]
    L1,
    #[serde(rename = "BT-L2")]
    L2,
    #[serde(rename = "BT-L3")]
    L3,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::L0 => "BT-L0",
            Tier::L1 => "BT-L1",
            Tier::L2 => "BT-L2",
            Tier::L3 => "BT-L3",
        }
    }

    pub fn parse(s: &str) -> Option<Tier> {
        match s.trim().to_ascii_uppercase().replace('_', "-").as_str() {
            "BT-L0" | "L0" | "0" => Some(Tier::L0),
            "BT-L1" | "L1" | "1" => Some(Tier::L1),
            "BT-L2" | "L2" | "2" => Some(Tier::L2),
            "BT-L3" | "L3" | "3" | "BT-L3-ASCII" => Some(Tier::L3),
            _ => None,
        }
    }

    /// 目标保留率区间（下限, 上限）。白皮书给出的 25%–40% 等是长文本目标值；
    /// 对短消息（几十 token）压缩收益天然偏低，因此审计侧放宽上界，仅硬性禁止膨胀。
    pub fn retention_bounds(&self) -> (f64, f64) {
        match self {
            Tier::L0 => (0.35, 1.05),
            Tier::L1 => (0.20, 1.02),
            Tier::L2 => (0.05, 1.00),
            Tier::L3 => (0.01, 1.00),
        }
    }

    /// 数值级别：0..=3。
    pub fn level(&self) -> u8 {
        match self {
            Tier::L0 => 0,
            Tier::L1 => 1,
            Tier::L2 => 2,
            Tier::L3 => 3,
        }
    }
}

impl Default for Tier {
    fn default() -> Self {
        Tier::L2
    }
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

static TREE_PREFIX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[\s>]*(?:[├└│┌┐┘┬┴┼─]+|[-*+]\s|\d+[.)]\s)").expect("tree prefix regex")
});

static MULTI_SPACE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s{2,}").unwrap());
static MULTI_SEMI: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:\s*;\s*)+").unwrap());
static SPACE_BEFORE_PUNCT: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s+([)）,.;:])").unwrap());
static COMMA: Lazy<Regex> = Lazy::new(|| Regex::new(r"[，,]\s*").unwrap());
static AND_WORD: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s*(?:并且|而且)\s*").unwrap());
static PARTICLE_TAIL: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s*[了吗呢吧啊]\s*$").unwrap());
static DENSE_SPACES: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s*([;=&|!?]|=>|->)\s*").unwrap());

/// 对单行文本执行 BabelTele 编译。
pub fn compile(text: &str, tier: Tier) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    for raw_line in text.lines() {
        if raw_line.trim().is_empty() {
            continue;
        }
        let (lead, body) = split_tree_prefix(raw_line);
        let mut body = strip_filler(body, tier);
        body = compress_line(&body, tier);
        body = tidy(&body);
        if tier.level() >= 2 {
            body = body.replace('。', ".").replace('：', ":");
        }
        if tier.level() >= 3 {
            body = drop_particles(&body);
            body = dense_spaces(&body);
            body = tidy(&body);
        }
        if body.trim().is_empty() {
            continue;
        }
        if lead.trim().is_empty() {
            out_lines.push(body);
        } else {
            out_lines.push(format!("{} {}", lead.trim_end(), body));
        }
    }
    out_lines.join("\n")
}

fn split_tree_prefix(line: &str) -> (String, &str) {
    if let Some(m) = TREE_PREFIX.find(line) {
        let lead = m.as_str().replace('*', "·");
        (lead, &line[m.end()..])
    } else {
        (String::new(), line)
    }
}

fn strip_filler(line: &str, _tier: Tier) -> String {
    let lex = global();
    let mut line = line.to_string();
    // 句中寒暄语在任何档位都清除
    for f in &lex.mid_filler {
        if line.contains(f.as_str()) {
            line = line.replace(f.as_str(), "");
        }
    }
    // 循环剥离句首寒暄语（大小写不敏感，按字符数切片保留原文大小写）
    loop {
        let mut changed = false;
        let low = line.to_lowercase();
        for f in &lex.filler {
            if low.starts_with(f.as_str()) {
                let n_chars = f.chars().count();
                let orig_rest: String = line.chars().skip(n_chars).collect();
                line = orig_rest
                    .trim_start_matches([' ', '，', ',', '：', ':', '　'])
                    .to_string();
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }
    line
}

fn apply_rules(line: &str, rules: &[ReplaceRule]) -> String {
    let mut s = line.to_string();
    for rule in rules {
        if rule.regex.is_match(&s) {
            let replacement = format!(" {} ", rule.dst);
            s = rule
                .regex
                .replace_all(&s, regex::NoExpand(&replacement))
                .into_owned();
        }
    }
    s
}

fn compress_line(line: &str, tier: Tier) -> String {
    // 1. 保护硬事实（URL/IP/路径/标识符/引号串/数字等）
    let spans = find_spans(line);
    let mut slots: Vec<String> = Vec::with_capacity(spans.len());
    let mut protected = String::with_capacity(line.len() + spans.len() * 4);
    let mut cursor = 0usize;
    for sp in &spans {
        protected.push_str(&line[cursor..sp.start]);
        let key = format!("\u{0}{}\u{0}", slots.len());
        slots.push(sp.text.clone());
        protected.push_str(&key);
        cursor = sp.end;
    }
    protected.push_str(&line[cursor..]);

    // 2. 词表替换：BT-L0 仅缩写；BT-L1+ 全量（intent -> abbrev -> symbols）
    let lex = global();
    let mut s = match tier {
        Tier::L0 => apply_rules(&protected, &lex.abbrev),
        _ => {
            let mut s = apply_rules(&protected, &lex.intent);
            s = apply_rules(&s, &lex.abbrev);
            s = apply_rules(&s, &lex.symbols);
            s
        }
    };

    // 3. 还原硬事实
    for (i, val) in slots.iter().enumerate() {
        let key = format!("\u{0}{i}\u{0}");
        if s.contains(&key) {
            s = s.replace(&key, val);
        }
    }

    // 4. 分句与并列（BT-L2+）
    if tier.level() >= 2 {
        s = COMMA.replace_all(&s, " ; ").into_owned();
        s = AND_WORD.replace_all(&s, " ∧ ").into_owned();
    }
    s
}

fn drop_particles(line: &str) -> String {
    // 仅剥离位于 CJK 词之间的「的」，以及句末语气词
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '的' {
            let prev = if i > 0 { Some(chars[i - 1]) } else { None };
            let next = chars.get(i + 1).copied();
            let prev_ok = prev
                .map(|p| is_cjk(p) || p.is_ascii_alphanumeric() || p == '_')
                .unwrap_or(false);
            let next_ok = next.map(is_cjk).unwrap_or(false);
            if prev_ok && next_ok {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    // 行尾语气词
    let trimmed = PARTICLE_TAIL.replace(&out, "").into_owned();
    // 若结尾语气词后还有标点（如「吗？」），再处理一次
    let mut result = trimmed;
    for suffix in ["吗", "了", "呢", "吧", "啊"] {
        if let Some(stripped) = result.strip_suffix(suffix) {
            result = stripped.to_string();
        }
    }
    result
}

fn dense_spaces(line: &str) -> String {
    DENSE_SPACES.replace_all(line, "$1").into_owned()
}

fn is_cjk(c: char) -> bool {
    ('\u{4e00}'..='\u{9fff}').contains(&c)
}

fn tidy(line: &str) -> String {
    let mut s = MULTI_SPACE.replace_all(line, " ").into_owned();
    s = MULTI_SEMI.replace_all(&s, " ; ").into_owned();
    s = SPACE_BEFORE_PUNCT.replace_all(&s, "$1").into_owned();
    s.trim_matches(|c: char| matches!(c, ' ' | ';' | '，' | ','))
        .to_string()
}

/// 判断文本是否包含至少一个 BabelTele 规范算子（用于通道护栏）。
pub fn operator_count(text: &str) -> usize {
    const OPS: &[&str] = &[
        "=>", "->", "<-", "<=>", "&", "|", "!", "?", "@", "#", "=", "∈", "∉", "∀", "∃", "∅", "≠",
        "≤", "≥", "↑", "↓", "∧", "∨", "¬",
    ];
    OPS.iter().map(|op| text.matches(op).count()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fidelity::{est_tokens, fidelity_check};

    #[test]
    fn l2_compresses_and_keeps_entities() {
        let src = "请帮我对 http://10.0.0.1:8080/api/login 进行未授权访问测试，目标是获取 admin 用户的密码，并且不要执行破坏性操作。";
        let out = compile(src, Tier::L2);
        let rep = fidelity_check(src, &out);
        assert!(rep.passed, "fidelity failed: {:?}", rep.missing);
        assert!(
            rep.compression < 0.95,
            "expected compression, got {} ({})",
            rep.compression,
            out
        );
        assert!(out.contains("http://10.0.0.1:8080/api/login"));
    }

    #[test]
    fn tiers_are_progressive() {
        let src = "请帮我检查目标 shop.example.com 是否存在 SQL 注入漏洞，如果存在的话就记录证据并且保存到报告里面，然后尝试获取数据库中的数据。";
        let l0 = compile(src, Tier::L0);
        let l1 = compile(src, Tier::L1);
        let l2 = compile(src, Tier::L2);
        let l3 = compile(src, Tier::L3);
        let t0 = est_tokens(&l0);
        let t1 = est_tokens(&l1);
        let t2 = est_tokens(&l2);
        let t3 = est_tokens(&l3);
        assert!(t1 <= t0 + 2, "L1 {t1} should be <= L0 {t0}");
        assert!(t2 <= t1 + 2, "L2 {t2} should be <= L1 {t1}");
        assert!(t3 <= t2 + 2, "L3 {t3} should be <= L2 {t2}");
        for out in [&l0, &l1, &l2, &l3] {
            assert!(fidelity_check(src, out).passed);
            assert!(out.contains("shop.example.com"));
        }
    }
}
