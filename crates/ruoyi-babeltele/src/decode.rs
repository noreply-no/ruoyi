//! BabelTele 回译（近似中文，供人工复核，不用于对外文档）。

use crate::entity::find_decode_guard_spans;
use crate::lexicon::global;
use once_cell::sync::Lazy;
use regex::Regex;

static MULTI_SPACE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\s{2,}").unwrap());

/// 单字符/常见算子的人工回译表（优先于词表反向映射）。
const OP_DECODE: &[(&str, &str)] = &[
    ("<=>", "等价于"),
    ("=>", "因此"),
    ("->", "然后"),
    ("<-", "由于"),
    ("∧", "并且"),
    ("∨", "或者"),
    ("¬", "不要"),
    ("∀", "所有"),
    ("∃", "存在"),
    ("∅", "没有"),
    ("∈", "属于"),
    ("∉", "不属于"),
    ("≠", "不等于"),
    ("≤", "小于等于"),
    ("≥", "大于等于"),
    ("↑", "上升"),
    ("↓", "下降"),
    ("≈", "大约"),
    ("~", "大约"),
    ("IF", "如果"),
    ("THEN", "那么"),
    ("ELSE", "否则"),
];

/// 将 BabelTele 文本回译为可读中文近似文本。
pub fn decode(text: &str) -> String {
    let lex = global();
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        // 1. 保护硬事实
        let spans = find_decode_guard_spans(line);
        let mut slots: Vec<String> = Vec::with_capacity(spans.len());
        let mut protected = String::with_capacity(line.len() + 8);
        let mut cursor = 0usize;
        for sp in &spans {
            protected.push_str(&line[cursor..sp.start]);
            let key = format!("\u{1}{}\u{1}", slots.len());
            slots.push(sp.text.clone());
            protected.push_str(&key);
            cursor = sp.end;
        }
        protected.push_str(&line[cursor..]);

        let mut s = protected;

        // 2. 先做算子回译（长符号优先）
        let mut ops: Vec<&(&str, &str)> = OP_DECODE.iter().collect();
        ops.sort_by(|a, b| b.0.chars().count().cmp(&a.0.chars().count()));
        for (sym, zh) in ops {
            if sym.chars().all(|c| c.is_ascii_alphanumeric()) {
                s = replace_token_ci(&s, sym, zh);
            } else if s.contains(sym) {
                s = s.replace(sym, &format!(" {zh} "));
            }
        }

        // 3. 词表反向映射：按符号长度降序
        for (symbol, src) in &lex.back_sorted {
            if symbol.chars().count() < 2 || lex.decode_skip.contains(symbol) {
                continue;
            }
            if is_ascii_wordlike(symbol) {
                s = replace_token_ci(&s, symbol, src);
            } else if s.contains(symbol.as_str()) {
                s = s.replace(symbol.as_str(), &format!(" {src} "));
            }
        }

        // 4. 还原硬事实并整理空白
        for (i, val) in slots.iter().enumerate() {
            let key = format!("\u{1}{i}\u{1}");
            if s.contains(&key) {
                s = s.replace(&key, val);
            }
        }
        let s = MULTI_SPACE.replace_all(&s, " ").trim().to_string();
        out.push(s);
    }
    out.join("\n")
}

fn is_ascii_wordlike(s: &str) -> bool {
    s.is_ascii() && s.chars().any(|c| c.is_ascii_alphanumeric())
}

/// 仅按 ASCII 词边界做大小写不敏感替换（等价于 (?<![A-Za-z0-9_])sym(?![A-Za-z0-9_])）。
fn replace_token_ci(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let h_chars: Vec<char> = haystack.chars().collect();
    let n_chars: Vec<char> = needle.chars().collect();
    let n_lower: Vec<char> = needle.to_lowercase().chars().collect();
    let n_len = n_chars.len();
    let mut out = String::with_capacity(haystack.len() + 8);
    let mut i = 0usize;
    while i < h_chars.len() {
        if i + n_len <= h_chars.len() {
            let window: String = h_chars[i..i + n_len].iter().collect();
            let window_lower: Vec<char> = window.to_lowercase().chars().collect();
            let prev_ok = if i == 0 {
                true
            } else {
                let p = h_chars[i - 1];
                !(p.is_ascii_alphanumeric() || p == '_')
            };
            let next_ok = if i + n_len >= h_chars.len() {
                true
            } else {
                let nx = h_chars[i + n_len];
                !(nx.is_ascii_alphanumeric() || nx == '_')
            };
            if prev_ok && next_ok && window_lower == n_lower {
                out.push(' ');
                out.push_str(replacement);
                out.push(' ');
                i += n_len;
                continue;
            }
        }
        out.push(h_chars[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{Tier, compile};

    #[test]
    fn decode_roundtrip_is_readable() {
        let src = "请检查目标是否存在 SQL 注入，然后记录证据。";
        let bt = compile(src, Tier::L2);
        let back = decode(&bt);
        assert!(back.contains("SQL"), "back={back}");
        assert!(
            back.contains("检查") || back.contains("test"),
            "back={back}"
        );
    }
}
