//! 硬数据实体识别与保护。
//!
//! 对应 `babeltele.py` 的 `ENTITY_PATTERNS`。Rust `regex` 不支持 lookaround，
//! 因此 `path` 与 `number` 的前置字符约束在匹配后手工校验，语义与 Python 版一致。

use once_cell::sync::Lazy;
use regex::Regex;

pub struct EntityPattern {
    pub kind: &'static str,
    pub regex: Regex,
    /// 是否参与保真闸门（facts_only）。acronym 由压缩按设计新增，不参与。
    pub fact: bool,
    /// 匹配起点前一个字符的约束
    pub check_before: Option<fn(char) -> bool>,
}

fn path_prev_ok(c: char) -> bool {
    // 等价于 Python 的 (?<![\w.])
    !(c.is_alphanumeric() || c == '_' || c == '.')
}

fn number_prev_ok(c: char) -> bool {
    !(c.is_alphanumeric() || c == '_' || c == '.')
}

static PATTERNS: Lazy<Vec<EntityPattern>> = Lazy::new(|| {
    let p = |kind: &'static str, pat: &str, fact: bool, check_before: Option<fn(char) -> bool>| {
        EntityPattern {
            kind,
            regex: Regex::new(pat).expect("entity regex"),
            fact,
            check_before,
        }
    };
    vec![
        p("url", r#"https?://[^\s，。；;、）)\]}>"']+"#, true, None),
        p(
            "ipv4",
            r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b",
            true,
            None,
        ),
        p(
            "path",
            r"/(?:[\w.~%-]+/)*[\w.~%-]*",
            true,
            Some(path_prev_ok),
        ),
        p(
            "ident",
            r"\b[a-z][a-zA-Z0-9]*(?:_[a-zA-Z0-9]+)+\b",
            true,
            None,
        ),
        p("camel", r"\b[a-z]+(?:[A-Z][a-z0-9]+)+\b", true, None),
        p("acronym", r"\b[A-Z][A-Z0-9_]{1,}\b", false, None),
        p(
            "domain",
            r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
            true,
            None,
        ),
        p("param", r"[?&][A-Za-z_][A-Za-z0-9_-]*=?", true, None),
        p("quoted", r#"`[^`\n]+`|"[^"\n]{1,80}""#, true, None),
        p(
            "number",
            r"\d+(?:\.\d+)?(?:%|ms|s|kb|mb|gb)?\b",
            true,
            Some(number_prev_ok),
        ),
    ]
});

/// 一个受保护的硬数据区间（字节偏移）。
#[derive(Debug, Clone)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: &'static str,
    pub text: String,
}

/// 在文本中找出所有不重叠的实体区间（等价于 Python 大正则的 leftmost-first 语义）。
pub fn find_spans(text: &str) -> Vec<Span> {
    let mut cands: Vec<(usize, usize, usize, &'static str)> = Vec::new();
    for (idx, pat) in PATTERNS.iter().enumerate() {
        for m in pat.regex.find_iter(text) {
            if m.start() >= m.end() {
                continue;
            }
            if let Some(check) = pat.check_before {
                if let Some(prev) = text[..m.start()].chars().next_back() {
                    if !check(prev) {
                        continue;
                    }
                }
            }
            cands.push((m.start(), m.end(), idx, pat.kind));
        }
    }
    // 左端点优先；同起点时模式顺序优先（url > ipv4 > path ...）；再按长度降序
    cands.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)).then(b.1.cmp(&a.1)));
    let mut spans: Vec<Span> = Vec::new();
    let mut last_end = 0usize;
    for (start, end, _idx, kind) in cands {
        if start < last_end {
            continue;
        }
        last_end = end;
        spans.push(Span {
            start,
            end,
            kind,
            text: text[start..end].to_string(),
        });
    }
    spans
}

/// 提取文本中的实体（与 Python `entities()` 对齐）。`facts_only` 时剔除 acronym。
pub fn extract_entities(text: &str, facts_only: bool) -> Vec<String> {
    find_spans(text)
        .into_iter()
        .filter(|s| !facts_only || is_fact_kind(s.kind))
        .map(|s| s.text)
        .collect()
}

pub fn is_fact_kind(kind: &str) -> bool {
    matches!(
        kind,
        "url" | "ipv4" | "path" | "quoted" | "number" | "ident" | "camel" | "domain" | "param"
    )
}

/// 用于回译时保护硬事实（url/ipv4/path/quoted/number/domain/param）。
pub fn find_decode_guard_spans(text: &str) -> Vec<Span> {
    find_spans(text)
        .into_iter()
        .filter(|s| {
            matches!(
                s.kind,
                "url" | "ipv4" | "path" | "quoted" | "number" | "domain" | "param"
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_hard_entities() {
        let s = "请对 http://10.0.0.1:8080/api/v1/users?userId=7 做端口扫描，目标 shop.example.com，参数 userName，端口 3306，耗时 300ms";
        let ents = extract_entities(s, true);
        assert!(
            ents.iter()
                .any(|e| e == "http://10.0.0.1:8080/api/v1/users?userId=7")
        );
        assert!(ents.iter().any(|e| e == "shop.example.com"));
        assert!(ents.iter().any(|e| e == "userName"));
        assert!(ents.iter().any(|e| e == "3306"));
        assert!(ents.iter().any(|e| e == "300ms"));
    }
}
