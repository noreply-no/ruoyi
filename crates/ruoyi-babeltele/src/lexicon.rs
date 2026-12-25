//! 内置词表：从 BabelTele 官方 `lexicon.json` 内嵌加载，并预编译正则。
//!
//! 红线：不使用私有码本；只使用通识逻辑符号 + 保留头部词根的缩写。

use once_cell::sync::Lazy;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

const LEXICON_JSON: &str = include_str!("../assets/lexicon.json");

#[derive(Debug, Deserialize)]
struct RawLexicon {
    filler: Vec<String>,
    intent: Vec<(String, String)>,
    symbols: Vec<(String, String)>,
    abbrev: Vec<(String, String)>,
    #[serde(default)]
    decode_skip: Vec<String>,
}

/// 编译好的替换规则（源短语 -> 目标符号/缩写），按源长度降序。
#[derive(Debug, Clone)]
pub struct ReplaceRule {
    pub regex: Regex,
    pub dst: String,
    pub src: String,
}

pub struct Lexicon {
    pub filler: Vec<String>,
    pub mid_filler: Vec<String>,
    pub intent: Vec<ReplaceRule>,
    pub symbols: Vec<ReplaceRule>,
    pub abbrev: Vec<ReplaceRule>,
    pub decode_skip: HashSet<String>,
    /// 反向映射：BabelTele 符号/缩写 -> 中文原词（先出现者优先）
    pub back: HashMap<String, String>,
    /// 反向规则按符号长度降序
    pub back_sorted: Vec<(String, String)>,
}

pub fn normalize(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn build_rules(pairs: &[(String, String)]) -> Vec<ReplaceRule> {
    let mut sorted: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| (normalize(k), v.clone()))
        .collect();
    // 长短语优先，避免短词抢先替换破坏长词
    sorted.sort_by(|a, b| {
        b.0.chars()
            .count()
            .cmp(&a.0.chars().count())
            .then(a.0.cmp(&b.0))
    });
    sorted
        .into_iter()
        .filter_map(|(src, dst)| {
            if src.is_empty() {
                return None;
            }
            let regex = RegexBuilder::new(&regex::escape(&src))
                .case_insensitive(true)
                .build()
                .ok()?;
            Some(ReplaceRule { regex, dst, src })
        })
        .collect()
}

impl Lexicon {
    pub fn load() -> Self {
        let raw: RawLexicon =
            serde_json::from_str(LEXICON_JSON).expect("embedded lexicon.json valid");
        let mut filler: Vec<String> = raw.filler.iter().map(|f| normalize(f)).collect();
        filler.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()));
        filler.dedup();

        let mid_filler = vec![
            "帮我".to_string(),
            "麻烦你".to_string(),
            "麻烦您".to_string(),
            "麻烦".to_string(),
            "我想要".to_string(),
            "我想".to_string(),
            "劳驾".to_string(),
            "请问一下".to_string(),
            "请问".to_string(),
        ];

        let mut back: HashMap<String, String> = HashMap::new();
        for (k, v) in raw
            .intent
            .iter()
            .chain(raw.symbols.iter())
            .chain(raw.abbrev.iter())
        {
            back.entry(v.clone()).or_insert_with(|| normalize(k));
        }
        let mut back_sorted: Vec<(String, String)> =
            back.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        back_sorted.sort_by(|a, b| b.0.chars().count().cmp(&a.0.chars().count()));

        Self {
            filler,
            mid_filler,
            intent: build_rules(&raw.intent),
            symbols: build_rules(&raw.symbols),
            abbrev: build_rules(&raw.abbrev),
            decode_skip: raw.decode_skip.into_iter().collect(),
            back,
            back_sorted,
        }
    }

    pub fn stats(&self) -> LexiconStats {
        LexiconStats {
            filler: self.filler.len(),
            intent: self.intent.len(),
            symbols: self.symbols.len(),
            abbrev: self.abbrev.len(),
            decode_skip: self.decode_skip.len(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LexiconStats {
    pub filler: usize,
    pub intent: usize,
    pub symbols: usize,
    pub abbrev: usize,
    pub decode_skip: usize,
}

pub static LEXICON: Lazy<Lexicon> = Lazy::new(Lexicon::load);

pub fn global() -> &'static Lexicon {
    &LEXICON
}
