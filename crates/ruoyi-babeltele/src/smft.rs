//! 语义默克尔折叠树（SMFT, Semantic Merkle Folding Tree）。
//!
//! 活跃前沿保持原始内容；溢出的历史被编译为 `T1` 摘要块，多个 T1 折叠为 `T2`，
//! 多个 T2 折叠为 `T3`；原始文本保存在冷存储，可经 `dereference(id)` 无损取回。

use crate::compiler::{Tier, compile};
use crate::fidelity::est_tokens;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmftBlock {
    pub id: String,
    pub level: u8,
    pub digest: String,
    pub children: Vec<String>,
    pub raw_ref: Option<String>,
    pub tokens: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmftSnapshot {
    pub frontier: Vec<SmftBlock>,
    pub folded: Vec<SmftBlock>,
    pub cold_blocks: usize,
    pub total_tokens: u64,
}

#[derive(Debug, Default)]
pub struct SmftStore {
    blocks: HashMap<String, SmftBlock>,
    frontier: Vec<String>,
    folded: Vec<String>,
    cold: HashMap<String, String>,
    seq: u64,
    t1_fold_threshold: usize,
    t2_fold_threshold: usize,
}

impl SmftStore {
    pub fn new() -> Self {
        Self {
            t1_fold_threshold: 8,
            t2_fold_threshold: 3,
            ..Default::default()
        }
    }

    fn next_id(&mut self, level: u8) -> String {
        self.seq += 1;
        format!("T{level}-{:04}", self.seq)
    }

    /// 把一段原始消息折叠为 T1 摘要块；原文进入冷存储，可通过 id 无损取回。
    pub fn push_t1(&mut self, raw_text: &str, tier: Tier) -> SmftBlock {
        let digest = compile(raw_text, tier);
        let id = self.next_id(1);
        let raw_hash = sha256_hex(raw_text.as_bytes());
        let block = SmftBlock {
            id: id.clone(),
            level: 1,
            digest,
            children: vec![],
            raw_ref: Some(raw_hash.clone()),
            tokens: est_tokens(raw_text) as u64,
            created_at: now_string(),
        };
        self.cold.insert(raw_hash, raw_text.to_string());
        self.cold.insert(id.clone(), raw_text.to_string());
        self.blocks.insert(id.clone(), block.clone());
        self.frontier.push(id);
        self.maybe_fold();
        block
    }

    fn maybe_fold(&mut self) {
        // T1 数量超过阈值 -> 最旧的 4 个折叠为 T2
        loop {
            let t1_frontier: Vec<String> = self
                .frontier
                .iter()
                .filter(|id| self.blocks.get(*id).map(|b| b.level == 1).unwrap_or(false))
                .cloned()
                .collect();
            if t1_frontier.len() <= self.t1_fold_threshold {
                break;
            }
            let group: Vec<String> = t1_frontier.into_iter().take(4).collect();
            self.merge(&group, 2);
        }
        // T2 数量超过阈值 -> 折叠为 T3
        loop {
            let t2_frontier: Vec<String> = self
                .frontier
                .iter()
                .filter(|id| self.blocks.get(*id).map(|b| b.level == 2).unwrap_or(false))
                .cloned()
                .collect();
            if t2_frontier.len() <= self.t2_fold_threshold {
                break;
            }
            let group: Vec<String> = t2_frontier
                .into_iter()
                .take(self.t2_fold_threshold + 1)
                .collect();
            self.merge(&group, 3);
        }
    }

    fn merge(&mut self, group: &[String], level: u8) {
        let mut digest_parts: Vec<String> = Vec::new();
        let mut tokens = 0u64;
        for id in group {
            if let Some(b) = self.blocks.get(id) {
                digest_parts.push(format!("[{}]{}", b.id, b.digest));
                tokens += b.tokens;
            }
        }
        let merged_digest = compile(&digest_parts.join("\n"), Tier::L3);
        let id = self.next_id(level);
        let block = SmftBlock {
            id: id.clone(),
            level,
            digest: merged_digest,
            children: group.to_vec(),
            raw_ref: None,
            tokens,
            created_at: now_string(),
        };
        for child in group {
            self.frontier.retain(|x| x != child);
            if !self.folded.contains(child) {
                self.folded.push(child.clone());
            }
        }
        self.blocks.insert(id.clone(), block);
        self.frontier.push(id);
    }

    /// 无损解引用：按块 id 或原始哈希取回原文。
    pub fn dereference(&self, id: &str) -> Option<&str> {
        if let Some(raw) = self.cold.get(id) {
            return Some(raw.as_str());
        }
        let block = self.blocks.get(id)?;
        block
            .raw_ref
            .as_deref()
            .and_then(|h| self.cold.get(h).map(|s| s.as_str()))
    }

    pub fn snapshot(&self) -> SmftSnapshot {
        let frontier: Vec<SmftBlock> = self
            .frontier
            .iter()
            .filter_map(|id| self.blocks.get(id).cloned())
            .collect();
        let folded: Vec<SmftBlock> = self
            .folded
            .iter()
            .filter_map(|id| self.blocks.get(id).cloned())
            .collect();
        let total_tokens = self
            .frontier
            .iter()
            .filter_map(|id| self.blocks.get(id))
            .map(|b| b.tokens)
            .sum();
        SmftSnapshot {
            frontier,
            folded,
            cold_blocks: self.cold.len(),
            total_tokens,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_and_dereferences_losslessly() {
        let mut store = SmftStore::new();
        let mut first_id = String::new();
        for i in 0..12 {
            let raw = format!(
                "请检查目标 http://10.0.0.{i}:8080/api 是否存在未授权访问漏洞，并且记录证据 {i}。"
            );
            let b = store.push_t1(&raw, Tier::L2);
            if i == 0 {
                first_id = b.id.clone();
            }
        }
        let snap = store.snapshot();
        assert!(
            snap.frontier.iter().any(|b| b.level == 2),
            "expected T2 block on frontier"
        );
        assert!(
            snap.folded.iter().any(|b| b.level == 1),
            "expected folded T1 blocks"
        );
        assert_eq!(
            store
                .dereference(&first_id)
                .unwrap()
                .contains("10.0.0.0:8080"),
            true
        );
    }
}
