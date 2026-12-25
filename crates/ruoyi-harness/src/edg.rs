//! 可执行决策图（Executable Decision Graph, EDG）——HarnessMM 核心抽象。
//!
//! 节点表示 harness 执行的操作（构造提示、调用模型、调用工具、守卫校验、压缩、结束）；
//! 有向边分两类：控制流边（下一步执行谁）与前置依赖边（依赖操作必须返回成功回执）。

use crate::guard::Guard;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    PromptConstruct,
    ModelCall,
    ToolCall,
    GuardCheck,
    Compact,
    Finish,
    Decision,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    ControlFlow,
    Prerequisite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<Guard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_ids: Vec<String>,
    #[serde(default)]
    pub expected_local_cost_tokens: u64,
    #[serde(default)]
    pub bypassable: bool,
}

impl DecisionNode {
    pub fn new(id: &str, label: &str, kind: NodeKind, operation: &str) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            kind,
            operation: operation.into(),
            tool: None,
            arguments: None,
            guard: None,
            after: None,
            dependency_ids: vec![],
            expected_local_cost_tokens: 0,
            bypassable: false,
        }
    }
    pub fn with_tool(mut self, tool: &str, arguments: Value) -> Self {
        self.tool = Some(tool.into());
        self.arguments = Some(arguments);
        self
    }
    pub fn with_guard(mut self, guard: Guard) -> Self {
        self.guard = Some(guard);
        self
    }
    pub fn with_after(mut self, after: &str) -> Self {
        self.after = Some(after.into());
        self
    }
    pub fn bypassable(mut self) -> Self {
        self.bypassable = true;
        self
    }
    pub fn with_cost(mut self, tokens: u64) -> Self {
        self.expected_local_cost_tokens = tokens;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutableDecisionGraph {
    pub name: String,
    pub revision: u32,
    pub nodes: Vec<DecisionNode>,
    pub edges: Vec<DecisionEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSummary {
    pub name: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub by_kind: HashMap<String, usize>,
    pub bypassable_nodes: Vec<String>,
    pub slow_path_estimated_tokens: u64,
    pub fast_path_estimated_tokens: u64,
}

impl ExecutableDecisionGraph {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            revision: 1,
            nodes: vec![],
            edges: vec![],
        }
    }

    pub fn add_node(&mut self, node: DecisionNode) -> &mut Self {
        self.nodes.push(node);
        self
    }

    pub fn add_edge(&mut self, from: &str, to: &str, kind: EdgeKind) -> &mut Self {
        self.edges.push(DecisionEdge {
            from: from.into(),
            to: to.into(),
            kind,
        });
        self
    }

    /// 校验：节点 id 唯一、边引用的节点存在、无自环、至少有一个 Finish 节点。
    pub fn validate(&self) -> Result<(), String> {
        let mut ids: HashSet<&str> = HashSet::new();
        for n in &self.nodes {
            if n.id.trim().is_empty() {
                return Err("node id must not be empty".into());
            }
            if !ids.insert(n.id.as_str()) {
                return Err(format!("duplicate node id: {}", n.id));
            }
        }
        if self.nodes.is_empty() {
            return Err("graph has no nodes".into());
        }
        if !self.nodes.iter().any(|n| n.kind == NodeKind::Finish) {
            return Err("graph requires at least one finish node".into());
        }
        for e in &self.edges {
            if e.from == e.to {
                return Err(format!("self-loop edge on {}", e.from));
            }
            if !ids.contains(e.from.as_str()) {
                return Err(format!("edge references unknown node: {}", e.from));
            }
            if !ids.contains(e.to.as_str()) {
                return Err(format!("edge references unknown node: {}", e.to));
            }
        }
        Ok(())
    }

    pub fn summary(&self) -> GraphSummary {
        let mut by_kind: HashMap<String, usize> = HashMap::new();
        let mut bypassable_nodes = Vec::new();
        let mut slow = 0u64;
        let mut fast = 0u64;
        for n in &self.nodes {
            let key = serde_json::to_value(&n.kind)
                .ok()
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown".into());
            *by_kind.entry(key).or_insert(0) += 1;
            if n.bypassable {
                bypassable_nodes.push(n.label.clone());
                fast += n.expected_local_cost_tokens;
            } else {
                slow += n.expected_local_cost_tokens;
            }
        }
        GraphSummary {
            name: self.name.clone(),
            node_count: self.nodes.len(),
            edge_count: self.edges.len(),
            by_kind,
            bypassable_nodes,
            slow_path_estimated_tokens: slow,
            fast_path_estimated_tokens: fast,
        }
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    pub fn summary_json(&self) -> Value {
        serde_json::to_value(self.summary()).unwrap_or(Value::Null)
    }
}

/// 构建 ruoyi 渗透测试 Agent Harness 的标准 EDG：
///
/// ```text
/// prompt -> model_decide -> tool_exec -> guard_receipt -> gdr_bank
///                ^                                            |  (有合格候选)
///                |                                            v
///                +---------- (无候选/守卫未知) <---------- ccs_substitute -> guard_verify -> tool_exec
///                |-- context_edit (模型自控上下文) --> model_decide
///                +-- report_write (中文报告/漏洞详情) --> finish
/// ```
pub fn build_pentest_harness_graph() -> ExecutableDecisionGraph {
    let mut g = ExecutableDecisionGraph::new("ruoyi-pentest-harness");
    g.add_node(DecisionNode::new(
        "prompt",
        "构造极简运行时提示",
        NodeKind::PromptConstruct,
        "渲染 FreeHand 风格约 200 词运行时说明，声明唯一 bash 工具与可编辑上下文文件",
    ));
    g.add_node(
        DecisionNode::new(
            "model_decide",
            "模型决策（慢路径）",
            NodeKind::ModelCall,
            "调用模型：决定下一步 bash 调用或直接给出最终答复；可内联 <CHISEL_PLAN> 决策库",
        )
        .with_cost(1600),
    );
    g.add_node(
        DecisionNode::new(
            "tool_exec",
            "执行 bash 工具",
            NodeKind::ToolCall,
            "执行唯一工具 bash，返回原生回执（return_code/stdout/stderr/sha256）",
        )
        .with_tool("bash", json!({ "command": "…" }))
        .with_cost(40),
    );
    g.add_node(
        DecisionNode::new(
            "guard_receipt",
            "校验原生回执守卫",
            NodeKind::GuardCheck,
            "确定性求值 return_code/stdout_contains/stdout_equals/stderr_empty/json_equals",
        )
        .with_after("tool_exec"),
    );
    g.add_node(
        DecisionNode::new(
            "gdr_bank",
            "GDR 守卫决策复用",
            NodeKind::Decision,
            "评估决策库候选：前置回执满足守卫、依赖已完成、净节省 > 1024 token 才准入",
        )
        .with_after("guard_receipt")
        .bypassable(),
    );
    g.add_node(
        DecisionNode::new(
            "ccs_substitute",
            "CCS 认证回调替换",
            NodeKind::ToolCall,
            "用已存参数直接执行工具调用，跳过被绕过的慢模型回调并签发替换证书",
        )
        .with_tool("bash", json!({ "command": "…" }))
        .with_after("gdr_bank")
        .bypassable(),
    );
    g.add_node(
        DecisionNode::new(
            "guard_verify",
            "复核替换回执并签发证书",
            NodeKind::GuardCheck,
            "校验工具名与参数逐字一致、回执哈希绑定，写入 certified-native-substitution/v1 证书",
        )
        .with_after("ccs_substitute"),
    );
    g.add_node(DecisionNode::new(
        "context_edit",
        "模型自控上下文",
        NodeKind::Compact,
        "模型可随时编辑 transcript 文件（删改/重排），运行时在下一回合重新加载；不做自动压缩",
    ));
    g.add_node(
        DecisionNode::new(
            "report_write",
            "中文报告与漏洞详情",
            NodeKind::ModelCall,
            "报告撰写与漏洞详情使用中文自然语言（BabelTele 通道豁免，NATURAL-ZH 档位）",
        )
        .with_cost(900),
    );
    g.add_node(DecisionNode::new(
        "finish",
        "结束回合",
        NodeKind::Finish,
        "输出最终答复，任务结束",
    ));

    g.add_edge("prompt", "model_decide", EdgeKind::ControlFlow);
    g.add_edge("model_decide", "tool_exec", EdgeKind::ControlFlow);
    g.add_edge("tool_exec", "guard_receipt", EdgeKind::Prerequisite);
    g.add_edge("guard_receipt", "gdr_bank", EdgeKind::ControlFlow);
    g.add_edge("gdr_bank", "ccs_substitute", EdgeKind::ControlFlow);
    g.add_edge("ccs_substitute", "guard_verify", EdgeKind::Prerequisite);
    g.add_edge("guard_verify", "tool_exec", EdgeKind::ControlFlow);
    g.add_edge("gdr_bank", "model_decide", EdgeKind::ControlFlow);
    g.add_edge("model_decide", "context_edit", EdgeKind::ControlFlow);
    g.add_edge("context_edit", "model_decide", EdgeKind::ControlFlow);
    g.add_edge("model_decide", "report_write", EdgeKind::ControlFlow);
    g.add_edge("report_write", "finish", EdgeKind::ControlFlow);
    g.add_edge("model_decide", "finish", EdgeKind::ControlFlow);
    g
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_graph_is_valid() {
        let g = build_pentest_harness_graph();
        g.validate().expect("valid graph");
        let s = g.summary();
        assert!(s.node_count >= 9);
        assert!(s.bypassable_nodes.len() >= 2);
        assert!(s.slow_path_estimated_tokens > 0);
        let v = g.to_json();
        assert!(v.get("nodes").is_some());
    }

    #[test]
    fn invalid_edge_is_detected() {
        let mut g = ExecutableDecisionGraph::new("bad");
        g.add_node(DecisionNode::new("a", "a", NodeKind::Finish, "finish"));
        g.add_edge("a", "missing", EdgeKind::ControlFlow);
        assert!(g.validate().is_err());
    }
}
