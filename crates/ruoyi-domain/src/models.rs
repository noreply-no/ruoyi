//! 领域模型（JSON 字段使用若依风格 camelCase）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Task {
    pub task_id: i64,
    pub task_name: String,
    pub target: String,
    pub goal: String,
    /// 任务描述 / 测试对象与背景（可含上传附件绝对路径）
    pub description: String,
    /// pending | running | paused | completed | failed | stopped
    pub status: String,
    /// mock | llm
    pub mode: String,
    pub category: String,
    pub babel_tier: String,
    pub tokens_used: i64,
    pub saved_tokens: i64,
    pub finding_count: i64,
    pub asset_count: i64,
    pub progress: i64,
    pub create_by: String,
    pub create_time: String,
    pub update_time: String,
    pub remark: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Goal {
    pub goal_id: i64,
    pub task_id: i64,
    pub title: String,
    pub acceptance: String,
    /// pending | met | unmet
    pub status: String,
    pub goal_met: bool,
    pub sort: i64,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Intent {
    pub intent_id: i64,
    pub task_id: i64,
    pub summary: String,
    /// open | claimed | done | blocked | exhausted
    pub state: String,
    pub stop_reason: String,
    pub asset_ids: Vec<i64>,
    pub parents: Vec<i64>,
    pub yields: Vec<i64>,
    pub tokens: i64,
    pub worker: String,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Asset {
    pub asset_id: i64,
    pub task_id: i64,
    pub host: String,
    pub ip: String,
    pub port: i64,
    pub protocol: String,
    pub service: String,
    pub fingerprint: String,
    pub source: String,
    /// active | quarantined
    pub status: String,
    pub in_scope: bool,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Finding {
    pub finding_id: i64,
    pub task_id: i64,
    pub asset_id: i64,
    pub title: String,
    /// critical | high | medium | low | info
    pub severity: String,
    /// draft | confirmed | retested | false_positive
    pub status: String,
    /// L1 | L2 | L3 | L4
    pub evidence_level: String,
    pub cvss: f64,
    pub cwe: String,
    pub fingerprint: String,
    pub summary: String,
    /// 漏洞详情（中文自然语言，走 BabelTele 豁免通道）
    pub detail: String,
    /// 修复建议（中文）
    pub remediation: String,
    pub evidence_ids: Vec<i64>,
    pub create_by: String,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Evidence {
    pub evidence_id: i64,
    pub task_id: i64,
    #[serde(default)]
    pub finding_id: Option<i64>,
    /// http | command | screenshot | file
    pub kind: String,
    pub title: String,
    pub content: String,
    pub sha256: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct ScopeEntry {
    pub scope_id: i64,
    pub task_id: i64,
    pub target: String,
    /// host | cidr | domain | url
    pub scope_type: String,
    /// pending | approved | rejected | coverage
    pub state: String,
    /// manual | agent | auto
    pub source: String,
    pub remark: String,
    pub create_by: String,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct ScopeViolation {
    pub violation_id: i64,
    pub task_id: i64,
    pub host: String,
    pub reason: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct InterceptRule {
    pub rule_id: i64,
    #[serde(default)]
    pub task_id: Option<i64>,
    pub rule_name: String,
    /// command | http | asset | scope | tool_name
    pub rule_kind: String,
    pub pattern: String,
    /// block | ask | log | allow | judge
    pub action: String,
    pub enabled: bool,
    pub builtin: bool,
    pub remark: String,
    /// glob（`*` 通配，默认）| regex（正则）
    #[serde(default = "default_match_type")]
    pub match_type: String,
    /// 优先级：数字越大越先匹配（默认 50）
    #[serde(default = "default_priority")]
    pub priority: i64,
    /// 超时秒数（0=默认，仅展示/透传）
    #[serde(default)]
    pub timeout_seconds: i64,
    pub create_time: String,
    pub update_time: String,
}

fn default_match_type() -> String {
    "glob".into()
}

fn default_priority() -> i64 {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct AgentProfile {
    pub agent_id: i64,
    pub agent_key: String,
    pub agent_name: String,
    /// planner | worker | reporter | mainagent
    pub role: String,
    pub model: String,
    pub babel_tier: String,
    pub tools: Vec<String>,
    pub prompt: String,
    pub enabled: bool,
    pub description: String,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct LlmProfile {
    pub profile_id: i64,
    pub profile_name: String,
    pub base_url: String,
    /// 仅写入；响应中脱敏
    pub api_key: String,
    pub model: String,
    pub is_default: bool,
    pub status: String,
    pub remark: String,
    pub create_time: String,
    /// 协议族：openai / anthropic / openai-responses（对齐原版）
    pub format: String,
    /// 厂商预设 ID（llmpresets.id）
    pub preset_id: String,
    pub proxy: String,
    /// 单次回复输出上限（0=不发送）
    pub max_tokens: i64,
    /// 输出上限字段名（openai 推理模型用 max_completion_tokens）
    pub max_tokens_field: String,
    pub thinking_type: String,
    pub reasoning_effort: String,
    pub session_header_key: String,
    pub user_agent: String,
    pub strip_history_thinking: bool,
    /// Key 后四位提示（列表展示用，不明文）
    pub api_key_hint: String,
    pub vision_mode: String,
    pub vision: bool,
    pub vision_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Conversation {
    pub conversation_id: i64,
    #[serde(default)]
    pub task_id: Option<i64>,
    pub title: String,
    #[serde(default)]
    pub pinned: bool,
    pub create_by: String,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct ConversationMessage {
    pub message_id: i64,
    pub conversation_id: i64,
    pub sender: String,
    pub receiver: String,
    /// agent | report | finding_detail
    pub channel: String,
    pub tier: String,
    /// BabelTele 信封（完整 JSON）
    pub envelope: serde_json::Value,
    /// 解码后的展示文本
    pub content: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct HarnessRun {
    pub run_id: i64,
    pub task_id: i64,
    pub status: String,
    pub turns: i64,
    pub slow_model_calls: i64,
    pub fast_substitutions: i64,
    pub saved_tokens: i64,
    pub baseline_tokens: i64,
    pub actual_tokens: i64,
    pub saving_ratio: f64,
    pub model: String,
    pub transcript_path: String,
    /// 完整 RunReport（含 EDG、账本、证书）
    pub report_json: serde_json::Value,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct ReportRecord {
    pub report_id: i64,
    pub task_id: i64,
    pub title: String,
    /// 中文 Markdown 正文（自然语言豁免通道）
    pub content: String,
    /// draft | published
    pub status: String,
    pub finding_count: i64,
    pub risk_level: String,
    pub create_by: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct TokenUsageRecord {
    pub usage_id: i64,
    pub task_id: i64,
    pub agent: String,
    pub model: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub total_tokens: i64,
    pub saved_tokens: i64,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct BabelMessageRecord {
    pub message_id: i64,
    pub task_id: i64,
    pub sender: String,
    pub receiver: String,
    pub channel: String,
    pub tier: String,
    pub envelope: serde_json::Value,
    pub content: String,
    pub audit_passed: bool,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct FindingStats {
    pub total: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub info: i64,
}
