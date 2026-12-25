//! 扩展领域模型（平台化能力：附件/流量/审批/凭据/约束/Program Profile/公司范围/模板/活动/复测/LLM 记录/技能/MCP/自定义工具/通知/情报/知识库）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Artifact {
    pub artifact_id: i64,
    pub task_id: i64,
    pub finding_id: Option<i64>,
    pub filename: String,
    pub stored_path: String,
    pub content_type: String,
    pub size: i64,
    pub sha256: String,
    /// screenshot | sample | log | file
    pub kind: String,
    pub create_by: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct TrafficRecord {
    pub traffic_id: i64,
    pub task_id: i64,
    pub session: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    pub status_code: i64,
    pub req_headers: String,
    pub req_body: String,
    pub resp_headers: String,
    pub resp_body: String,
    pub resp_sha256: String,
    pub elapsed_ms: i64,
    /// native_http | harness | replay
    pub source: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct FindingTrafficBinding {
    pub binding_id: i64,
    pub finding_id: i64,
    pub task_id: i64,
    pub traffic_id: i64,
    pub note: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct InterceptPending {
    pub pending_id: i64,
    pub task_id: i64,
    pub kind: String,
    pub payload: String,
    pub payload_hash: String,
    pub rule_id: i64,
    pub rule_name: String,
    /// rule | judge
    pub layer: String,
    pub action: String,
    /// pending | approved | rejected | consumed
    pub state: String,
    pub requested_by: String,
    pub decided_by: String,
    pub decide_remark: String,
    pub create_time: String,
    pub decided_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Credential {
    pub credential_id: i64,
    pub task_id: i64,
    pub name: String,
    pub role: String,
    pub username: String,
    /// 响应中始终脱敏；数据库存加密密文
    pub secret: String,
    pub login_url: String,
    pub status: String,
    pub remark: String,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Constraint {
    pub constraint_id: i64,
    pub task_id: i64,
    /// forbid | require | note
    pub kind: String,
    pub content: String,
    pub enabled: bool,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct ProgramProfile {
    pub profile_id: i64,
    pub task_id: i64,
    pub program_name: String,
    pub platform: String,
    pub allowed_hosts: Vec<String>,
    pub denied_hosts: Vec<String>,
    pub max_concurrent: i64,
    pub window_start: String,
    pub window_end: String,
    pub dry_run: bool,
    pub remark: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Company {
    pub company_id: i64,
    pub company_name: String,
    pub remark: String,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct CompanyScope {
    pub scope_id: i64,
    pub company_id: i64,
    pub target: String,
    pub scope_type: String,
    pub state: String,
    pub source: String,
    pub remark: String,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct TaskTemplate {
    pub template_id: i64,
    pub template_name: String,
    pub category: String,
    pub description: String,
    pub goal_template: String,
    pub target_template: String,
    pub mode: String,
    pub babel_tier: String,
    /// JSON 数组：Playbook 阶段（意图摘要列表）
    pub playbook: Vec<String>,
    pub builtin: bool,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Activity {
    pub activity_id: i64,
    pub task_id: i64,
    pub seq: i64,
    pub kind: String,
    pub actor: String,
    pub message: String,
    pub payload: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct FindingRetest {
    pub retest_id: i64,
    pub finding_id: i64,
    pub task_id: i64,
    pub status: String,
    pub evidence_level: String,
    pub note: String,
    pub create_by: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct LlmCall {
    pub call_id: i64,
    pub task_id: i64,
    pub agent: String,
    pub profile_id: i64,
    pub profile_name: String,
    pub model: String,
    pub status: String,
    pub error: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub total_tokens: i64,
    pub latency_ms: i64,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Skill {
    pub skill_id: i64,
    pub name: String,
    pub category: String,
    pub description: String,
    pub content: String,
    pub enabled: bool,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct McpServer {
    pub server_id: i64,
    pub name: String,
    /// stdio | http
    pub transport: String,
    pub command: String,
    pub args: String,
    pub url: String,
    pub headers: String,
    pub enabled: bool,
    pub status: String,
    pub last_check: String,
    pub tools: Vec<serde_json::Value>,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct CustomTool {
    pub tool_id: i64,
    pub name: String,
    pub description: String,
    /// http | script
    pub kind: String,
    pub definition: serde_json::Value,
    pub enabled: bool,
    pub create_time: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct NotifyChannel {
    pub channel_id: i64,
    pub name: String,
    /// webhook | feishu | dingtalk | wecom | email
    pub kind: String,
    pub config: serde_json::Value,
    pub enabled: bool,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct NotifyDelivery {
    pub delivery_id: i64,
    pub channel_id: i64,
    pub task_id: i64,
    pub title: String,
    pub content: String,
    /// sent | failed | queued
    pub status: String,
    pub error: String,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct VulnIntel {
    pub intel_id: i64,
    pub cve: String,
    pub title: String,
    pub severity: String,
    pub source: String,
    pub published: String,
    pub summary: String,
    pub poc_available: bool,
    pub create_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Knowledge {
    pub knowledge_id: i64,
    pub task_id: Option<i64>,
    pub title: String,
    pub content: String,
    pub tags: String,
    pub source: String,
    pub create_time: String,
    pub update_time: String,
}
