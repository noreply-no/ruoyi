//! 扩展 Agent 工具集（对齐原版 工具目录）：任务/目标/意图/提示/约束、事实与漏洞
//! 工作流、图谱节点/摘要、证据附件、公司范围、以及其余分组（见 `agent_tools_ext2.rs`）。
//!
//! 所有实现都直接读写真实数据库/文件系统/运行时状态，不使用占位桩。

use super::*;
use ruoyi_domain::{Goal, Task};

pub(super) fn arr_str(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn arr_i64(args: &Value, key: &str) -> Vec<i64> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_i64()
                        .or_else(|| x.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn opt_i64(args: &Value, key: &str) -> Option<i64> {
    args.get(key).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })
}

pub(super) fn a_bool(args: &Value, key: &str) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

pub(super) fn a_limit(args: &Value, default: i64, max: i64) -> i64 {
    let v = a_i64(args, "limit");
    if v <= 0 {
        default.clamp(1, max)
    } else {
        v.clamp(1, max)
    }
}

pub(super) fn parse_json_col(v: &Value) -> Value {
    match v {
        Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| json!({})),
        other => other.clone(),
    }
}

/// 全部扩展工具 schema（与 `dispatch_ext` 一一对应）。
pub(super) fn extra_tool_specs() -> Vec<Value> {
    vec![
        // ---------------- 任务 / 目标 / 意图 / 提示 / 约束 ----------------
        tool(
            "list_tasks",
            "List tasks (id/name/target/goal/status/counts) with optional status/keyword filter.",
            json!({"status": {"type": "string"}, "keyword": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "pause_task",
            "Pause a task (defaults to the current task) and pause its running engine.",
            json!({"task_id": {"type": "integer"}, "reason": {"type": "string"}}),
            &[],
        ),
        tool(
            "spawn_task",
            "Create a child task linked to the current task (parent_task_id) with target and goal; returns the new taskId. Optional source_task_ids (max 8) makes the new task inherit those tasks read-only.",
            json!({"target": {"type": "string"}, "goal": {"type": "string"}, "task_name": {"type": "string"}, "mode": {"type": "string"}, "description": {"type": "string"}, "source_task_ids": {"type": "array", "items": {"type": "integer"}, "description": "可选：只读继承的来源任务 id 列表(最多 8 个)，新任务可只读引用这些任务已探明的资产/结论作为起点。"}}),
            &["target", "goal"],
        ),
        tool(
            "set_goals",
            "Set/replace the task goals (title + optional acceptance criteria). Goals are also mirrored into the exploration graph.",
            json!({"goals": {"type": "array", "items": {"oneOf": [{"type": "string"}, {"type": "object"}]}}, "replace": {"type": "boolean"}}),
            &["goals"],
        ),
        tool(
            "list_goals",
            "List the task goals with status/goalMet and the goal-gate evaluation.",
            json!({}),
            &[],
        ),
        tool(
            "prove_goal",
            "Prove a goal is met by linking evidence node(s) (fact/finding) to the goal; goals with acceptance criteria require per-criterion proofs pointing at high/critical findings.",
            json!({"goal_id": {"type": "integer"}, "evidence_id": {"type": "integer"}, "reason": {"type": "string"}, "proofs": {"type": "array", "items": {"type": "object"}}}),
            &["goal_id"],
        ),
        tool(
            "goal_met",
            "Finish the whole task: only allowed when every goal is met; marks the task completed with the given reason.",
            json!({"reason": {"type": "string"}}),
            &["reason"],
        ),
        tool(
            "retire_intent",
            "Retire queued (open) intents with a reason so workers never pick them up; supports superseded_by for duplicate intents.",
            json!({"ids": {"type": "array", "items": {"type": "integer"}}, "reason": {"type": "string"}, "superseded_by": {"type": "array", "items": {"type": "integer"}}}),
            &["ids", "reason"],
        ),
        tool(
            "kill_work",
            "Stop a running/queued intent (worker work); marks it stopped with the reason.",
            json!({"intent_id": {"type": "integer"}, "reason": {"type": "string"}}),
            &["intent_id"],
        ),
        tool(
            "steer_work",
            "Inject a mid-run course correction into a running intent (the worker reads it before its next action).",
            json!({"intent_id": {"type": "integer"}, "message": {"type": "string"}, "instruction": {"type": "string"}}),
            &["intent_id"],
        ),
        tool(
            "add_hint",
            "Attach a strategic hint to the task so the planner/workers read it on the next round.",
            json!({"content": {"type": "string"}, "kind": {"type": "string"}}),
            &["content"],
        ),
        tool(
            "add_task_hint",
            "Add a task-level hint visible to all agents of this task.",
            json!({"content": {"type": "string"}, "kind": {"type": "string"}, "task_id": {"type": "integer"}}),
            &["content"],
        ),
        tool(
            "set_constraints",
            "Set task constraints (kind/content) that restrict planning and execution.",
            json!({"constraints": {"type": "array", "items": {"oneOf": [{"type": "string"}, {"type": "object"}]}}, "replace": {"type": "boolean"}}),
            &["constraints"],
        ),
        // ---------------- 事实 / 漏洞 / 复测 / 流量绑定 ----------------
        tool(
            "list_findings",
            "List findings of this task with optional severity/status filter.",
            json!({"severity": {"type": "string"}, "status": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "list_task_findings",
            "List findings of a task (defaults to the current task).",
            json!({"task_id": {"type": "integer"}, "severity": {"type": "string"}, "status": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "list_facts",
            "List recorded facts (evidence kind=fact) of this task.",
            json!({"limit": {"type": "integer"}, "keyword": {"type": "string"}}),
            &[],
        ),
        tool(
            "audit_finding",
            "Audit a finding before reporting/closing: returns pass/fail/needs_human with missing items (evidence gate, bound traffic, summary/detail, CVSS, CWE).",
            json!({"finding_id": {"type": "integer"}}),
            &["finding_id"],
        ),
        tool(
            "triage_finding",
            "Triage a finding: adjust severity/status with a note and record the decision in activity log.",
            json!({"finding_id": {"type": "integer"}, "severity": {"type": "string"}, "status": {"type": "string"}, "note": {"type": "string"}}),
            &["finding_id"],
        ),
        tool(
            "evidence_check",
            "Check the evidence gate for a finding: required vs current evidence level, linked evidence count, proof traffic count, missing items.",
            json!({"finding_id": {"type": "integer"}}),
            &["finding_id"],
        ),
        tool(
            "validate_finding",
            "Validate finding severity/evidence-level combination (by finding_id or explicit fields).",
            json!({"finding_id": {"type": "integer"}, "severity": {"type": "string"}, "evidence_level": {"type": "string"}}),
            &[],
        ),
        tool(
            "record_finding_retest_result",
            "Record a retest result for a finding (status/evidence_level/note) and sync the finding status/evidence level.",
            json!({"finding_id": {"type": "integer"}, "status": {"type": "string"}, "evidence_level": {"type": "string"}, "note": {"type": "string"}}),
            &["finding_id"],
        ),
        tool(
            "get_finding_retest_context",
            "Get everything needed to retest a finding: finding detail, retest history, bound traffic, linked evidence.",
            json!({"finding_id": {"type": "integer"}}),
            &["finding_id"],
        ),
        tool(
            "get_finding_traffic",
            "List traffic records bound to a finding (proof/verification/supporting roles).",
            json!({"finding_id": {"type": "integer"}}),
            &["finding_id"],
        ),
        tool(
            "bind_finding_traffic",
            "Bind a traffic record to a finding as proof/verification/supporting traffic.",
            json!({"finding_id": {"type": "integer"}, "traffic_id": {"type": "integer"}, "note": {"type": "string"}, "role": {"type": "string"}}),
            &["finding_id", "traffic_id"],
        ),
        tool(
            "update_finding_report",
            "Update a finding's report fields (title/summary/detail/remediation/cvss/cwe/severity).",
            json!({"finding_id": {"type": "integer"}, "title": {"type": "string"}, "summary": {"type": "string"}, "detail": {"type": "string"}, "remediation": {"type": "string"}, "severity": {"type": "string"}, "cvss": {"type": "number"}, "cwe": {"type": "string"}}),
            &["finding_id"],
        ),
        // ---------------- 图谱 / 摘要 / 输出 / 附件 ----------------
        tool(
            "node_detail",
            "Get full detail of a graph node: props, incoming/outgoing edges, and linked finding/evidence.",
            json!({"node_id": {"type": "integer"}}),
            &["node_id"],
        ),
        tool(
            "get_task_node_detail",
            "Get full detail of a graph node in a task (defaults to the current task).",
            json!({"node_id": {"type": "integer"}, "task_id": {"type": "integer"}}),
            &["node_id"],
        ),
        tool(
            "get_task_graph",
            "Read a task graph overview (view=index/summary/full).",
            json!({"task_id": {"type": "integer"}, "view": {"type": "string", "enum": ["index", "summary", "full"]}}),
            &[],
        ),
        tool(
            "expand_digest",
            "Expand a cold digest node into its member compact list (id/summary/state/confidence); without node_id returns recent facts + recent done intents.",
            json!({"node_id": {"type": "integer"}, "digest_id": {"type": "integer"}, "limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "read_output",
            "Read a line window of a long-output file under the task working directory (cmd-output/ etc.).",
            json!({"path": {"type": "string"}, "offset": {"type": "integer"}, "limit": {"type": "integer"}}),
            &["path"],
        ),
        tool(
            "list_artifacts",
            "List evidence artifacts of this task (or the task owning finding_id) with quota usage.",
            json!({"finding_id": {"type": "integer"}}),
            &[],
        ),
        // ---------------- 资产 / 公司范围 ----------------
        tool(
            "list_untested_assets",
            "List in-scope active assets not yet covered by any fact/finding anchor.",
            json!({"limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "delete_assets_by_host",
            "Delete all assets of a host in this task (and detach its graph anchors).",
            json!({"host": {"type": "string"}}),
            &["host"],
        ),
        tool(
            "list_companies",
            "List companies in the asset library with their scope entries and owned asset counts.",
            json!({"keyword": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "add_company_scope",
            "Add a domain/IP/CIDR/keyword target to a company's asset scope (creates the company if company_name is new).",
            json!({"company_id": {"type": "integer"}, "company_name": {"type": "string"}, "target": {"type": "string"}, "scope_type": {"type": "string"}, "remark": {"type": "string"}}),
            &["target"],
        ),
        // ---------------- Worker 轨迹 / 输出 ----------------
        tool(
            "list_worker_traces",
            "List worker traces of the current task (intent state, worker, tokens, tool call count, checkpoint).",
            json!({"limit": {"type": "integer"}, "state": {"type": "string"}}),
            &[],
        ),
        tool(
            "list_task_worker_traces",
            "List worker traces of a task (defaults to the current task).",
            json!({"task_id": {"type": "integer"}, "limit": {"type": "integer"}, "state": {"type": "string"}}),
            &[],
        ),
        tool(
            "get_worker_trace",
            "Get the full trace of one worker intent: activity timeline, tool audits, LLM calls, checkpoint.",
            json!({"intent_id": {"type": "integer"}, "limit": {"type": "integer"}}),
            &["intent_id"],
        ),
        tool(
            "get_task_worker_trace",
            "Get the full trace of one worker intent in a task (defaults to the current task).",
            json!({"intent_id": {"type": "integer"}, "task_id": {"type": "integer"}, "limit": {"type": "integer"}}),
            &["intent_id"],
        ),
        tool(
            "get_worker_output",
            "Get the recent output of a worker intent (activity messages + tool results + transcript tail).",
            json!({"intent_id": {"type": "integer"}, "tail": {"type": "integer"}}),
            &["intent_id"],
        ),
        tool(
            "search_all_worker_traces",
            "Search worker traces across all tasks by keyword (tool audits + activity + intent summaries).",
            json!({"query": {"type": "string"}, "limit": {"type": "integer"}}),
            &["query"],
        ),
        tool(
            "search_task_worker_traces",
            "Search worker traces of the current task by keyword.",
            json!({"query": {"type": "string"}, "limit": {"type": "integer"}}),
            &["query"],
        ),
        // ---------------- 漏洞情报 ----------------
        tool(
            "get_vuln",
            "取单条公开已知漏洞的完整详情（NVD/KEV/GHSA/EPSS）：英文原始描述、CVSS 评分、EPSS 利用概率、是否 KEV 在野利用、GHSA 编号、cpe（NVD 影响范围原文，含 versionStart/versionEnd 版本区间）、references（利用/公告/补丁链接）、PoC 地址与 nuclei 模板。用它判断目标版本是否命中、去哪找现成利用。",
            json!({
                "cve": {"type": "string", "description": "CVE 编号，如 CVE-2021-41773"},
                "cve_id": {"type": "string", "description": "cve 的别名"},
                "intel_id": {"type": "integer", "description": "情报库内部 ID（可选，与 cve 二选一）"},
                "keyword": {"type": "string", "description": "关键词（可选，按 CVE/标题/摘要模糊查）"}
            }),
            &[],
        ),
        tool(
            "search_recent_critical",
            "查最近披露的高危漏洞（CVSS≥9.0 或 critical 或 CISA KEV 在野利用），按披露时间倒序。扫到组件/资产指纹后可直接问「最近出了什么高危」，不需要事先知道 CVE 号；版本区间未确认（新披露 CVE 常未填）不代表不受影响，需用 get_vuln 查厂商公告确认。",
            json!({
                "days": {"type": "integer", "description": "回看天数（默认 7，最大 90；刚披露的漏洞用 3~14 即可）"},
                "limit": {"type": "integer", "description": "返回条数上限（默认 20，最大 100）"}
            }),
            &[],
        ),
        tool(
            "scan_with_nuclei",
            "Run nuclei with rate limiting against an in-scope URL; returns JSONL findings.",
            json!({"target": {"type": "string"}, "severity": {"type": "string"}, "tags": {"type": "string"}, "templates": {"type": "string"}, "timeout_s": {"type": "integer"}}),
            &["target"],
        ),
        // ---------------- 知识库 / 经验 ----------------
        tool(
            "kb_search",
            "检索内部知识库（实战沉淀的方法/打法/组件经验/验证判据，跨任务共享）。动手前先查：遇到不熟悉的组件、WAF 拦截、框架漏洞、提权路径、弱口令、取证要求或连续受阻时，先搜有没有现成打法。默认只返回已采纳（approved）条目，需要草稿传 include_drafts=true；返回摘要（title/description/tags/snippet），需要具体命令与正文时用 kb_get 按 knowledge_id 取。检索会记录归因（actor/task_id）。",
            json!({
                "q": {"type": "string", "description": "检索词（中文按二元组匹配，英文按词匹配），如 thinkphp rce / nacos 未授权 / 云元数据 取证 / 弱口令"},
                "query": {"type": "string", "description": "q 的别名"},
                "tags": {"type": "array", "items": {"type": "string"}, "description": "按标签收窄（AND 语义），如 [\"web\",\"waf\"]"},
                "layers": {"type": "array", "items": {"type": "string"}, "description": "按分层收窄：general/object/infra/weakness/evidence"},
                "products": {"type": "array", "items": {"type": "string"}, "description": "按产品收窄，如 [\"spring\"]"},
                "vuln_classes": {"type": "array", "items": {"type": "string"}, "description": "按漏洞类收窄，如 [\"sqli\"]"},
                "cve_ids": {"type": "array", "items": {"type": "string"}, "description": "按 CVE 收窄，如 [\"cve-2022-22947\"]"},
                "min_quality": {"type": "number", "description": "最低质量分（默认 0=不过滤）"},
                "include_drafts": {"type": "boolean", "description": "是否包含待审草稿（默认 false）"},
                "limit": {"type": "integer", "description": "返回条数（默认 8，最大 30）"}
            }),
            &[],
        ),
        tool(
            "kb_get",
            "取知识库某条目的全文：详细方法、可复现命令、验证方法与边界。先用 kb_search 拿到 knowledge_id。知识来自历史实战，命令需按当前目标验证后再放大。",
            json!({"knowledge_id": {"type": "integer"}, "id": {"type": "integer", "description": "knowledge_id 的别名"}}),
            &[],
        ),
        tool(
            "kb_mark_used",
            "记录「这条知识确实有用」：按 kb_search 返回的 knowledge_id 调用一次（累加 uses，影响排序与质量判断）。",
            json!({"knowledge_id": {"type": "integer"}, "id": {"type": "integer", "description": "knowledge_id 的别名"}, "note": {"type": "string"}}),
            &[],
        ),
        tool(
            "search_experience",
            "Search task experiences (knowledge origin=experience/playbook + terminal intent summaries) by keyword.",
            json!({"query": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        // ---------------- 原生 C2 ----------------
        tool(
            "c2_listener_create",
            "Create a native HTTP C2 beacon listener (returns listenerId, token, beaconUrl).",
            json!({"name": {"type": "string"}, "path": {"type": "string"}, "mode": {"type": "string"}, "callback_addr": {"type": "string"}}),
            &[],
        ),
        tool(
            "c2_listener_start",
            "Activate a C2 listener by listener_id.",
            json!({"listener_id": {"type": "integer"}}),
            &["listener_id"],
        ),
        tool(
            "c2_listener_stop",
            "Stop/disable a C2 listener by listener_id.",
            json!({"listener_id": {"type": "integer"}}),
            &["listener_id"],
        ),
        tool(
            "c2_payload",
            "Generate a C2 beacon payload for a listener (or explicit callback/token) using payload templates; returns content and scan result.",
            json!({"listener_id": {"type": "integer"}, "template": {"type": "string"}, "callback": {"type": "string"}, "token": {"type": "string"}, "implant": {"type": "string"}, "lhost": {"type": "string"}, "lport": {"type": "integer"}, "encoding": {"type": "string"}}),
            &[],
        ),
        tool(
            "c2_sessions",
            "List C2 implant sessions (optional listener_id/status filter).",
            json!({"listener_id": {"type": "integer"}, "status": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "c2_session_approve",
            "Approve or reject a C2 implant session (status=approved/rejected).",
            json!({"session_id": {"type": "integer"}, "status": {"type": "string"}}),
            &["session_id"],
        ),
        tool(
            "c2_task",
            "Queue a command for a C2 session (status pending, requires approval before beacon delivers it).",
            json!({"session_id": {"type": "integer"}, "command": {"type": "string"}}),
            &["session_id", "command"],
        ),
        tool(
            "c2_tasks",
            "List C2 tasks (optional session_id/status filter).",
            json!({"session_id": {"type": "integer"}, "status": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "c2_task_approve",
            "Approve a pending C2 task so the beacon picks it up.",
            json!({"task_id": {"type": "integer"}}),
            &["task_id"],
        ),
        tool(
            "c2_task_cancel",
            "Cancel a C2 task.",
            json!({"task_id": {"type": "integer"}}),
            &["task_id"],
        ),
        tool(
            "c2_events",
            "Recent C2 events: sessions and tasks.",
            json!({"limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "oast_token",
            "Create an OAST callback token/URL for out-of-band verification.",
            json!({}),
            &[],
        ),
        // ---------------- Payload Lab ----------------
        tool(
            "payload_list",
            "List payload templates and recent payload builds.",
            json!({}),
            &[],
        ),
        tool(
            "payload_generate",
            "Build a payload from a template with parameters/encoding; stores the build and returns content + scan result.",
            json!({"template": {"type": "string"}, "callback": {"type": "string"}, "implant": {"type": "string"}, "token": {"type": "string"}, "lhost": {"type": "string"}, "lport": {"type": "integer"}, "param": {"type": "string"}, "url": {"type": "string"}, "params": {"type": "object"}, "encoding": {"type": "string"}}),
            &["template"],
        ),
        tool(
            "payload_scan",
            "Scan payload content for risky patterns and return a risk verdict.",
            json!({"content": {"type": "string"}}),
            &["content"],
        ),
        // ---------------- 回连 Listener ----------------
        tool(
            "listener_start",
            "Start a TCP callback listener on 0.0.0.0 (port=0 random ephemeral port, fixed ports 1024-65535). Resolve callback address by mode (direct/ssh/manual, defaults to C2 出口配置) and return name/port/connect_back/callbackAddr. Keeps connections open and captures up to 64KB preview per session; view via listener_sessions.",
            json!({"name": {"type": "string", "description": "1-64 chars [A-Za-z0-9._-], auto-generated when blank"}, "port": {"type": "integer"}, "mode": {"type": "string", "description": "direct | ssh | manual (default: C2 出口配置)"}, "callback_addr": {"type": "string", "description": "manual mode callback address override"}, "remote_port": {"type": "integer", "description": "SSH/relay remote listen port (default: local port)"}}),
            &[],
        ),
        tool(
            "listener_stop",
            "Stop a running TCP callback listener by name.",
            json!({"name": {"type": "string"}}),
            &["name"],
        ),
        tool(
            "listener_sessions",
            "List connections received by a callback listener.",
            json!({"name": {"type": "string"}, "limit": {"type": "integer"}}),
            &["name"],
        ),
        // ---------------- 网络 / 代理 / 认证 / 流量 / LLM ----------------
        tool(
            "net_context",
            "Show local network context: local IP, listen addr, public base URL, active listeners, proxy and egress summary.",
            json!({}),
            &[],
        ),
        tool(
            "proxy_status",
            "Show proxy pool status (total/enabled/healthy, per-proxy latency/fail count).",
            json!({}),
            &[],
        ),
        tool(
            "proxy_report",
            "Summarize proxy pool health: healthy/failed counts, average latency, failing proxies.",
            json!({"proxy_id": {"type": "integer"}}),
            &[],
        ),
        tool(
            "auth_request",
            "Send an HTTP request using a stored task credential (credential_id or first credential): builds Authorization/Cookie header, runs through scope guard/traffic recording.",
            json!({"url": {"type": "string"}, "credential_id": {"type": "integer"}, "method": {"type": "string"}, "headers": {"type": "object"}, "body": {"type": "string"}, "session": {"type": "string"}}),
            &["url"],
        ),
        tool(
            "traffic_get",
            "Get a traffic record summary (method/url/status/headers preview/body preview) by traffic_id.",
            json!({"traffic_id": {"type": "integer"}}),
            &["traffic_id"],
        ),
        tool(
            "traffic_blob",
            "Get the full request/response body of a traffic record (part=req/resp/both).",
            json!({"traffic_id": {"type": "integer"}, "part": {"type": "string"}, "max_bytes": {"type": "integer"}}),
            &["traffic_id"],
        ),
        tool(
            "list_llm_profiles",
            "List configured LLM profiles (no api keys) with active flag, quota and cooldown info.",
            json!({}),
            &[],
        ),
        // ---------------- 宿主环境 ----------------
        tool(
            "hostenv_inventory",
            "Inspect host environment: available/missing security tools with versions and install hints.",
            json!({"refresh": {"type": "boolean"}}),
            &[],
        ),
        tool(
            "hostenv_install",
            "Queue installation of a missing host tool (requires allow_install).",
            json!({"tool": {"type": "string"}, "action": {"type": "string"}}),
            &["tool"],
        ),
        tool(
            "hostenv_job",
            "Get host tool installation job status/log.",
            json!({"job_id": {"type": "integer"}}),
            &["job_id"],
        ),
        // ---------------- 白盒审计 ----------------
        tool(
            "repo_map",
            "Whitebox step 1: map the task source repo (language distribution, dependency manifests, frameworks, entry files, route candidates, config/secret files).",
            json!({"path": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        tool(
            "taint_spec",
            "Whitebox step 2: render source->sink->sanitizer spec into a deterministic Semgrep taint rule YAML.",
            json!({"sources": {"type": "array", "items": {"type": "string"}}, "sinks": {"type": "array", "items": {"type": "string"}}, "sanitizers": {"type": "array", "items": {"type": "string"}}, "language": {"type": "string"}, "id": {"type": "string"}}),
            &["sources", "sinks"],
        ),
        tool(
            "sast_scan",
            "Whitebox step 3: run Semgrep on source under the task directory, parse JSON and group candidates by rule.",
            json!({"path": {"type": "string"}, "config": {"type": "string"}, "rules": {"type": "string"}, "timeout_s": {"type": "integer"}}),
            &[],
        ),
        tool(
            "code_trace",
            "Whitebox step 4: static call-chain reverse trace for a sink pattern (with optional source pattern) across task source files.",
            json!({"sink": {"type": "string"}, "source": {"type": "string"}, "path": {"type": "string"}, "limit": {"type": "integer"}}),
            &["sink"],
        ),
        tool(
            "patch_variants",
            "Variant analysis: parse a unified diff (text or file under task dir) and derive variant search hints plus source matches.",
            json!({"diff": {"type": "string"}, "path": {"type": "string"}, "limit": {"type": "integer"}}),
            &[],
        ),
        // ---------------- 技能 / MCP / 自定义工具 ----------------
        tool(
            "create_skill",
            "Create a skill playbook entry (name/category/description/content).",
            json!({"name": {"type": "string"}, "category": {"type": "string"}, "description": {"type": "string"}, "content": {"type": "string"}, "enabled": {"type": "boolean"}}),
            &["name", "content"],
        ),
        tool(
            "update_skill_file",
            "Update an existing skill playbook (content/description/category/enabled) by skill_id or name.",
            json!({"skill_id": {"type": "integer"}, "name": {"type": "string"}, "category": {"type": "string"}, "description": {"type": "string"}, "content": {"type": "string"}, "enabled": {"type": "boolean"}}),
            &[],
        ),
        tool(
            "create_mcp",
            "Register an MCP server (stdio/http transport, command/args/url/headers).",
            json!({"name": {"type": "string"}, "transport": {"type": "string"}, "command": {"type": "string"}, "args": {"type": "array", "items": {"type": "string"}}, "url": {"type": "string"}, "headers": {"type": "object"}, "enabled": {"type": "boolean"}}),
            &["name"],
        ),
        tool(
            "update_mcp",
            "Update an MCP server by server_id.",
            json!({"server_id": {"type": "integer"}, "name": {"type": "string"}, "transport": {"type": "string"}, "command": {"type": "string"}, "args": {"type": "array", "items": {"type": "string"}}, "url": {"type": "string"}, "headers": {"type": "object"}, "enabled": {"type": "boolean"}}),
            &["server_id"],
        ),
        tool(
            "create_custom_tool",
            "Create a custom tool definition (name/description/kind/definition).",
            json!({"name": {"type": "string"}, "description": {"type": "string"}, "kind": {"type": "string"}, "definition": {"type": "object"}, "enabled": {"type": "boolean"}}),
            &["name"],
        ),
        tool(
            "update_custom_tool",
            "Update a custom tool definition by tool_id.",
            json!({"tool_id": {"type": "integer"}, "name": {"type": "string"}, "description": {"type": "string"}, "kind": {"type": "string"}, "definition": {"type": "object"}, "enabled": {"type": "boolean"}}),
            &["tool_id"],
        ),
        // ---------------- Sliver C2 集成桥（只读，无副作用，不走审批） ----------------
        tool(
            "sliver_status",
            "查看宿主机上 Sliver C2（sliver-client / sliver-server）是否已安装，并返回安装与使用配方。Sliver 是外部 C2 框架：平台不自建交互式 C2，会话控制请在 Bash 里用 sliver-client 完成；流量画像用 sliver_profile 生成自定义 c2profile（不要用 Sliver 默认 HTTP profile）。",
            json!({}),
            &[],
        ),
        tool(
            "sliver_recipe",
            "返回 Sliver C2 的安装与使用配方（只返回文本，不执行任何命令）：安装、启动服务端、客户端连接、c2profile 导入、用自定义画像生成植入体。",
            json!({}),
            &[],
        ),
        tool(
            "sliver_profile",
            "按给定参数生成 Sliver 自定义流量画像（c2profile JSON）：UA / 回调路径池 / 文件名池 / 后缀池 / 请求头 / cookie / URL 参数全部由你显式给出，不使用 Sliver 默认 HTTP profile（避免默认指纹被识别）。返回可直接 `c2profile import -f <name>.json -n <name>` 的 JSON 与后续命令。",
            json!({
                "name": {"type": "string", "description": "画像名（用于 c2profile import -n 与 generate --c2profile）"},
                "user_agent": {"type": "string", "description": "自定义 User-Agent（必填，不要沿用 Sliver 默认值）"},
                "paths": {"type": "string", "description": "回调路径池，每行或逗号分隔一条，例如 /static/js/app.js"},
                "files": {"type": "string", "description": "随机文件名池，每行或逗号分隔，例如 app.js, style.css"},
                "extensions": {"type": "string", "description": "路径后缀池，每行或逗号分隔，例如 .js, .css, .png"},
                "headers": {"type": "string", "description": "可选：附加请求头，每行 Name: Value"},
                "cookies": {"type": "string", "description": "可选：服务端下发 cookie 池，每行一条"},
                "url_parameters": {"type": "string", "description": "可选：附加 query 参数，每行 k=v"},
                "random_version_headers": {"type": "boolean", "description": "服务端是否随机化响应头版本"},
                "nonce_mode": {"type": "string", "description": "nonce 放 query（默认）还是 path"},
                "chrome_base_version": {"type": "integer", "description": "可选：UA 对应的 Chrome 版本号"},
                "http_domain": {"type": "string", "description": "可选：生成植入体时的回连域名，用于命令提示"},
                "os": {"type": "string", "description": "可选：目标系统（默认 linux）"},
                "arch": {"type": "string", "description": "可选：目标架构（默认 amd64）"}
            }),
            &["name", "user_agent", "paths", "files", "extensions"],
        ),
    ]
}

impl AgentToolExecutor {
    pub(super) async fn dispatch_ext(&self, tool: &str, args: &Value) -> Result<String, String> {
        match tool {
            // 任务 / 目标 / 意图 / 提示 / 约束
            "list_tasks" => self.tool_list_tasks(args),
            "pause_task" => self.tool_pause_task(args),
            "spawn_task" => self.tool_spawn_task(args),
            "set_goals" => self.tool_set_goals(args),
            "list_goals" => self.tool_list_goals(),
            "prove_goal" => self.tool_prove_goal(args),
            "goal_met" => self.tool_goal_met(args),
            "retire_intent" => self.tool_retire_intent(args),
            "kill_work" => self.tool_kill_work(args),
            "steer_work" => self.tool_steer_work(args),
            "add_hint" => self.tool_add_hint(args),
            "add_task_hint" => self.tool_add_task_hint(args),
            "set_constraints" => self.tool_set_constraints(args),
            // 漏洞工作流
            "list_findings" => self.tool_list_findings(args),
            "list_task_findings" => self.tool_list_task_findings(args),
            "list_facts" => self.tool_list_facts(args),
            "audit_finding" => self.tool_audit_finding(args),
            "triage_finding" => self.tool_triage_finding(args),
            "evidence_check" => self.tool_evidence_check(args),
            "validate_finding" => self.tool_validate_finding(args),
            "record_finding_retest_result" => self.tool_record_finding_retest_result(args),
            "get_finding_retest_context" => self.tool_get_finding_retest_context(args),
            "get_finding_traffic" => self.tool_get_finding_traffic(args),
            "bind_finding_traffic" => self.tool_bind_finding_traffic(args),
            "update_finding_report" => self.tool_update_finding_report(args),
            // 图谱 / 摘要 / 输出 / 附件 / 资产 / 公司
            "node_detail" => self.tool_node_detail(args, false),
            "get_task_node_detail" => self.tool_node_detail(args, true),
            "get_task_graph" => self.tool_get_task_graph(args),
            "expand_digest" => self.tool_expand_digest(args),
            "read_output" => self.tool_read_output(args),
            "list_artifacts" => self.tool_list_artifacts(args),
            "list_untested_assets" => self.tool_list_untested_assets(args),
            "delete_assets_by_host" => self.tool_delete_assets_by_host(args),
            "list_companies" => self.tool_list_companies(args),
            "add_company_scope" => self.tool_add_company_scope(args),
            // worker 轨迹 / 情报 / 知识库 / 经验
            "list_worker_traces" => self.tool_list_worker_traces(args, false),
            "list_task_worker_traces" => self.tool_list_worker_traces(args, true),
            "get_worker_trace" => self.tool_get_worker_trace(args, false),
            "get_task_worker_trace" => self.tool_get_worker_trace(args, true),
            "get_worker_output" => self.tool_get_worker_output(args),
            "search_all_worker_traces" => self.tool_search_worker_traces(args, false),
            "search_task_worker_traces" => self.tool_search_worker_traces(args, true),
            "get_vuln" => self.tool_get_vuln(args),
            "search_recent_critical" => self.tool_search_recent_critical(args),
            "scan_with_nuclei" => self.tool_nuclei_scan(args).await,
            "kb_search" => self.tool_kb_search(args),
            "kb_get" => self.tool_kb_get(args),
            "kb_mark_used" => self.tool_kb_mark_used(args),
            "search_experience" => self.tool_search_experience(args),
            // C2 / OAST / payload / listener
            "c2_listener_create" => self.tool_c2_listener_create(args),
            "c2_listener_start" => self.tool_c2_listener_status(args, true),
            "c2_listener_stop" => self.tool_c2_listener_status(args, false),
            "c2_payload" => self.tool_c2_payload(args),
            "c2_sessions" => self.tool_c2_sessions(args),
            "c2_session_approve" => self.tool_c2_session_approve(args),
            "c2_task" => self.tool_c2_task_add(args),
            "c2_tasks" => self.tool_c2_tasks(args),
            "c2_task_approve" => self.tool_c2_task_action(args, true),
            "c2_task_cancel" => self.tool_c2_task_action(args, false),
            "c2_events" => self.tool_c2_events(args),
            "oast_token" => self.tool_oast_new(),
            "payload_list" => self.tool_payload_list(),
            "payload_generate" => self.tool_payload_generate(args),
            "payload_scan" => self.tool_payload_scan(args),
            "listener_start" => self.tool_listener_start(args).await,
            "listener_stop" => self.tool_listener_stop(args).await,
            "listener_sessions" => self.tool_listener_sessions(args),
            // 网络 / 代理 / 认证 / 流量 / LLM / 宿主 / 白盒 / 管理
            "net_context" => self.tool_net_context(),
            "proxy_status" => self.tool_proxy_status(args),
            "proxy_report" => self.tool_proxy_report(args),
            "auth_request" => self.tool_auth_request(args).await,
            "traffic_get" => self.tool_traffic_get(args),
            "traffic_blob" => self.tool_traffic_blob(args),
            "list_llm_profiles" => self.tool_list_llm_profiles(),
            "hostenv_inventory" => self.tool_hostenv_inventory(args).await,
            "hostenv_install" => self.tool_hostenv_install(args).await,
            "hostenv_job" => self.tool_hostenv_job(args),
            "repo_map" => self.tool_repo_map(args),
            "taint_spec" => self.tool_taint_spec(args),
            "sast_scan" => self.tool_sast_scan(args).await,
            "code_trace" => self.tool_code_trace(args),
            "patch_variants" => self.tool_patch_variants(args),
            "create_skill" => self.tool_create_skill(args),
            "update_skill_file" => self.tool_update_skill_file(args),
            "create_mcp" => self.tool_create_mcp(args).await,
            "update_mcp" => self.tool_update_mcp(args).await,
            "create_custom_tool" => self.tool_create_custom_tool(args),
            "update_custom_tool" => self.tool_update_custom_tool(args),
            "sliver_status" => self.tool_sliver_status(args),
            "sliver_recipe" => self.tool_sliver_recipe(args),
            "sliver_profile" => self.tool_sliver_profile(args),
            other => Err(format!("unknown tool: {other}")),
        }
    }

    // ==================== 任务 / 目标 / 意图 / 提示 / 约束 ====================

    fn tool_list_tasks(&self, args: &Value) -> Result<String, String> {
        let mut where_sql = String::from("1=1");
        let mut params: Vec<Value> = vec![];
        let status = a_str(args, "status");
        if !status.is_empty() {
            where_sql.push_str(" AND status = ?");
            params.push(json!(status));
        }
        let mut kw = a_str(args, "keyword");
        if kw.is_empty() {
            kw = a_str(args, "q");
        }
        if !kw.is_empty() {
            where_sql.push_str(" AND (task_name ILIKE ? OR target ILIKE ? OR goal ILIKE ?)");
            let like = format!("%{kw}%");
            params.push(json!(like));
            params.push(json!(like));
            params.push(json!(like));
        }
        let limit = a_limit(args, 50, 200);
        let sql = format!(
            "SELECT task_id AS taskId, task_name AS taskName, target, goal, status, mode, finding_count AS findingCount, asset_count AS assetCount, parent_task_id AS parentTaskId, create_by AS createBy, create_time AS createTime FROM biz_task WHERE {where_sql} ORDER BY task_id DESC LIMIT ?"
        );
        params.push(json!(limit));
        let rows = self
            .state
            .db
            .query_json(&sql, &params)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "total": rows.len(), "tasks": rows }).to_string())
    }

    fn tool_pause_task(&self, args: &Value) -> Result<String, String> {
        let task_id = opt_i64(args, "task_id")
            .filter(|v| *v > 0)
            .unwrap_or(self.task_id);
        let reason = a_str(args, "reason");
        let Some(task) = self.state.db.get_task(task_id).map_err(|e| e.to_string())? else {
            return Err(format!("任务 #{task_id} 不存在"));
        };
        let paused_engine = self.state.engine.set_pause(task_id, true);
        self.state
            .db
            .set_task_status(task_id, "paused", None)
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            task_id,
            "task_pause",
            &self.actor,
            &format!(
                "任务已暂停{}",
                if reason.is_empty() {
                    String::new()
                } else {
                    format!("：{reason}")
                }
            ),
            json!({ "enginePaused": paused_engine }),
        );
        Ok(json!({
            "taskId": task_id,
            "taskName": task.task_name,
            "status": "paused",
            "enginePaused": paused_engine,
        })
        .to_string())
    }

    fn tool_spawn_task(&self, args: &Value) -> Result<String, String> {
        let target = a_str(args, "target");
        let goal = a_str(args, "goal");
        if target.trim().is_empty() || goal.trim().is_empty() {
            return Err("target 与 goal 必填".into());
        }
        let name = {
            let n = a_str(args, "task_name");
            if n.is_empty() {
                format!("{} · 子任务", crate::context::truncate_bytes(&target, 40))
            } else {
                n
            }
        };
        let mode = {
            let m = a_str(args, "mode");
            if m.is_empty() { "llm".into() } else { m }
        };
        let new_id = self
            .state
            .db
            .create_task(
                &Task {
                    task_name: name.clone(),
                    target: target.clone(),
                    goal: goal.clone(),
                    description: a_str(args, "description"),
                    status: "pending".into(),
                    mode,
                    create_by: self.actor.clone(),
                    create_time: now_string(),
                    update_time: now_string(),
                    ..Default::default()
                },
                &self.actor,
            )
            .map_err(|e| e.to_string())?;
        let _ = self.state.db.update(
            "biz_task",
            "task_id",
            new_id,
            &[
                ("parent_task_id", json!(self.task_id)),
                ("update_time", json!(now_string())),
            ],
        );
        let _ = self.state.db.insert(
            "biz_task_relation",
            &[
                ("task_id", json!(self.task_id)),
                ("related_task_id", json!(new_id)),
                ("kind", json!("spawned")),
                ("create_time", json!(now_string())),
            ],
        );
        // 关联任务（对齐 spawn_task source_task_ids）：新任务只读继承直接来源任务
        let mut source_ids: Vec<i64> = Vec::new();
        if let Some(arr) = args.get("source_task_ids").and_then(|v| v.as_array()) {
            for v in arr {
                let id = v
                    .as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                    .unwrap_or(0);
                if id <= 0 || id == new_id || source_ids.contains(&id) {
                    continue;
                }
                if source_ids.len() >= crate::context::MAX_SOURCE_TASKS {
                    break;
                }
                let exists = self
                    .state
                    .db
                    .query_i64(
                        "SELECT COUNT(*) FROM biz_task WHERE task_id = ?",
                        &[json!(id)],
                    )
                    .unwrap_or(0);
                if exists > 0 {
                    source_ids.push(id);
                }
            }
        }
        for sid in &source_ids {
            let _ = self.state.db.insert(
                "biz_task_relation",
                &[
                    ("task_id", json!(new_id)),
                    ("related_task_id", json!(sid)),
                    ("kind", json!("source")),
                    ("create_time", json!(now_string())),
                ],
            );
        }
        let goal_id = self
            .state
            .db
            .create_goal(&Goal {
                task_id: new_id,
                title: goal.clone(),
                acceptance: String::new(),
                status: "pending".into(),
                goal_met: false,
                sort: 0,
                create_time: now_string(),
                update_time: now_string(),
                ..Default::default()
            })
            .unwrap_or(0);
        if goal_id > 0 {
            upsert_graph_node(
                &self.state,
                new_id,
                "goal",
                &format!("goal-{goal_id}"),
                &goal,
                json!({ "goalId": goal_id }),
                0,
            );
        }
        record_activity(
            &self.state,
            self.task_id,
            "task_spawned",
            &self.actor,
            &format!("派生子任务 #{new_id}：{name}（目标 {target}）"),
            json!({ "childTaskId": new_id }),
        );
        Ok(json!({
            "taskId": new_id,
            "parentTaskId": self.task_id,
            "taskName": name,
            "target": target,
            "goalId": goal_id,
            "sourceTaskIds": source_ids,
        })
        .to_string())
    }

    fn tool_set_goals(&self, args: &Value) -> Result<String, String> {
        let items = args
            .get("goals")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            return Err("goals 不能为空".into());
        }
        let replace = args
            .get("replace")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if replace {
            self.state
                .db
                .execute(
                    "DELETE FROM biz_goal WHERE task_id = ?",
                    &[json!(self.task_id)],
                )
                .map_err(|e| e.to_string())?;
            self.state
                .db
                .execute(
                    "DELETE FROM biz_graph_node WHERE task_id = ? AND kind = 'goal'",
                    &[json!(self.task_id)],
                )
                .map_err(|e| e.to_string())?;
        }
        let mut out = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            let (title, acceptance) = match item {
                Value::String(s) => (s.trim().to_string(), String::new()),
                Value::Object(o) => (
                    o.get("title")
                        .or_else(|| o.get("goal"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                    o.get("acceptance")
                        .or_else(|| o.get("criteria"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                ),
                _ => (String::new(), String::new()),
            };
            if title.is_empty() {
                continue;
            }
            let gid = self
                .state
                .db
                .create_goal(&Goal {
                    task_id: self.task_id,
                    title: title.clone(),
                    acceptance: acceptance.clone(),
                    status: "pending".into(),
                    goal_met: false,
                    sort: idx as i64,
                    create_time: now_string(),
                    update_time: now_string(),
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?;
            upsert_graph_node(
                &self.state,
                self.task_id,
                "goal",
                &format!("goal-{gid}"),
                &title,
                json!({ "goalId": gid, "acceptance": acceptance }),
                0,
            );
            out.push(json!({ "goalId": gid, "title": title, "acceptance": acceptance, "status": "pending" }));
        }
        if out.is_empty() {
            return Err("goals 中没有有效的目标标题".into());
        }
        record_activity(
            &self.state,
            self.task_id,
            "goals_set",
            &self.actor,
            &format!("设置 {} 个验收目标", out.len()),
            json!({ "goals": out }),
        );
        Ok(json!({ "replace": replace, "goals": out }).to_string())
    }

    fn tool_list_goals(&self) -> Result<String, String> {
        let goals = self.state.db.list_goals(self.task_id).unwrap_or_default();
        let findings = self
            .state
            .db
            .list_findings_by_task(self.task_id)
            .unwrap_or_default();
        let evidences = self
            .state
            .db
            .list_evidences(Some(self.task_id), None)
            .unwrap_or_default();
        let assets = self
            .state
            .db
            .list_assets_by_task(self.task_id)
            .unwrap_or_default();
        let gate = evaluate_goal_gate(&goals, &findings, &evidences, assets.len() as i64);
        let rows: Vec<Value> = goals
            .iter()
            .map(|g| {
                json!({
                    "goalId": g.goal_id,
                    "title": g.title,
                    "acceptance": g.acceptance,
                    "status": if g.goal_met { "met" } else { g.status.as_str() },
                    "goalMet": g.goal_met,
                    "sort": g.sort,
                })
            })
            .collect();
        Ok(json!({
            "total": rows.len(),
            "allMet": goals.iter().all(|g| g.goal_met) && !goals.is_empty(),
            "goals": rows,
            "gate": gate,
        })
        .to_string())
    }

    /// 解析证据引用：图节点 id → fact/finding 节点；也接受 finding_id / evidence_id。
    fn resolve_knowledge_node(&self, id: i64) -> Result<Value, String> {
        let node = self
            .state
            .db
            .query_one(
                "SELECT node_id AS nodeId, task_id AS taskId, kind, node_key AS nodeKey, label, props, anchor_asset_id AS anchorAssetId FROM biz_graph_node WHERE node_id = ? AND task_id = ?",
                &[json!(id), json!(self.task_id)],
            )
            .map_err(|e| e.to_string())?;
        if let Some(n) = node {
            return Ok(n);
        }
        let finding_node = self
            .state
            .db
            .query_one(
                "SELECT node_id AS nodeId, task_id AS taskId, kind, node_key AS nodeKey, label, props, anchor_asset_id AS anchorAssetId FROM biz_graph_node WHERE task_id = ? AND kind = 'finding' AND node_key = ?",
                &[json!(self.task_id), json!(format!("finding-{id}"))],
            )
            .map_err(|e| e.to_string())?;
        if let Some(n) = finding_node {
            return Ok(n);
        }
        let fact_node = self
            .state
            .db
            .query_one(
                "SELECT node_id AS nodeId, task_id AS taskId, kind, node_key AS nodeKey, label, props, anchor_asset_id AS anchorAssetId FROM biz_graph_node WHERE task_id = ? AND kind = 'fact' AND props LIKE ? ORDER BY node_id DESC LIMIT 1",
                &[json!(self.task_id), json!(format!("%\"evidenceId\":{id}%"))],
            )
            .map_err(|e| e.to_string())?;
        fact_node.ok_or_else(|| {
            format!(
                "证据节点 #{id} 不存在（需为本任务的 fact/finding 图节点或 finding/evidence id）"
            )
        })
    }

    fn tool_prove_goal(&self, args: &Value) -> Result<String, String> {
        let goal_id = a_i64(args, "goal_id");
        if goal_id <= 0 {
            return Err("goal_id 必填".into());
        }
        let Some(mut g) = self.state.db.get_goal(goal_id).map_err(|e| e.to_string())? else {
            return Err(format!("目标 #{goal_id} 不存在"));
        };
        if g.task_id != self.task_id {
            return Err(format!("目标 #{goal_id} 不属于当前任务"));
        }
        let goal_node = self
            .state
            .db
            .query_one(
                "SELECT node_id AS id FROM biz_graph_node WHERE task_id = ? AND kind = 'goal' AND node_key = ?",
                &[json!(self.task_id), json!(format!("goal-{goal_id}"))],
            )
            .ok()
            .flatten()
            .and_then(|r| r["id"].as_i64())
            .unwrap_or_else(|| {
                upsert_graph_node(
                    &self.state,
                    self.task_id,
                    "goal",
                    &format!("goal-{goal_id}"),
                    &g.title,
                    json!({ "goalId": goal_id, "acceptance": g.acceptance }),
                    0,
                )
            });
        let criteria: Vec<String> = g
            .acceptance
            .split(['；', ';', '\n'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let mut proof_list: Vec<Value> = Vec::new();
        let reason = a_str(args, "reason");
        if !criteria.is_empty() {
            let proofs = args
                .get("proofs")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if proofs.len() < criteria.len() {
                let missing: Vec<String> = criteria
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i >= proofs.len())
                    .map(|(i, c)| format!("第{}条「{}」缺证据", i + 1, c))
                    .collect();
                return Err(format!(
                    "目标有 {} 条验收标准，仅提供 {} 条证据；缺：{}。每条需用独立的 high/critical 漏洞作为证据。",
                    criteria.len(),
                    proofs.len(),
                    missing.join("；")
                ));
            }
            for (i, pf) in proofs.iter().take(criteria.len()).enumerate() {
                let ev_id = pf
                    .get("evidence_id")
                    .or_else(|| pf.get("evidenceId"))
                    .or_else(|| pf.get("node_id"))
                    .and_then(|v| {
                        v.as_i64()
                            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                    })
                    .unwrap_or(0);
                if ev_id <= 0 {
                    return Err(format!("第 {} 条 proof 的 evidence_id 缺失", i + 1));
                }
                let node = self.resolve_knowledge_node(ev_id)?;
                let kind = node["kind"].as_str().unwrap_or("");
                if kind != "finding" {
                    return Err(format!(
                        "第 {} 条 proof 的证据节点 #{ev_id} 类型为 {kind}，必须是漏洞节点（high/critical finding）",
                        i + 1
                    ));
                }
                let props = parse_json_col(node.get("props").unwrap_or(&Value::Null));
                let mut sev = props
                    .get("severity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if sev.is_empty() {
                    if let Some(fid) = props.get("findingId").and_then(|v| v.as_i64()) {
                        if let Ok(Some(f)) = self.state.db.get_finding(fid) {
                            sev = f.severity;
                        }
                    }
                }
                if sev != "high" && sev != "critical" {
                    return Err(format!(
                        "第 {} 条 proof（「{}」）的证据 severity={sev:?}，必须为 high/critical",
                        i + 1,
                        criteria[i]
                    ));
                }
                let ev_node_id = node["nodeId"].as_i64().unwrap_or(0);
                add_graph_edge(&self.state, self.task_id, ev_node_id, goal_node, "proves");
                proof_list.push(json!({
                    "criterion": criteria[i],
                    "evidenceId": ev_id,
                    "nodeId": ev_node_id,
                    "severity": sev,
                }));
            }
        } else {
            let evidence_id = a_i64(args, "evidence_id");
            if evidence_id <= 0 {
                return Err("evidence_id 必填（无验收标准的目标至少需要一条事实/漏洞证据）".into());
            }
            let node = self.resolve_knowledge_node(evidence_id)?;
            let kind = node["kind"].as_str().unwrap_or("");
            if kind != "fact" && kind != "finding" {
                return Err(format!(
                    "evidence_id 必须是本任务的事实/漏洞节点（当前类型 {kind}）"
                ));
            }
            let ev_node_id = node["nodeId"].as_i64().unwrap_or(0);
            add_graph_edge(&self.state, self.task_id, ev_node_id, goal_node, "proves");
            proof_list.push(json!({
                "evidenceId": evidence_id,
                "nodeId": ev_node_id,
                "kind": kind,
            }));
        }
        g.status = "met".into();
        g.goal_met = true;
        g.update_time = now_string();
        self.state.db.update_goal(&g).map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "goal_proved",
            &self.actor,
            &format!(
                "目标 #{goal_id} 已证明达成：{}{}",
                crate::context::truncate_bytes(&g.title, 60),
                if reason.is_empty() {
                    String::new()
                } else {
                    format!("（{reason}）")
                }
            ),
            json!({ "goalId": goal_id, "proofs": proof_list }),
        );
        let all = self.state.db.list_goals(self.task_id).unwrap_or_default();
        let all_met = !all.is_empty() && all.iter().all(|x| x.goal_met || x.status == "met");
        if all_met {
            let _ = self
                .state
                .db
                .set_task_status(self.task_id, "completed", Some(100));
            let _ = self.state.db.update(
                "biz_task",
                "task_id",
                self.task_id,
                &[
                    (
                        "stop_reason",
                        json!(format!(
                            "所有 {} 个目标均已 met（最后由 goal {goal_id} 触发）",
                            all.len()
                        )),
                    ),
                    ("finished_at", json!(now_string())),
                ],
            );
        }
        Ok(json!({
            "goalId": goal_id,
            "status": "met",
            "proofs": proof_list,
            "allGoalsMet": all_met,
            "taskStatus": if all_met { "completed" } else { "running" },
        })
        .to_string())
    }

    fn tool_goal_met(&self, args: &Value) -> Result<String, String> {
        let reason = a_str(args, "reason");
        if reason.trim().is_empty() {
            return Err("reason 必填：必须是目标真正达成的证据说明".into());
        }
        let goals = self.state.db.list_goals(self.task_id).unwrap_or_default();
        let unmet: Vec<i64> = goals
            .iter()
            .filter(|g| !g.goal_met && g.status != "met")
            .map(|g| g.goal_id)
            .collect();
        if !unmet.is_empty() {
            let ids: Vec<String> = unmet.iter().take(5).map(|id| format!("#{id}")).collect();
            return Err(format!(
                "还有 {} 个目标未达成（{}），禁止整体收官：请先用 prove_goal 逐个证明目标。",
                unmet.len(),
                ids.join("、")
            ));
        }
        self.state
            .db
            .set_task_status(self.task_id, "completed", Some(100))
            .map_err(|e| e.to_string())?;
        self.state
            .db
            .update(
                "biz_task",
                "task_id",
                self.task_id,
                &[
                    ("stop_reason", json!(reason)),
                    ("finished_at", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "goal_met",
            &self.actor,
            &format!(
                "任务整体收官：{}",
                crate::context::truncate_bytes(&reason, 160)
            ),
            json!({ "goals": goals.len() }),
        );
        Ok(json!({
            "taskId": self.task_id,
            "status": "completed",
            "goals": goals.len(),
            "reason": reason,
        })
        .to_string())
    }

    fn tool_retire_intent(&self, args: &Value) -> Result<String, String> {
        let mut ids = arr_i64(args, "ids");
        if ids.is_empty() {
            let one = a_i64(args, "intent_id");
            if one > 0 {
                ids.push(one);
            }
        }
        if ids.is_empty() {
            return Err("ids 不能为空".into());
        }
        let reason = a_str(args, "reason");
        if reason.trim().is_empty() {
            return Err("reason 必填：写清是哪条事实/结论否定了它的前提".into());
        }
        if ids.len() > 6 {
            return Err("单次最多退役 6 条意图，请分轮处理".into());
        }
        let superseded = arr_i64(args, "superseded_by");
        for sid in &superseded {
            if ids.contains(sid) {
                return Err(format!("superseded_by 不能指向本次要退役的意图 #{sid}"));
            }
            match self.state.db.get_intent(*sid).map_err(|e| e.to_string())? {
                Some(it) if it.task_id == self.task_id => {
                    if !matches!(it.state.as_str(), "open" | "pending" | "claimed" | "done") {
                        return Err(format!(
                            "superseded_by #{sid} 当前状态为 {}：替代意图必须存活",
                            it.state
                        ));
                    }
                }
                _ => return Err(format!("superseded_by #{sid} 不存在于当前任务")),
            }
        }
        let mut retired = Vec::new();
        let mut errors = serde_json::Map::new();
        for id in ids {
            let Some(mut it) = self.state.db.get_intent(id).map_err(|e| e.to_string())? else {
                errors.insert(id.to_string(), json!("意图不存在"));
                continue;
            };
            if it.task_id != self.task_id {
                errors.insert(id.to_string(), json!("不属于当前任务"));
                continue;
            }
            match it.state.as_str() {
                "open" | "pending" => {}
                "claimed" | "running" => {
                    errors.insert(
                        id.to_string(),
                        json!("正在执行：先用 kill_work 终止，再退役"),
                    );
                    continue;
                }
                _ => {
                    errors.insert(
                        id.to_string(),
                        json!(format!("已是终态（{}），无需退役", it.state)),
                    );
                    continue;
                }
            }
            it.state = "deleted".into();
            it.stop_reason = format!("planner 退役：{reason}");
            it.update_time = now_string();
            self.state
                .db
                .update_intent(&it)
                .map_err(|e| e.to_string())?;
            retired.push(id);
        }
        if !retired.is_empty() {
            record_activity(
                &self.state,
                self.task_id,
                "intent_retired",
                &self.actor,
                &format!(
                    "退役 {} 条意图：{}",
                    retired.len(),
                    crate::context::truncate_bytes(&reason, 120)
                ),
                json!({ "retired": retired, "supersededBy": superseded }),
            );
        }
        let mut out = json!({ "retired": retired, "retiredCount": retired.len() });
        if !errors.is_empty() {
            out["errors"] = Value::Object(errors);
        }
        Ok(out.to_string())
    }

    fn tool_kill_work(&self, args: &Value) -> Result<String, String> {
        let intent_id = a_i64(args, "intent_id");
        if intent_id <= 0 {
            return Err("intent_id 必填".into());
        }
        let Some(mut it) = self
            .state
            .db
            .get_intent(intent_id)
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("意图 #{intent_id} 不存在"));
        };
        if it.task_id != self.task_id {
            return Err(format!("意图 #{intent_id} 不属于当前任务"));
        }
        if !matches!(
            it.state.as_str(),
            "open" | "pending" | "claimed" | "running"
        ) {
            return Err(format!(
                "意图 #{intent_id} 已是终态（{}），无需终止",
                it.state
            ));
        }
        let reason = {
            let r = a_str(args, "reason");
            if r.is_empty() {
                "planner 终止".into()
            } else {
                r
            }
        };
        it.state = "stopped".into();
        it.stop_reason = reason.clone();
        it.update_time = now_string();
        self.state
            .db
            .update_intent(&it)
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "work_killed",
            &self.actor,
            &format!("终止意图 #{intent_id}：{reason}"),
            json!({ "intentId": intent_id }),
        );
        Ok(json!({ "intentId": intent_id, "state": "stopped", "reason": reason }).to_string())
    }

    fn tool_steer_work(&self, args: &Value) -> Result<String, String> {
        let intent_id = a_i64(args, "intent_id");
        if intent_id <= 0 {
            return Err("intent_id 必填".into());
        }
        let Some(it) = self
            .state
            .db
            .get_intent(intent_id)
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("意图 #{intent_id} 不存在"));
        };
        if it.task_id != self.task_id {
            return Err(format!("意图 #{intent_id} 不属于当前任务"));
        }
        if matches!(
            it.state.as_str(),
            "done" | "deleted" | "stopped" | "exhausted" | "blocked"
        ) {
            return Err(format!(
                "意图 #{intent_id} 已结束（{}），无法纠偏；请改用 add_intent 下新意图",
                it.state
            ));
        }
        let mut msg = a_str(args, "message");
        if msg.is_empty() {
            msg = a_str(args, "instruction");
        }
        if msg.trim().is_empty() {
            return Err("message 必填".into());
        }
        let hint_id = self
            .state
            .db
            .insert(
                "biz_task_hint",
                &[
                    ("task_id", json!(self.task_id)),
                    ("kind", json!("steer")),
                    ("content", json!(format!("[intent #{intent_id}] {msg}"))),
                    ("actor", json!(self.actor)),
                    ("consumed", json!(0)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "work_steered",
            &self.actor,
            &format!(
                "对意图 #{intent_id} 注入纠偏：{}",
                crate::context::truncate_bytes(&msg, 120)
            ),
            json!({ "intentId": intent_id, "hintId": hint_id }),
        );
        Ok(json!({
            "intentId": intent_id,
            "hintId": hint_id,
            "queued": true,
            "note": "worker 下一步动作前会读取该纠偏指令",
        })
        .to_string())
    }

    fn tool_add_hint(&self, args: &Value) -> Result<String, String> {
        let content = a_str(args, "content");
        if content.trim().is_empty() {
            return Err("content 必填".into());
        }
        let kind = {
            let k = a_str(args, "kind");
            if k.is_empty() { "hint".into() } else { k }
        };
        let id = self
            .state
            .db
            .insert(
                "biz_task_hint",
                &[
                    ("task_id", json!(self.task_id)),
                    ("kind", json!(kind)),
                    ("content", json!(content)),
                    ("actor", json!(self.actor)),
                    ("consumed", json!(0)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        upsert_graph_node(
            &self.state,
            self.task_id,
            "hint",
            &format!("hint-{id}"),
            &crate::context::truncate_bytes(&content, 80),
            json!({ "hintId": id, "kind": kind, "content": content }),
            0,
        );
        record_activity(
            &self.state,
            self.task_id,
            "hint_added",
            &self.actor,
            &format!(
                "新增战略提示：{}",
                crate::context::truncate_bytes(&content, 120)
            ),
            json!({ "hintId": id }),
        );
        Ok(json!({ "hintId": id, "kind": kind }).to_string())
    }

    fn tool_add_task_hint(&self, args: &Value) -> Result<String, String> {
        let content = a_str(args, "content");
        if content.trim().is_empty() {
            return Err("content 必填".into());
        }
        let task_id = opt_i64(args, "task_id")
            .filter(|v| *v > 0)
            .unwrap_or(self.task_id);
        if self.state.db.get_task(task_id).ok().flatten().is_none() {
            return Err(format!("任务 #{task_id} 不存在"));
        }
        let kind = {
            let k = a_str(args, "kind");
            if k.is_empty() { "task_hint".into() } else { k }
        };
        let id = self
            .state
            .db
            .insert(
                "biz_task_hint",
                &[
                    ("task_id", json!(task_id)),
                    ("kind", json!(kind)),
                    ("content", json!(content)),
                    ("actor", json!(self.actor)),
                    ("consumed", json!(0)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            task_id,
            "task_hint_added",
            &self.actor,
            &format!(
                "新增任务提示：{}",
                crate::context::truncate_bytes(&content, 120)
            ),
            json!({ "hintId": id }),
        );
        Ok(json!({ "hintId": id, "taskId": task_id, "kind": kind }).to_string())
    }

    fn tool_set_constraints(&self, args: &Value) -> Result<String, String> {
        let items = args
            .get("constraints")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            return Err("constraints 不能为空".into());
        }
        let replace = args
            .get("replace")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if replace {
            self.state
                .db
                .execute(
                    "DELETE FROM biz_constraint WHERE task_id = ?",
                    &[json!(self.task_id)],
                )
                .map_err(|e| e.to_string())?;
        }
        let mut out = Vec::new();
        for item in items {
            let (kind, content) = match &item {
                Value::String(s) => ("note".to_string(), s.trim().to_string()),
                Value::Object(o) => (
                    o.get("kind")
                        .and_then(|v| v.as_str())
                        .unwrap_or("note")
                        .to_string(),
                    o.get("content")
                        .or_else(|| o.get("text"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                ),
                _ => continue,
            };
            if content.is_empty() {
                continue;
            }
            let id = self
                .state
                .db
                .insert(
                    "biz_constraint",
                    &[
                        ("task_id", json!(self.task_id)),
                        ("kind", json!(kind)),
                        ("content", json!(content)),
                        ("enabled", json!(1)),
                        ("create_time", json!(now_string())),
                    ],
                )
                .map_err(|e| e.to_string())?;
            out.push(json!({ "constraintId": id, "kind": kind, "content": content }));
        }
        if out.is_empty() {
            return Err("constraints 中没有有效条目".into());
        }
        record_activity(
            &self.state,
            self.task_id,
            "constraints_set",
            &self.actor,
            &format!("设置 {} 条任务约束", out.len()),
            json!({ "constraints": out }),
        );
        Ok(json!({ "replace": replace, "constraints": out }).to_string())
    }

    // ==================== 事实 / 漏洞 / 复测 / 流量绑定 ====================

    fn finding_rows(&self, task_id: i64, args: &Value) -> Result<String, String> {
        let mut where_sql = String::from("task_id = ?");
        let mut params: Vec<Value> = vec![json!(task_id)];
        let severity = a_str(args, "severity");
        if !severity.is_empty() {
            where_sql.push_str(" AND LOWER(severity) = ?");
            params.push(json!(severity.to_lowercase()));
        }
        let status = a_str(args, "status");
        if !status.is_empty() {
            where_sql.push_str(" AND status = ?");
            params.push(json!(status));
        }
        let limit = a_limit(args, 50, 200);
        let sql = format!(
            "SELECT finding_id AS findingId, task_id AS taskId, asset_id AS assetId, title, severity, status, evidence_level AS evidenceLevel, cvss, cwe, fingerprint, summary, LEFT(detail, 400) AS detailPreview, remediation, create_by AS createBy, create_time AS createTime, update_time AS updateTime FROM biz_finding WHERE {where_sql} ORDER BY finding_id DESC LIMIT ?"
        );
        params.push(json!(limit));
        let rows = self
            .state
            .db
            .query_json(&sql, &params)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "taskId": task_id, "total": rows.len(), "findings": rows }).to_string())
    }

    fn tool_list_findings(&self, args: &Value) -> Result<String, String> {
        self.finding_rows(self.task_id, args)
    }

    fn tool_list_task_findings(&self, args: &Value) -> Result<String, String> {
        let task_id = opt_i64(args, "task_id")
            .filter(|v| *v > 0)
            .unwrap_or(self.task_id);
        self.finding_rows(task_id, args)
    }

    fn tool_list_facts(&self, args: &Value) -> Result<String, String> {
        let mut where_sql = String::from("task_id = ? AND kind = 'fact'");
        let mut params: Vec<Value> = vec![json!(self.task_id)];
        let kw = a_str(args, "keyword");
        if !kw.is_empty() {
            where_sql.push_str(" AND (title ILIKE ? OR content ILIKE ?)");
            let like = format!("%{kw}%");
            params.push(json!(like));
            params.push(json!(like));
        }
        let limit = a_limit(args, 50, 200);
        let sql = format!(
            "SELECT evidence_id AS evidenceId, title, LEFT(content, 600) AS content, sha256, create_time AS createTime FROM biz_evidence WHERE {where_sql} ORDER BY evidence_id DESC LIMIT ?"
        );
        params.push(json!(limit));
        let rows = self
            .state
            .db
            .query_json(&sql, &params)
            .map_err(|e| e.to_string())?;
        let nodes = self
            .state
            .db
            .query_json(
                "SELECT node_id AS nodeId, label, node_key AS nodeKey, create_time AS createTime FROM biz_graph_node WHERE task_id = ? AND kind = 'fact' ORDER BY node_id DESC LIMIT ?",
                &[json!(self.task_id), json!(limit)],
            )
            .unwrap_or_default();
        Ok(json!({ "total": rows.len(), "facts": rows, "factNodes": nodes }).to_string())
    }

    fn load_finding_for_task(&self, finding_id: i64) -> Result<Finding, String> {
        let Some(f) = self
            .state
            .db
            .get_finding(finding_id)
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("漏洞 #{finding_id} 不存在"));
        };
        if f.task_id != self.task_id {
            return Err(format!("漏洞 #{finding_id} 不属于当前任务"));
        }
        Ok(f)
    }

    fn finding_checks(&self, f: &Finding) -> Value {
        let evs = self
            .state
            .db
            .list_evidences(Some(f.task_id), Some(f.finding_id))
            .unwrap_or_default();
        let ev_count = evs
            .iter()
            .filter(|e| {
                f.evidence_ids.contains(&e.evidence_id) || e.finding_id == Some(f.finding_id)
            })
            .count();
        let bindings = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_finding_traffic WHERE finding_id = ?",
                &[json!(f.finding_id)],
            )
            .unwrap_or(0);
        let level_ok = ruoyi_domain::triage::level_rank(&f.evidence_level) >= 2;
        let sev_ok = !matches!(f.severity.as_str(), "critical" | "high")
            || ruoyi_domain::triage::level_rank(&f.evidence_level) >= 3;
        let validate = validate_finding(&f.severity, &f.evidence_level);
        let mut missing: Vec<String> = Vec::new();
        if let Err(err) = &validate {
            missing.push(format!("严重等级/证据等级组合非法：{err}"));
        }
        if !level_ok || !sev_ok {
            missing.push(format!(
                "证据等级不足：{} {} 需 L3+（当前 {}）",
                f.severity, f.title, f.evidence_level
            ));
        }
        if ev_count == 0 {
            missing.push("缺少关联证据（evidence）".into());
        }
        if matches!(f.severity.as_str(), "critical" | "high") && bindings == 0 {
            missing.push("缺少绑定的证明流量（proof traffic）".into());
        }
        if f.summary.trim().is_empty() {
            missing.push("缺少 summary 摘要".into());
        }
        if f.detail.trim().is_empty() {
            missing.push("缺少 detail 详情".into());
        }
        if f.remediation.trim().is_empty() {
            missing.push("缺少 remediation 修复建议".into());
        }
        if f.fingerprint.trim().is_empty() {
            missing.push("缺少 fingerprint 指纹".into());
        }
        let hard_fail = validate.is_err() || !level_ok || !sev_ok || ev_count == 0;
        let verdict = if hard_fail {
            "fail"
        } else if !missing.is_empty() {
            "needs_human"
        } else {
            "pass"
        };
        json!({
            "findingId": f.finding_id,
            "title": f.title,
            "severity": f.severity,
            "status": f.status,
            "evidenceLevel": f.evidence_level,
            "requiredLevel": if matches!(f.severity.as_str(), "critical" | "high") { "L3" } else { "L2" },
            "evidenceCount": ev_count,
            "trafficBindings": bindings,
            "cvss": f.cvss,
            "cwe": f.cwe,
            "checks": [
                { "name": "evidence_level_gate", "passed": level_ok && sev_ok, "detail": format!("证据等级 {} / 定级 {}", f.evidence_level, f.severity) },
                { "name": "evidence_present", "passed": ev_count > 0, "detail": format!("关联证据 {} 条", ev_count) },
                { "name": "traffic_bound", "passed": !matches!(f.severity.as_str(), "critical" | "high") || bindings > 0, "detail": format!("绑定流量 {} 条", bindings) },
                { "name": "summary_present", "passed": !f.summary.trim().is_empty(), "detail": format!("摘要 {} 字", f.summary.chars().count()) },
                { "name": "detail_present", "passed": !f.detail.trim().is_empty(), "detail": format!("详情 {} 字", f.detail.chars().count()) },
                { "name": "remediation_present", "passed": !f.remediation.trim().is_empty(), "detail": format!("修复建议 {} 字", f.remediation.chars().count()) },
                { "name": "fingerprint_present", "passed": !f.fingerprint.is_empty(), "detail": format!("指纹 {}", f.fingerprint) }
            ],
            "missing": missing,
            "verdict": verdict,
        })
    }

    fn tool_audit_finding(&self, args: &Value) -> Result<String, String> {
        let f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
        let checks = self.finding_checks(&f);
        let verdict = checks["verdict"].as_str().unwrap_or("fail").to_string();
        record_activity(
            &self.state,
            self.task_id,
            "finding_audited",
            &self.actor,
            &format!("漏洞 #{} 审计结论：{}", f.finding_id, verdict),
            json!({ "findingId": f.finding_id, "verdict": verdict }),
        );
        Ok(wrap_untrusted("audit_finding", &checks.to_string()))
    }

    fn tool_triage_finding(&self, args: &Value) -> Result<String, String> {
        let mut f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
        let severity = a_str(args, "severity").to_lowercase();
        let status = a_str(args, "status");
        let note = a_str(args, "note");
        let old_sev = f.severity.clone();
        let old_status = f.status.clone();
        if !severity.is_empty() {
            if !matches!(
                severity.as_str(),
                "critical" | "high" | "medium" | "low" | "info"
            ) {
                return Err(format!("非法严重等级: {severity}"));
            }
            f.severity = severity.clone();
        }
        if !status.is_empty() {
            if !matches!(
                status.as_str(),
                "draft" | "confirmed" | "retested" | "false_positive"
            ) {
                return Err("status 仅支持 draft/confirmed/retested/false_positive".into());
            }
            f.status = status.clone();
        }
        validate_finding(&f.severity, &f.evidence_level)
            .map_err(|e| format!("定级校验失败：{e}"))?;
        f.update_time = now_string();
        self.state
            .db
            .update_finding(&f)
            .map_err(|e| e.to_string())?;
        let _ = self.state.db.refresh_task_counts(self.task_id);
        record_activity(
            &self.state,
            self.task_id,
            "finding_triaged",
            &self.actor,
            &format!(
                "漏洞 #{} 裁决：{} {} → {} {}{}",
                f.finding_id,
                old_sev,
                old_status,
                f.severity,
                f.status,
                if note.is_empty() {
                    String::new()
                } else {
                    format!("（{note}）")
                }
            ),
            json!({ "findingId": f.finding_id, "from": { "severity": old_sev, "status": old_status }, "to": { "severity": f.severity, "status": f.status }, "note": note }),
        );
        Ok(json!({
            "findingId": f.finding_id,
            "severity": f.severity,
            "status": f.status,
            "evidenceLevel": f.evidence_level,
        })
        .to_string())
    }

    fn tool_evidence_check(&self, args: &Value) -> Result<String, String> {
        let f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
        let checks = self.finding_checks(&f);
        let ok = checks["verdict"].as_str() == Some("pass");
        Ok(json!({
            "findingId": f.finding_id,
            "ok": ok,
            "requiredLevel": checks["requiredLevel"],
            "currentLevel": f.evidence_level,
            "evidenceCount": checks["evidenceCount"],
            "trafficBindings": checks["trafficBindings"],
            "missing": checks["missing"],
            "verdict": checks["verdict"],
        })
        .to_string())
    }

    fn tool_validate_finding(&self, args: &Value) -> Result<String, String> {
        let (severity, level) = if a_i64(args, "finding_id") > 0 {
            let f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
            (
                {
                    let s = a_str(args, "severity");
                    if s.is_empty() { f.severity } else { s }
                },
                {
                    let l = a_str(args, "evidence_level");
                    if l.is_empty() { f.evidence_level } else { l }
                },
            )
        } else {
            (a_str(args, "severity"), a_str(args, "evidence_level"))
        };
        let result = validate_finding(&severity, &level);
        Ok(json!({
            "severity": severity,
            "evidenceLevel": level,
            "valid": result.is_ok(),
            "error": result.err(),
        })
        .to_string())
    }

    fn tool_record_finding_retest_result(&self, args: &Value) -> Result<String, String> {
        let mut f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
        let status = {
            let s = a_str(args, "status");
            if s.is_empty() { "retested".into() } else { s }
        };
        if !matches!(
            status.as_str(),
            "draft" | "confirmed" | "retested" | "false_positive"
        ) {
            return Err("status 仅支持 draft/confirmed/retested/false_positive".into());
        }
        let level = {
            let l = a_str(args, "evidence_level");
            if l.is_empty() {
                f.evidence_level.clone()
            } else {
                l.to_uppercase()
            }
        };
        validate_finding(&f.severity, &level).map_err(|e| format!("定级校验失败：{e}"))?;
        let note = a_str(args, "note");
        f.status = status.clone();
        f.evidence_level = level.clone();
        f.update_time = now_string();
        self.state
            .db
            .update_finding(&f)
            .map_err(|e| e.to_string())?;
        let retest_id = self
            .state
            .db
            .insert(
                "biz_finding_retest",
                &[
                    ("finding_id", json!(f.finding_id)),
                    ("task_id", json!(f.task_id)),
                    ("status", json!(status)),
                    ("evidence_level", json!(level)),
                    ("note", json!(note)),
                    ("create_by", json!(self.actor)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "finding_retest",
            &self.actor,
            &format!("漏洞 #{} 复测登记：{}（{}）", f.finding_id, status, level),
            json!({ "findingId": f.finding_id, "retestId": retest_id }),
        );
        Ok(json!({
            "retestId": retest_id,
            "findingId": f.finding_id,
            "findingStatus": status,
            "evidenceLevel": level,
        })
        .to_string())
    }

    fn tool_get_finding_retest_context(&self, args: &Value) -> Result<String, String> {
        let f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
        let retests = self
            .state
            .db
            .query_json(
                "SELECT retest_id AS retestId, status, evidence_level AS evidenceLevel, note, create_by AS createBy, create_time AS createTime FROM biz_finding_retest WHERE finding_id = ? ORDER BY retest_id DESC LIMIT 50",
                &[json!(f.finding_id)],
            )
            .map_err(|e| e.to_string())?;
        let traffic = self
            .state
            .db
            .query_json(
                "SELECT b.binding_id AS bindingId, b.traffic_id AS trafficId, b.role, b.note, b.snapshot_sha256 AS snapshotSha256, t.method, t.url, t.status_code AS statusCode, t.create_time AS createTime FROM biz_finding_traffic b LEFT JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? ORDER BY b.binding_id DESC",
                &[json!(f.finding_id)],
            )
            .map_err(|e| e.to_string())?;
        let evidences = self
            .state
            .db
            .list_evidences(Some(self.task_id), Some(f.finding_id))
            .map_err(|e| e.to_string())?;
        let ev_json: Vec<Value> = evidences
            .iter()
            .map(|e| {
                json!({
                    "evidenceId": e.evidence_id,
                    "kind": e.kind,
                    "title": e.title,
                    "contentPreview": crate::context::truncate_bytes(&e.content, 300),
                    "sha256": e.sha256,
                    "createTime": e.create_time,
                })
            })
            .collect();
        let checks = self.finding_checks(&f);
        Ok(wrap_untrusted(
            "get_finding_retest_context",
            &json!({
                "finding": {
                    "findingId": f.finding_id,
                    "title": f.title,
                    "severity": f.severity,
                    "status": f.status,
                    "evidenceLevel": f.evidence_level,
                    "summary": f.summary,
                    "detail": f.detail,
                    "remediation": f.remediation,
                    "cwe": f.cwe,
                    "cvss": f.cvss,
                    "fingerprint": f.fingerprint,
                    "evidenceIds": f.evidence_ids,
                },
                "retests": retests,
                "traffic": traffic,
                "evidences": ev_json,
                "audit": checks,
            })
            .to_string(),
        ))
    }

    fn tool_get_finding_traffic(&self, args: &Value) -> Result<String, String> {
        let f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
        let rows = self
            .state
            .db
            .query_json(
                "SELECT b.binding_id AS bindingId, b.traffic_id AS trafficId, b.role, b.note, b.snapshot_sha256 AS snapshotSha256, b.version, b.create_time AS createTime, t.method, t.url, t.status_code AS statusCode, LEFT(t.resp_body, 300) AS respPreview FROM biz_finding_traffic b LEFT JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? ORDER BY b.binding_id DESC",
                &[json!(f.finding_id)],
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({ "findingId": f.finding_id, "total": rows.len(), "traffic": rows }).to_string())
    }

    fn tool_bind_finding_traffic(&self, args: &Value) -> Result<String, String> {
        let f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
        let traffic_id = a_i64(args, "traffic_id");
        if traffic_id <= 0 {
            return Err("traffic_id 必填".into());
        }
        let Some(t) = self
            .state
            .db
            .query_one(
                "SELECT traffic_id AS id, resp_sha256 AS sha FROM biz_traffic WHERE traffic_id = ? AND task_id = ?",
                &[json!(traffic_id), json!(self.task_id)],
            )
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("流量 #{traffic_id} 不存在或不属于当前任务"));
        };
        let sha = t["sha"].as_str().unwrap_or("").to_string();
        let role = {
            let r = a_str(args, "role");
            if r.is_empty() { "proof".into() } else { r }
        };
        let note = {
            let n = a_str(args, "note");
            if n.is_empty() {
                "由 Agent 绑定到漏洞".into()
            } else {
                n
            }
        };
        let ver = self
            .state
            .db
            .query_i64(
                "SELECT COALESCE(MAX(version),0) FROM biz_finding_traffic WHERE finding_id = ?",
                &[json!(f.finding_id)],
            )
            .unwrap_or(0)
            + 1;
        let binding_id = self
            .state
            .db
            .insert(
                "biz_finding_traffic",
                &[
                    ("finding_id", json!(f.finding_id)),
                    ("task_id", json!(self.task_id)),
                    ("traffic_id", json!(traffic_id)),
                    ("note", json!(note)),
                    ("role", json!(role)),
                    ("snapshot_sha256", json!(sha)),
                    ("version", json!(ver)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        let _ = self.state.db.execute(
            "UPDATE biz_traffic SET evidence_role = ? WHERE traffic_id = ?",
            &[json!(role), json!(traffic_id)],
        );
        record_activity(
            &self.state,
            self.task_id,
            "finding_traffic_bound",
            &self.actor,
            &format!("漏洞 #{} 绑定流量 #{}（{role}）", f.finding_id, traffic_id),
            json!({ "findingId": f.finding_id, "trafficId": traffic_id, "bindingId": binding_id }),
        );
        Ok(json!({
            "bindingId": binding_id,
            "findingId": f.finding_id,
            "trafficId": traffic_id,
            "role": role,
            "version": ver,
        })
        .to_string())
    }

    fn tool_update_finding_report(&self, args: &Value) -> Result<String, String> {
        let mut f = self.load_finding_for_task(a_i64(args, "finding_id"))?;
        let title = a_str(args, "title");
        if !title.is_empty() {
            f.title = title;
        }
        let summary = a_str(args, "summary");
        if !summary.is_empty() {
            f.summary = summary;
        }
        let detail = a_str(args, "detail");
        if !detail.is_empty() {
            f.detail = detail;
        }
        let remediation = a_str(args, "remediation");
        if !remediation.is_empty() {
            f.remediation = remediation;
        }
        let severity = a_str(args, "severity").to_lowercase();
        if !severity.is_empty() {
            f.severity = severity;
        }
        let cwe = a_str(args, "cwe");
        if !cwe.is_empty() {
            f.cwe = cwe;
        }
        if let Some(v) = args.get("cvss").and_then(|v| v.as_f64()) {
            f.cvss = v;
        }
        validate_finding(&f.severity, &f.evidence_level)
            .map_err(|e| format!("定级校验失败：{e}"))?;
        f.update_time = now_string();
        self.state
            .db
            .update_finding(&f)
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "finding_updated",
            &self.actor,
            &format!(
                "更新漏洞 #{} 报告内容：{}",
                f.finding_id,
                crate::context::truncate_bytes(&f.title, 60)
            ),
            json!({ "findingId": f.finding_id }),
        );
        Ok(json!({
            "findingId": f.finding_id,
            "title": f.title,
            "severity": f.severity,
            "cvss": f.cvss,
            "cwe": f.cwe,
        })
        .to_string())
    }

    // ==================== 图谱节点 / 摘要 / 输出 / 附件 ====================

    fn tool_node_detail(&self, args: &Value, allow_task: bool) -> Result<String, String> {
        let task_id = if allow_task {
            opt_i64(args, "task_id")
                .filter(|v| *v > 0)
                .unwrap_or(self.task_id)
        } else {
            self.task_id
        };
        let node_id = opt_i64(args, "node_id")
            .or_else(|| opt_i64(args, "nodeId"))
            .unwrap_or(0);
        if node_id <= 0 {
            return Err("node_id 必填".into());
        }
        let Some(mut node) = self
            .state
            .db
            .query_one(
                "SELECT node_id AS nodeId, task_id AS taskId, kind, node_key AS nodeKey, label, props, anchor_asset_id AS anchorAssetId, create_time AS createTime FROM biz_graph_node WHERE node_id = ? AND task_id = ?",
                &[json!(node_id), json!(task_id)],
            )
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("节点 #{node_id} 不存在于任务 #{task_id}"));
        };
        let props = parse_json_col(node.get("props").unwrap_or(&Value::Null));
        if let Some(obj) = node.as_object_mut() {
            obj.insert("props".into(), props.clone());
        }
        let outgoing = self
            .state
            .db
            .query_json(
                "SELECT e.edge_id AS edgeId, e.kind, e.dst_id AS nodeId, n.kind AS nodeKind, n.label, n.node_key AS nodeKey FROM biz_graph_edge e LEFT JOIN biz_graph_node n ON n.node_id = e.dst_id WHERE e.src_id = ? AND e.task_id = ? ORDER BY e.edge_id",
                &[json!(node_id), json!(task_id)],
            )
            .unwrap_or_default();
        let incoming = self
            .state
            .db
            .query_json(
                "SELECT e.edge_id AS edgeId, e.kind, e.src_id AS nodeId, n.kind AS nodeKind, n.label, n.node_key AS nodeKey FROM biz_graph_edge e LEFT JOIN biz_graph_node n ON n.node_id = e.src_id WHERE e.dst_id = ? AND e.task_id = ? ORDER BY e.edge_id",
                &[json!(node_id), json!(task_id)],
            )
            .unwrap_or_default();
        let kind = node["kind"].as_str().unwrap_or("").to_string();
        let mut related = Value::Null;
        if kind == "finding" {
            if let Some(fid) = props.get("findingId").and_then(|v| v.as_i64()) {
                related = self
                    .state
                    .db
                    .query_one(
                        "SELECT finding_id AS findingId, title, severity, status, evidence_level AS evidenceLevel, cvss, cwe, summary, detail, remediation, create_time AS createTime FROM biz_finding WHERE finding_id = ?",
                        &[json!(fid)],
                    )
                    .unwrap_or(None)
                    .unwrap_or(Value::Null);
            }
        } else if kind == "fact" {
            if let Some(eid) = props.get("evidenceId").and_then(|v| v.as_i64()) {
                related = self
                    .state
                    .db
                    .query_one(
                        "SELECT evidence_id AS evidenceId, kind, title, content, sha256, create_time AS createTime FROM biz_evidence WHERE evidence_id = ?",
                        &[json!(eid)],
                    )
                    .unwrap_or(None)
                    .unwrap_or(Value::Null);
            }
        }
        Ok(wrap_untrusted(
            "node_detail",
            &json!({
                "node": node,
                "outgoing": outgoing,
                "incoming": incoming,
                "related": related,
            })
            .to_string(),
        ))
    }

    fn tool_get_task_graph(&self, args: &Value) -> Result<String, String> {
        let task_id = opt_i64(args, "task_id")
            .filter(|v| *v > 0)
            .unwrap_or(self.task_id);
        let view = {
            let v = a_str(args, "view");
            if v.is_empty() { "summary".into() } else { v }
        };
        let text = graph_overview(&self.state, task_id, &view);
        Ok(json!({ "taskId": task_id, "view": view, "graph": text }).to_string())
    }

    fn tool_expand_digest(&self, args: &Value) -> Result<String, String> {
        let digest_id = opt_i64(args, "node_id")
            .or_else(|| opt_i64(args, "digest_id"))
            .unwrap_or(0);
        let limit = a_limit(args, 50, 200);
        if digest_id > 0 {
            let Some(node) = self
                .state
                .db
                .query_one(
                    "SELECT node_id AS nodeId, kind, node_key AS nodeKey, label, props FROM biz_graph_node WHERE node_id = ? AND task_id = ?",
                    &[json!(digest_id), json!(self.task_id)],
                )
                .map_err(|e| e.to_string())?
            else {
                return Err(format!("摘要节点 #{digest_id} 不存在"));
            };
            let props = parse_json_col(node.get("props").unwrap_or(&Value::Null));
            let member_ids: Vec<i64> = props
                .get("members")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            x.as_i64().or_else(|| {
                                x.get("id")
                                    .or_else(|| x.get("nodeId"))
                                    .and_then(|v| v.as_i64())
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut members = Vec::new();
            for mid in member_ids.into_iter().take(limit as usize) {
                if let Some(m) = self
                    .state
                    .db
                    .query_one(
                        "SELECT node_id AS id, kind, node_key AS nodeKey, label AS summary, props FROM biz_graph_node WHERE node_id = ? AND task_id = ?",
                        &[json!(mid), json!(self.task_id)],
                    )
                    .map_err(|e| e.to_string())?
                {
                    let mp = parse_json_col(m.get("props").unwrap_or(&Value::Null));
                    let state = mp
                        .get("state")
                        .or_else(|| mp.get("status"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let confidence = mp.get("confidence").cloned().unwrap_or(Value::Null);
                    members.push(json!({
                        "id": mid,
                        "kind": m["kind"],
                        "summary": m["summary"],
                        "state": state,
                        "confidence": confidence,
                    }));
                }
            }
            return Ok(
                json!({ "digestId": digest_id, "label": node["label"], "members": members })
                    .to_string(),
            );
        }
        // 无节点 id：返回概览同形状的 recent_facts / recent_done_intents
        let facts = self
            .state
            .db
            .query_json(
                "SELECT node_id AS id, label AS summary, props, create_time AS createTime FROM biz_graph_node WHERE task_id = ? AND kind = 'fact' ORDER BY node_id DESC LIMIT ?",
                &[json!(self.task_id), json!(limit)],
            )
            .unwrap_or_default();
        let recent_facts: Vec<Value> = facts
            .into_iter()
            .map(|f| {
                let p = parse_json_col(f.get("props").unwrap_or(&Value::Null));
                json!({
                    "id": f["id"],
                    "summary": f["summary"],
                    "state": "fact",
                    "confidence": p.get("confidence").cloned().unwrap_or(Value::Null),
                    "createTime": f["createTime"],
                })
            })
            .collect();
        let intents = self
            .state
            .db
            .list_intents(self.task_id, None)
            .unwrap_or_default();
        let recent_done_intents: Vec<Value> = intents
            .into_iter()
            .filter(|i| i.state == "done")
            .rev()
            .take(limit as usize)
            .map(|i| {
                json!({
                    "id": i.intent_id,
                    "summary": i.summary,
                    "state": i.state,
                    "confidence": Value::Null,
                    "tokens": i.tokens,
                })
            })
            .collect();
        Ok(json!({
            "recent_facts": recent_facts,
            "recent_done_intents": recent_done_intents,
        })
        .to_string())
    }

    fn tool_read_output(&self, args: &Value) -> Result<String, String> {
        let mut raw = a_str(args, "path");
        if raw.is_empty() {
            raw = a_str(args, "file");
        }
        if raw.trim().is_empty() {
            return Err("path 必填（任务工作目录下的相对路径或绝对路径）".into());
        }
        let p = std::path::Path::new(raw.trim());
        let base = std::fs::canonicalize(&self.workdir).unwrap_or_else(|_| self.workdir.clone());
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.workdir.join(p)
        };
        let canon = std::fs::canonicalize(&full).map_err(|e| format!("文件不存在: {e}"))?;
        if !canon.starts_with(&base) {
            return Err("path 必须位于任务工作目录内".into());
        }
        let text = std::fs::read_to_string(&canon).map_err(|e| format!("读取失败: {e}"))?;
        let lines: Vec<&str> = text.lines().collect();
        let offset = opt_i64(args, "offset")
            .or_else(|| opt_i64(args, "start"))
            .or_else(|| opt_i64(args, "start_line"))
            .unwrap_or(0)
            .max(0) as usize;
        let limit = opt_i64(args, "limit")
            .or_else(|| opt_i64(args, "lines"))
            .or_else(|| opt_i64(args, "end"))
            .map(|v| if v > 0 { v as usize } else { 200 })
            .unwrap_or(200)
            .clamp(1, 2000);
        let slice: Vec<&str> = lines.iter().skip(offset).take(limit).copied().collect();
        let content = crate::context::truncate_bytes(&slice.join("\n"), 16000);
        Ok(wrap_untrusted(
            "read_output",
            &json!({
                "path": canon.display().to_string(),
                "totalLines": lines.len(),
                "offset": offset,
                "limit": limit,
                "content": content,
            })
            .to_string(),
        ))
    }

    fn tool_list_artifacts(&self, args: &Value) -> Result<String, String> {
        let finding_id = a_i64(args, "finding_id");
        let task_id = if finding_id > 0 {
            self.state
                .db
                .get_finding(finding_id)
                .ok()
                .flatten()
                .map(|f| f.task_id)
                .unwrap_or(self.task_id)
        } else {
            self.task_id
        };
        let mut where_sql = String::from("task_id = ?");
        let mut params: Vec<Value> = vec![json!(task_id)];
        if finding_id > 0 {
            where_sql.push_str(" AND finding_id = ?");
            params.push(json!(finding_id));
        }
        let sql = format!(
            "SELECT artifact_id AS artifactId, task_id AS taskId, finding_id AS findingId, filename, content_type AS contentType, size, sha256, kind, create_by AS createBy, create_time AS createTime FROM biz_artifact WHERE {where_sql} ORDER BY artifact_id DESC LIMIT 200"
        );
        let rows = self
            .state
            .db
            .query_json(&sql, &params)
            .map_err(|e| e.to_string())?;
        let used = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_artifact WHERE task_id = ?",
                &[json!(task_id)],
            )
            .unwrap_or(0);
        let max = self
            .state
            .db
            .config_by_key("biz.artifact.max_count")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(100);
        Ok(json!({
            "taskId": task_id,
            "total": rows.len(),
            "quota": { "used": used, "max": max },
            "artifacts": rows,
        })
        .to_string())
    }

    // ==================== 资产 / 公司范围 ====================

    fn tool_list_untested_assets(&self, args: &Value) -> Result<String, String> {
        let limit = a_limit(args, 50, 500) as usize;
        let assets = self
            .state
            .db
            .list_assets_by_task(self.task_id)
            .map_err(|e| e.to_string())?;
        let fact_nodes = self
            .state
            .db
            .query_json(
                "SELECT anchor_asset_id AS assetId, props, label FROM biz_graph_node WHERE task_id = ? AND kind = 'fact'",
                &[json!(self.task_id)],
            )
            .unwrap_or_default();
        let findings = self
            .state
            .db
            .query_json(
                "SELECT DISTINCT asset_id AS assetId FROM biz_finding WHERE task_id = ? AND asset_id > 0",
                &[json!(self.task_id)],
            )
            .unwrap_or_default();
        let mut covered_ids: std::collections::HashSet<i64> = findings
            .iter()
            .filter_map(|r| r["assetId"].as_i64())
            .collect();
        let mut covered_text = String::new();
        for n in &fact_nodes {
            if let Some(aid) = n["assetId"].as_i64() {
                if aid > 0 {
                    covered_ids.insert(aid);
                }
            }
            if let Some(p) = n.get("props").and_then(|v| v.as_str()) {
                covered_text.push_str(p);
            }
            if let Some(l) = n.get("label").and_then(|v| v.as_str()) {
                covered_text.push_str(l);
            }
        }
        let covered_lower = covered_text.to_lowercase();
        let rows: Vec<Value> = assets
            .into_iter()
            .filter(|a| a.status == "active")
            .filter(|a| {
                !covered_ids.contains(&a.asset_id)
                    && (a.host.is_empty() || !covered_lower.contains(&a.host.to_lowercase()))
            })
            .take(limit)
            .map(|a| {
                json!({
                    "assetId": a.asset_id,
                    "host": a.host,
                    "port": a.port,
                    "protocol": a.protocol,
                    "service": a.service,
                    "fingerprint": a.fingerprint,
                    "inScope": a.in_scope,
                })
            })
            .collect();
        Ok(json!({ "taskId": self.task_id, "total": rows.len(), "assets": rows }).to_string())
    }

    fn tool_delete_assets_by_host(&self, args: &Value) -> Result<String, String> {
        let raw = a_str(args, "host");
        if raw.trim().is_empty() {
            return Err("host 必填".into());
        }
        let host = normalize_host(raw.trim());
        let ids = self
            .state
            .db
            .query_json(
                "SELECT asset_id AS id FROM biz_asset WHERE task_id = ? AND LOWER(host) = LOWER(?)",
                &[json!(self.task_id), json!(host)],
            )
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter_map(|r| r["id"].as_i64())
            .collect::<Vec<i64>>();
        if ids.is_empty() {
            return Ok(json!({ "host": host, "deleted": 0 }).to_string());
        }
        self.state
            .db
            .delete_assets(&ids)
            .map_err(|e| e.to_string())?;
        for id in &ids {
            let _ = self.state.db.execute(
                "UPDATE biz_graph_node SET anchor_asset_id = 0 WHERE task_id = ? AND anchor_asset_id = ?",
                &[json!(self.task_id), json!(id)],
            );
        }
        let _ = self.state.db.refresh_task_counts(self.task_id);
        record_activity(
            &self.state,
            self.task_id,
            "assets_deleted",
            &self.actor,
            &format!("按主机删除资产 {host}（{} 条）", ids.len()),
            json!({ "host": host, "assetIds": ids }),
        );
        Ok(json!({ "host": host, "deleted": ids.len(), "assetIds": ids }).to_string())
    }

    fn tool_list_companies(&self, args: &Value) -> Result<String, String> {
        let mut where_sql = String::from("1=1");
        let mut params: Vec<Value> = vec![];
        let kw = a_str(args, "keyword");
        if !kw.is_empty() {
            where_sql.push_str(" AND company_name ILIKE ?");
            params.push(json!(format!("%{kw}%")));
        }
        let limit = a_limit(args, 50, 200);
        params.push(json!(limit));
        let companies = self
            .state
            .db
            .query_json(
                &format!("SELECT company_id AS companyId, company_name AS companyName, remark, create_time AS createTime, update_time AS updateTime FROM biz_company WHERE {where_sql} ORDER BY company_id DESC LIMIT ?"),
                &params,
            )
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for c in companies {
            let cid = c["companyId"].as_i64().unwrap_or(0);
            let scopes = self
                .state
                .db
                .query_json(
                    "SELECT scope_id AS scopeId, target, scope_type AS scopeType, state, source, remark, create_time AS createTime FROM biz_company_scope WHERE company_id = ? ORDER BY scope_id DESC LIMIT 100",
                    &[json!(cid)],
                )
                .unwrap_or_default();
            let targets: Vec<String> = scopes
                .iter()
                .filter_map(|s| s["target"].as_str().map(|t| t.to_lowercase()))
                .collect();
            let asset_count = if targets.is_empty() {
                0
            } else {
                let mut total = 0i64;
                for t in &targets {
                    let like = format!("%{t}%");
                    total += self
                        .state
                        .db
                        .query_i64(
                            "SELECT COUNT(*) FROM biz_asset WHERE LOWER(host) LIKE ? OR LOWER(COALESCE(ip,'')) LIKE ?",
                            &[json!(like), json!(like)],
                        )
                        .unwrap_or(0);
                }
                total
            };
            let mut item = c;
            item["scopes"] = json!(scopes);
            item["scopeCount"] = json!(scopes.len());
            item["assetCount"] = json!(asset_count);
            out.push(item);
        }
        Ok(json!({ "total": out.len(), "companies": out }).to_string())
    }

    fn tool_add_company_scope(&self, args: &Value) -> Result<String, String> {
        let target = a_str(args, "target");
        if target.trim().is_empty() {
            return Err("target 必填".into());
        }
        let scope_type = {
            let t = a_str(args, "scope_type");
            if t.is_empty() { "domain".into() } else { t }
        };
        let normalized =
            validate_scope_entry(&target, &scope_type).map_err(|e| format!("范围校验失败：{e}"))?;
        let mut company_id = a_i64(args, "company_id");
        let company_name = a_str(args, "company_name");
        if company_id <= 0 {
            if company_name.trim().is_empty() {
                return Err("需要 company_id 或 company_name".into());
            }
            let existing = self
                .state
                .db
                .query_one(
                    "SELECT company_id AS id FROM biz_company WHERE company_name = ? LIMIT 1",
                    &[json!(company_name.trim())],
                )
                .map_err(|e| e.to_string())?;
            company_id = match existing.and_then(|r| r["id"].as_i64()) {
                Some(id) => id,
                None => self
                    .state
                    .db
                    .insert(
                        "biz_company",
                        &[
                            ("company_name", json!(company_name.trim())),
                            ("remark", json!("")),
                            ("create_time", json!(now_string())),
                            ("update_time", json!(now_string())),
                        ],
                    )
                    .map_err(|e| e.to_string())?,
            };
        } else {
            let exists = self
                .state
                .db
                .query_i64(
                    "SELECT COUNT(*) FROM biz_company WHERE company_id = ?",
                    &[json!(company_id)],
                )
                .unwrap_or(0);
            if exists == 0 {
                return Err(format!("公司 #{company_id} 不存在"));
            }
        }
        let dup = self
            .state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_company_scope WHERE company_id = ? AND LOWER(target) = LOWER(?)",
                &[json!(company_id), json!(normalized)],
            )
            .unwrap_or(0);
        if dup > 0 {
            return Err(format!("公司 #{company_id} 已存在范围 {normalized}"));
        }
        let remark = a_str(args, "remark");
        let scope_id = self
            .state
            .db
            .insert(
                "biz_company_scope",
                &[
                    ("company_id", json!(company_id)),
                    ("target", json!(normalized)),
                    ("scope_type", json!(scope_type)),
                    ("state", json!("approved")),
                    ("source", json!("agent")),
                    ("remark", json!(remark)),
                    ("create_time", json!(now_string())),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(json!({
            "companyId": company_id,
            "scopeId": scope_id,
            "target": normalized,
            "scopeType": scope_type,
            "state": "approved",
        })
        .to_string())
    }
}
