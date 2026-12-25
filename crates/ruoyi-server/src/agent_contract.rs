//! Agent 能力契约守卫层（借鉴 Rattle 的 `requires` / `ensures` 前后置契约思想）。
//!
//! 核心不变量（Contract-1，Schema/执行一致性）：
//! - `requires`：调用工具 `t` 前，`t` 必须在当前 Agent 的运行期允许集合内，且未被全局工具覆写停用。
//! - `ensures`：凡写入 `ModelRequest.tools` 的工具 Schema，其名称都属于同一允许集合；
//!   凡被 `execute_raw` 拒绝的工具，不会仅因 Schema 下发而被绕过执行门禁。
//!
//! 纯策略核心已抽到零依赖 crate `ruoyi-contract`：由 `.github/workflows/formal-verification.yml`
//! 在 GitHub Actions 上以 Kani 有界模型检验（proof harness）机械验证；同时提供 Rattle 形式化
//! 参考规格 `contracts/rattle/src/lib.rt`（可选，需自托管 x86-64 Linux 验证）。

use crate::routes::p1::{FORCED_READONLY_TOOLS, effective_agent_mcp};
use crate::state::AppState;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};

/// 运行期动态解锁集（进程内共享于 AgentToolExecutor 与 Harness dynamic_tools 回调）。
/// - `unlocked_tools`：`search_tools` 检索命中的延迟工具名（下一轮写入 `ModelRequest.tools`）。
/// - `unlocked_mcps`：已加载技能 frontmatter `mcps:` 声明解锁的 MCP 服务名。
#[derive(Default)]
pub struct RuntimeGrants {
    unlocked_tools: parking_lot::Mutex<BTreeSet<String>>,
    unlocked_mcps: parking_lot::Mutex<BTreeSet<String>>,
}

impl RuntimeGrants {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn unlock_tools<I: IntoIterator<Item = String>>(&self, names: I) {
        let mut set = self.unlocked_tools.lock();
        for n in names {
            if !n.trim().is_empty() {
                set.insert(n);
            }
        }
    }

    pub fn unlock_mcps<I: IntoIterator<Item = String>>(&self, names: I) {
        let mut set = self.unlocked_mcps.lock();
        for n in names {
            if !n.trim().is_empty() {
                set.insert(n);
            }
        }
    }

    pub fn unlocked_tool_names(&self) -> BTreeSet<String> {
        self.unlocked_tools.lock().clone()
    }

    pub fn unlocked_mcp_names(&self) -> BTreeSet<String> {
        self.unlocked_mcps.lock().clone()
    }
}

/// 纯策略函数由 `ruoyi-contract` 提供（Kani 形式化验证目标），此处统一 re-export 保持调用方路径不变。
pub use ruoyi_contract::{
    McpDenyReason, agent_score_better, bash_enabled, canonical_agent_key, custom_tool_name_char_ok,
    custom_tool_name_len_ok, custom_tool_name_ok_flags, effective_run_seconds, mcp_allowed,
    mcp_server_gate, mcp_visibility_flags, parse_skill_mcps, policy_allows_tool,
    should_include_tool_in_schema, skill_allowed, visible_limit_active, visible_needs_search_tools,
    whitelist_permits,
};

/// `requires`：`tool` 非空，`allowed` 为已计算好的运行期允许工具集。
/// `ensures`：当且仅当 `tool ∈ allowed` 时返回 `true`（与 Schema 装配使用同一集合来源）。
pub fn tool_in_set(allowed: &BTreeSet<String>, tool: &str) -> bool {
    allowed.contains(tool)
}

/// MCP 服务 `visibility_agents` 列（JSON 数组字符串）：空数组=对所有 Agent 可见；
/// 非空则要求 `agent_key` 或 `worker-*` 对应的 `worker` 在列表中（也支持 `"*"` 通配）。
pub fn mcp_visible_to_agent(visibility_agents: &str, agent_key: &str) -> bool {
    let list: Vec<String> = match serde_json::from_str::<Value>(visibility_agents.trim()) {
        Ok(Value::Array(arr)) => arr
            .into_iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    if list.is_empty() {
        return mcp_visibility_flags(true, false, false, false);
    }
    let canonical = canonical_agent_key(agent_key);
    let has_star = list.iter().any(|v| v == "*");
    let has_exact = list.iter().any(|v| v == agent_key);
    let has_canonical = list.iter().any(|v| v == &canonical);
    mcp_visibility_flags(false, has_star, has_exact, has_canonical)
}

#[derive(Clone, Debug)]
pub struct ToolOverride {
    pub enabled: bool,
    pub description: String,
    pub defaults: Map<String, Value>,
}

impl Default for ToolOverride {
    fn default() -> Self {
        Self {
            enabled: true,
            description: String::new(),
            defaults: Map::new(),
        }
    }
}

pub fn load_tool_overrides(state: &AppState) -> HashMap<String, ToolOverride> {
    let mut map = HashMap::new();
    let rows = state
        .db
        .query_json(
            "SELECT tool_name, enabled, description_override, defaults_json FROM biz_tool_override",
            &[],
        )
        .unwrap_or_default();
    for r in rows {
        let Some(name) = r["tool_name"].as_str().map(|s| s.to_string()) else {
            continue;
        };
        let defaults: Map<String, Value> = match r.get("defaults_json") {
            Some(Value::String(s)) => serde_json::from_str::<Value>(s)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            Some(Value::Object(o)) => o.clone(),
            _ => Map::new(),
        };
        map.insert(
            name,
            ToolOverride {
                enabled: r["enabled"].as_i64().unwrap_or(1) != 0,
                description: r["description_override"].as_str().unwrap_or("").to_string(),
                defaults,
            },
        );
    }
    map
}

pub fn tool_globally_enabled(overrides: &HashMap<String, ToolOverride>, name: &str) -> bool {
    overrides.get(name).map(|o| o.enabled).unwrap_or(true)
}

/// 将覆写应用到 OpenAI function spec 列表（默认剔除停用工具；`keep_disabled=true` 供管理页显示停用项）。
pub fn apply_tool_overrides(
    specs: Vec<Value>,
    overrides: &HashMap<String, ToolOverride>,
    keep_disabled: bool,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(specs.len());
    for mut s in specs {
        let Some(fname) = s
            .pointer("/function/name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        else {
            continue;
        };
        let ov = overrides.get(&fname);
        let globally_enabled = ov.map(|o| o.enabled).unwrap_or(true);
        if !should_include_tool_in_schema(keep_disabled, globally_enabled) {
            continue;
        }
        if let Some(obj) = s.get_mut("function").and_then(|f| f.as_object_mut()) {
            if let Some(ov) = ov {
                if !ov.description.trim().is_empty() {
                    obj.insert("description".into(), Value::String(ov.description.clone()));
                }
                if !ov.defaults.is_empty() {
                    let mut params = obj
                        .get("parameters")
                        .cloned()
                        .unwrap_or_else(|| json!({"type":"object","properties":{}}));
                    if !params
                        .get("properties")
                        .map(|p| p.is_object())
                        .unwrap_or(false)
                    {
                        params["properties"] = json!({});
                    }
                    if let Some(props) =
                        params.get_mut("properties").and_then(|p| p.as_object_mut())
                    {
                        for (k, v) in &ov.defaults {
                            let entry = props.entry(k.clone()).or_insert_with(|| json!({}));
                            if let Some(eo) = entry.as_object_mut() {
                                eo.insert("default".into(), v.clone());
                            }
                        }
                    }
                    obj.insert("parameters".into(), params);
                }
            }
        }
        out.push(s);
    }
    out
}

/// 执行前用工具默认值补齐缺失（或 null）参数（对齐原版 injectDefaults）。
/// `requires`：`defaults` 为参数名到默认值的映射；`args` 为 JSON 值。
/// `ensures`：返回对象包含 `args` 全部原有非 null 键值，且 `defaults` 中每个键在结果中均非 null（除非原值非 null）。
pub fn apply_defaults_to_args(args: &Value, defaults: &Map<String, Value>) -> Value {
    let mut map = match args.as_object() {
        Some(m) => m.clone(),
        None => Map::new(),
    };
    for (k, v) in defaults {
        let missing = map.get(k).map(|x| x.is_null()).unwrap_or(true);
        if ruoyi_contract::default_should_fill(missing, v.is_null()) {
            map.insert(k.clone(), v.clone());
        }
    }
    Value::Object(map)
}

pub fn defaults_for_tool(
    overrides: &HashMap<String, ToolOverride>,
    tool: &str,
) -> Map<String, Value> {
    overrides
        .get(tool)
        .map(|o| o.defaults.clone())
        .unwrap_or_default()
}

/// Agent 基础允许工具名集合（Schema 装配与 `execute_raw` 运行期门禁共用同一来源）。
/// - `enabled_tools` 为空：全部启用中的领域工具 + 启用中的自定义工具；
/// - `enabled_tools` 非空：仅白名单内且存在于目录/未全局停用的工具（**不再**因为过滤结果为空就回退全量）；
/// - 始终附加启用的强制只读工具、`bash`（未全局停用时）与 `search_tools`；
/// - MCP 可用服务非空（或已有技能解锁 MCP）时附加 `mcp_call` / `mcp_describe` / `refresh_mcp`。
pub fn agent_base_allowed_names(
    state: &AppState,
    agent_key: &str,
    grants: Option<&RuntimeGrants>,
) -> BTreeSet<String> {
    let overrides = load_tool_overrides(state);
    let enabled_custom: BTreeSet<String> = crate::agent_tools::custom_tool_specs(state)
        .iter()
        .filter_map(|s| s.pointer("/function/name").and_then(|v| v.as_str()))
        .map(|s| s.to_string())
        .collect();
    let domain_catalog: BTreeSet<String> = crate::agent_tools::domain_tool_specs()
        .iter()
        .filter_map(|s| s.pointer("/function/name").and_then(|v| v.as_str()))
        .map(|s| s.to_string())
        .collect();
    let catalog: BTreeSet<String> = domain_catalog
        .union(&enabled_custom)
        .filter(|n| tool_globally_enabled(&overrides, n))
        .cloned()
        .collect();

    let enabled_tools = crate::routes::p1::agent_enabled_tools(state, agent_key);
    let mut allowed: BTreeSet<String> = catalog
        .iter()
        .filter(|n| {
            whitelist_permits(
                enabled_tools.is_empty(),
                enabled_tools.iter().any(|e| e == *n),
            )
        })
        .cloned()
        .collect();
    for name in FORCED_READONLY_TOOLS {
        if catalog.contains(*name) {
            allowed.insert((*name).to_string());
        }
    }
    if tool_globally_enabled(&overrides, "bash") {
        allowed.insert("bash".to_string());
    }
    if tool_globally_enabled(&overrides, "search_tools") {
        allowed.insert("search_tools".to_string());
    }
    let unlocked_mcps = grants.map(|g| g.unlocked_mcp_names()).unwrap_or_default();
    if !effective_agent_mcp(state, agent_key).is_empty()
        || unlocked_mcps.iter().any(|m| mcp_server_enabled(state, m))
    {
        for name in ["mcp_call", "mcp_describe", "refresh_mcp"] {
            if tool_globally_enabled(&overrides, name) {
                allowed.insert(name.to_string());
            }
        }
    }
    allowed
}

/// 指定专家运行期允许调用某工具的总判定（含受限角色如 planner/mainagent 的显式策略覆盖）。
pub fn agent_policy_allows(
    state: &AppState,
    agent_key: &str,
    policy_override: Option<&BTreeSet<String>>,
    grants: &RuntimeGrants,
    tool: &str,
) -> bool {
    let overrides = load_tool_overrides(state);
    let globally_enabled = tool_globally_enabled(&overrides, tool);
    match policy_override {
        Some(set) => policy_allows_tool(globally_enabled, true, tool_in_set(set, tool), false),
        None => policy_allows_tool(
            globally_enabled,
            false,
            false,
            tool_in_set(
                &agent_base_allowed_names(state, agent_key, Some(grants)),
                tool,
            ),
        ),
    }
}

/// 查询某个 MCP 服务是否全局启用（技能 mcps 解锁也不能绕过服务停用）。
pub fn mcp_server_enabled(state: &AppState, server_name: &str) -> bool {
    state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_mcp_server WHERE name = ? AND enabled = 1",
            &[json!(server_name)],
        )
        .unwrap_or(0)
        > 0
}

/// 检查某个 MCP 服务对指定 Agent 是否允许调用：`server` 必须在 `effective_agent_mcp` 中
/// 或已被本次运行加载技能的 `mcps:` 解锁，同时必须全局启用且满足 `visibility_agents`。
pub fn mcp_server_allowed_for_agent(
    state: &AppState,
    agent_key: &str,
    policy_override: Option<&BTreeSet<String>>,
    grants: &RuntimeGrants,
    server_name: &str,
) -> Result<(), String> {
    let overrides = load_tool_overrides(state);
    let mcp_tool_globally_enabled = tool_globally_enabled(&overrides, "mcp_call");
    let mcp_tool_allowed_for_agent =
        agent_policy_allows(state, agent_key, policy_override, grants, "mcp_call");
    let effective: BTreeSet<String> = effective_agent_mcp(state, agent_key).into_iter().collect();
    let unlocked: BTreeSet<String> = grants
        .unlocked_mcp_names()
        .into_iter()
        .filter(|m| mcp_server_enabled(state, m))
        .collect();
    let server_authorized = mcp_allowed(&effective, &unlocked, server_name);
    let row = state
        .db
        .query_one(
            "SELECT enabled, visibility_agents FROM biz_mcp_server WHERE name = ?",
            &[json!(server_name)],
        )
        .map_err(|e| e.to_string())?;
    let server_exists = row.is_some();
    let server_enabled = row
        .as_ref()
        .map(|r| r["enabled"].as_i64().unwrap_or(0) != 0)
        .unwrap_or(false);
    let vis = row
        .as_ref()
        .and_then(|r| r["visibility_agents"].as_str())
        .unwrap_or("[]");
    let visible_to_agent = mcp_visible_to_agent(vis, agent_key);

    mcp_server_gate(
        mcp_tool_globally_enabled,
        mcp_tool_allowed_for_agent,
        server_authorized,
        server_exists,
        server_enabled,
        visible_to_agent,
    )
    .map_err(|reason| match reason {
        McpDenyReason::ToolDisabled => "MCP 调用工具已被全局停用".into(),
        McpDenyReason::ToolNotAllowed => {
            format!("MCP 工具 mcp_call 不在 Agent {agent_key} 的可用工具范围内")
        }
        McpDenyReason::NotAuthorized => format!(
            "MCP 服务「{server_name}」未授权给 Agent {agent_key}（不在 enabled_mcp 中，也未由已加载技能的 mcps: 解锁）"
        ),
        McpDenyReason::ServerMissing => format!("MCP 服务「{server_name}」不存在"),
        McpDenyReason::ServerDisabled => format!("MCP 服务「{server_name}」已停用"),
        McpDenyReason::VisibilityExcluded => format!(
            "MCP 服务「{server_name}」的 visibility_agents 不包含 Agent {agent_key}"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_policy_contracts_hold() {
        let skills = vec!["a".to_string(), "b".to_string()];
        assert!(skill_allowed(&skills, "a"));
        assert!(!skill_allowed(&skills, "c"));
        assert!(skill_allowed(&[], "any-enabled-skill"));

        let eff: BTreeSet<String> = ["m1".to_string()].into_iter().collect();
        let unlocked: BTreeSet<String> = ["m2".to_string()].into_iter().collect();
        assert!(mcp_allowed(&eff, &unlocked, "m1"));
        assert!(mcp_allowed(&eff, &unlocked, "m2"));
        assert!(!mcp_allowed(&eff, &unlocked, "m3"));

        assert_eq!(canonical_agent_key("worker-12"), "worker");
        assert_eq!(canonical_agent_key("web_operator"), "web_operator");

        assert_eq!(effective_run_seconds(0, 0), 0);
        assert_eq!(effective_run_seconds(300, 120), 120);
        assert_eq!(effective_run_seconds(300, 600), 300);
        assert_eq!(effective_run_seconds(0, 90), 90);
        for a in [-1, 0, 60, 300] {
            for t in [-1, 0, 40, 900] {
                let r = effective_run_seconds(a, t);
                if a > 0 {
                    assert!(r <= a as u64);
                }
                if t > 0 {
                    assert!(r <= t as u64);
                }
                assert_eq!(r == 0, (a <= 0 && t <= 0));
            }
        }

        assert!(mcp_visible_to_agent("[]", "recon"));
        assert!(mcp_visible_to_agent(r#"["web_operator"]"#, "web_operator"));
        assert!(mcp_visible_to_agent(r#"["worker"]"#, "worker-3"));
        assert!(!mcp_visible_to_agent(r#"["recon"]"#, "web_operator"));
    }

    #[test]
    fn skill_mcps_frontmatter_parsing() {
        let doc = "---\nname: browser-skill\ndescription: test\nmcps:\n  - browser\n  - \"playwright\"\ntags:\n  cwe: [CWE-79]\n---\n# Body\nmcps: [not-body]\n";
        assert_eq!(
            parse_skill_mcps(doc),
            vec!["browser".to_string(), "playwright".to_string()]
        );
        let inline = "---\nmcps: [nmap-mcp, http-mcp]\n---\nbody";
        assert_eq!(
            parse_skill_mcps(inline),
            vec!["nmap-mcp".to_string(), "http-mcp".to_string()]
        );
        assert!(parse_skill_mcps("no frontmatter mcps: [x]").is_empty());
    }

    #[test]
    fn defaults_injection_preserves_explicit_args() {
        let defaults: Map<String, Value> =
            serde_json::from_value(json!({"method":"GET","timeout_s":15})).unwrap();
        let args = json!({"timeout_s":30,"url":"http://example.test"});
        let merged = apply_defaults_to_args(&args, &defaults);
        assert_eq!(merged["method"], "GET");
        assert_eq!(merged["timeout_s"], 30);
        assert_eq!(merged["url"], "http://example.test");
    }
}
