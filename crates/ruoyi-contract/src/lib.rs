//! Pure Agent capability-contract policy core（Contract-1：Schema 装配与运行期执行一致性）。
//!
//! 本 crate **零外部依赖**，供 `ruoyi-server::agent_contract` 复用，同时作为 Kani 有界模型检验
//! （bounded model checking）的目标：`#[cfg(kani)] mod proofs` 中的 proof harness 会对所有合法输入
//! 验证纯策略函数满足前后置契约（见 `.github/workflows/formal-verification.yml`）。
//! 形式化参考规格同时见 `contracts/rattle/src/lib.rt`（可选，需自托管 x86-64 Linux 验证）。
#![forbid(unsafe_code)]
// `cfg(kani)` 由 cargo-kani 在形式化验证时注入（Cargo check-cfg 未声明），普通构建允许该 cfg。
#![allow(unexpected_cfgs)]

use std::collections::BTreeSet;

/// `worker-<digits>` 槽位后缀判定：`rest` 非空且全部为 ASCII 数字。
/// 抽为纯函数以支持 Kani 对有界字节缓冲证明非空与字符集不变量。
pub fn all_ascii_digits_nonempty(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_digit())
}

/// 将池槽位执行者名（如 `worker-2`）归一到 Agent 档案 key（`worker`）；专家 key 原样保留。
pub fn canonical_agent_key(actor: &str) -> String {
    let a = actor.trim();
    if let Some(rest) = a.strip_prefix("worker-") {
        if all_ascii_digits_nonempty(rest.as_bytes()) {
            return "worker".to_string();
        }
    }
    a.to_string()
}

/// 白名单统一语义（工具 / 技能 / MCP 绑定共用）：
/// - `list_is_empty = true`：未显式限定，允许全部启用项；
/// - `list_is_empty = false`：仅当 `exact_match = true` 时允许（**绝不**在未命中时回退全量）。
pub fn whitelist_permits(list_is_empty: bool, exact_match: bool) -> bool {
    list_is_empty || exact_match
}

/// `requires`：`enabled_skills` 为该 Agent 绑定技能列表；`name` 非空。
/// `ensures`：绑定列表非空时仅允许列表内技能；为空（未显式分配）时允许所有全局启用技能。
pub fn skill_allowed(enabled_skills: &[String], name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    let exact = enabled_skills.iter().any(|s| s.trim() == name);
    whitelist_permits(enabled_skills.is_empty(), exact)
}

/// `mcp_allowed_flags`：纯布尔形式（供形式化验证直接刻画「直接可见 ∪ 技能解锁」）。
pub fn mcp_allowed_flags(direct: bool, unlocked: bool) -> bool {
    direct || unlocked
}

/// `requires`：`effective_mcp` 为直接可见且全局启用的 MCP 服务集合，`unlocked_mcps` 为技能解锁集合。
/// `ensures`：结果成立当且仅当 `server` 属于 `effective_mcp ∪ unlocked_mcps`。
pub fn mcp_allowed(
    effective_mcp: &BTreeSet<String>,
    unlocked_mcps: &BTreeSet<String>,
    server: &str,
) -> bool {
    mcp_allowed_flags(
        effective_mcp.contains(server),
        unlocked_mcps.contains(server),
    )
}

/// `requires`：`agent_cap` / `task_cap` 为已归一化的非负上限秒数（0 表示不限）。
/// `ensures`：两者均不限时返回 0；否则返回所有非零上限的最小值（不超过任一非零上限）。
pub fn effective_run_seconds_capped(agent_cap: u64, task_cap: u64) -> u64 {
    match (agent_cap, task_cap) {
        (0, 0) => 0,
        (x, 0) | (0, x) => x,
        (x, y) => x.min(y),
    }
}

/// `requires`：`agent_run_seconds` 为 Agent 单次运行秒数配置（<=0 表示不限），
/// `task_remaining_secs` 为任务墙钟预算剩余秒数（<=0 表示任务无墙钟预算或未知）。
/// `ensures`：返回 0 当且仅当两者均不限；非零时不超过任一非零上限，且 Agent 上限不超过 86400s。
pub fn effective_run_seconds(agent_run_seconds: i64, task_remaining_secs: i64) -> u64 {
    let a = if agent_run_seconds > 0 {
        agent_run_seconds.min(86400) as u64
    } else {
        0
    };
    let t = if task_remaining_secs > 0 {
        task_remaining_secs as u64
    } else {
        0
    };
    effective_run_seconds_capped(a, t)
}

/// `requires`：`arg_missing_or_null` 表示参数缺失或为 null，`default_is_null` 表示默认值为 null。
/// `ensures`：仅当参数缺失/null 且默认值非 null 时才填充（绝不覆盖显式传参）。
pub fn default_should_fill(arg_missing_or_null: bool, default_is_null: bool) -> bool {
    arg_missing_or_null && !default_is_null
}

/// `requires`：`globally_enabled` 为全局工具覆写启用状态，`policy_allows` 为 Agent 策略允许状态。
/// `ensures`：仅当全局启用且策略允许时才向 Harness 注入 `bash` Schema。
pub fn bash_enabled(globally_enabled: bool, policy_allows: bool) -> bool {
    globally_enabled && policy_allows
}

/// `requires`：`candidate_enabled` 为候选专家启用状态，`candidate_score` / `best_score` 为路由打分。
/// `ensures`：仅当候选启用且分数严格高于当前最优时才替换（同分保留优先级靠前项）。
pub fn agent_score_better(candidate_enabled: bool, candidate_score: i32, best_score: i32) -> bool {
    candidate_enabled && candidate_score > best_score
}

/// Contract-1 运行期工具放行总判定（`agent_policy_allows` 的核心纯逻辑）：
/// 全局停用恒拒绝；有受限角色 `policy_override` 时仅看 override 集合（不回退 base）；
/// 无 override 时看 Agent 基础允许集合 `in_base_allowed`。
/// Schema 装配与 `execute_raw` 运行期门禁共用此判定语义。
pub fn policy_allows_tool(
    globally_enabled: bool,
    has_policy_override: bool,
    in_policy_override: bool,
    in_base_allowed: bool,
) -> bool {
    if !globally_enabled {
        false
    } else if has_policy_override {
        in_policy_override
    } else {
        in_base_allowed
    }
}

/// Schema 列表是否包含某工具（`apply_tool_overrides` 的过滤判定）：
/// 管理页 `keep_disabled=true` 时全部保留；下发给 Agent 的 Schema 仅保留全局启用工具。
pub fn should_include_tool_in_schema(keep_disabled: bool, globally_enabled: bool) -> bool {
    keep_disabled || globally_enabled
}

/// MCP `visibility_agents` 可见性判定（已解析为标志位）：
/// 列表为空=所有 Agent 可见；非空则要求 `"*"`、原始 key 或归一化 canonical key（如 `worker-3`→`worker`）命中。
pub fn mcp_visibility_flags(
    list_is_empty: bool,
    has_star: bool,
    has_exact: bool,
    has_canonical: bool,
) -> bool {
    if list_is_empty {
        true
    } else {
        has_star || has_exact || has_canonical
    }
}

/// `mcp_server_allowed_for_agent` 的拒绝原因（按检查优先级排列）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpDenyReason {
    ToolDisabled,
    ToolNotAllowed,
    NotAuthorized,
    ServerMissing,
    ServerDisabled,
    VisibilityExcluded,
}

/// MCP 服务调用六重门禁（顺序与 `agent_contract::mcp_server_allowed_for_agent` 完全一致）：
/// 1) `mcp_call` 全局启用；2) Agent 策略允许 `mcp_call`；3) 服务在 `effective ∪ unlocked`；
/// 4) 服务存在；5) 服务全局启用；6) `visibility_agents` 包含该 Agent。
///
/// 关键安全性质：技能 `mcps:` 解锁（`server_authorized=true`）绝不能绕过全局停用（1 / 5）。
pub fn mcp_server_gate(
    mcp_tool_globally_enabled: bool,
    mcp_tool_allowed_for_agent: bool,
    server_authorized: bool,
    server_exists: bool,
    server_enabled: bool,
    visible_to_agent: bool,
) -> Result<(), McpDenyReason> {
    if !mcp_tool_globally_enabled {
        Err(McpDenyReason::ToolDisabled)
    } else if !mcp_tool_allowed_for_agent {
        Err(McpDenyReason::ToolNotAllowed)
    } else if !server_authorized {
        Err(McpDenyReason::NotAuthorized)
    } else if !server_exists {
        Err(McpDenyReason::ServerMissing)
    } else if !server_enabled {
        Err(McpDenyReason::ServerDisabled)
    } else if !visible_to_agent {
        Err(McpDenyReason::VisibilityExcluded)
    } else {
        Ok(())
    }
}

/// 自定义工具名单字符字符集：仅 ASCII 字母、数字、下划线、中划线。
pub fn custom_tool_name_char_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// 自定义工具名字节长度范围：1..=64。
pub fn custom_tool_name_len_ok(byte_len: usize) -> bool {
    byte_len > 0 && byte_len <= 64
}

/// 自定义工具名校验组合（`custom_name_ok` 的纯判定部分）。
pub fn custom_tool_name_ok_flags(byte_len: usize, all_chars_ok: bool) -> bool {
    custom_tool_name_len_ok(byte_len) && all_chars_ok
}

/// 工具可见性上限是否生效（`RUOYI_TOOL_VISIBILITY_LIMIT`：0 表示关闭，>= 目录长度表示不裁剪）。
pub fn visible_limit_active(limit: usize, catalog_len: usize) -> bool {
    limit != 0 && limit < catalog_len
}

/// 裁剪后是否需要在末尾追加 `search_tools`：仅当裁剪生效且前缀中尚未包含 `search_tools`。
/// 防止 `limit` 落在 `search_tools` 原始位置之后时重复下发 Schema（触发 LLM API 400）。
pub fn visible_needs_search_tools(
    limit: usize,
    catalog_len: usize,
    search_tools_in_prefix: bool,
) -> bool {
    visible_limit_active(limit, catalog_len) && !search_tools_in_prefix
}

/// `visible_tool_specs` 输出中 `search_tools` 出现次数的纯函数模型（用于形式化验证无重复、不丢失）。
pub fn visible_search_tools_occurrences(
    limit: usize,
    catalog_len: usize,
    search_tools_pos: Option<usize>,
) -> usize {
    if !visible_limit_active(limit, catalog_len) {
        return match search_tools_pos {
            Some(p) if p < catalog_len => 1,
            _ => 0,
        };
    }
    let in_prefix = matches!(search_tools_pos, Some(p) if p < limit);
    let prefix_count = if in_prefix { 1 } else { 0 };
    let appended = if visible_needs_search_tools(limit, catalog_len, in_prefix) {
        1
    } else {
        0
    };
    prefix_count + appended
}

/// Harness `merge_unique_tools` 合并判定：空名工具忽略，已在列表中的工具不重复追加。
pub fn should_append_dynamic_tool(name_empty: bool, already_present: bool) -> bool {
    !name_empty && !already_present
}

/// 解析技能内容 YAML frontmatter 中的 `mcps:` 声明（与 Pojun 技能 frontmatter 字段一致）。
/// 支持 `[a, b]` 行内数组、`mcps: a, b` 逗号分隔以及缩进 `- item` 列表。
pub fn parse_skill_mcps(content: &str) -> Vec<String> {
    let mut lines = content.lines();
    let Some(first) = lines.next() else {
        return Vec::new();
    };
    if first.trim() != "---" {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    let push_name = |raw: &str, out: &mut Vec<String>| {
        let s = raw
            .trim()
            .trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']')
            .trim()
            .to_string();
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };
    let mut in_mcps_block = false;
    for line in lines {
        let t = line.trim();
        if t == "---" || t == "..." {
            break;
        }
        if let Some(rest) = t.strip_prefix("mcps:") {
            let rest = rest.trim();
            in_mcps_block = rest.is_empty();
            if !rest.is_empty() {
                for part in rest.split(',') {
                    push_name(part, &mut out);
                }
            }
            continue;
        }
        if in_mcps_block {
            if let Some(item) = t.strip_prefix('-') {
                push_name(item, &mut out);
            } else if !t.is_empty() {
                in_mcps_block = false;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_core_examples() {
        assert_eq!(canonical_agent_key("worker-12"), "worker");
        assert_eq!(canonical_agent_key("recon"), "recon");
        assert!(whitelist_permits(true, false));
        assert!(!whitelist_permits(false, false));
        assert!(skill_allowed(&[], "anything"));
        assert!(!skill_allowed(&["a".into()], "b"));
        assert_eq!(effective_run_seconds(300, 120), 120);
        assert_eq!(effective_run_seconds(0, 0), 0);
        assert!(bash_enabled(true, true));
        assert!(!bash_enabled(true, false));
        assert!(agent_score_better(true, 10, 5));
        assert!(!agent_score_better(true, 5, 5));
    }

    #[test]
    fn extended_policy_truth_tables() {
        // policy_allows_tool 全 16 种布尔组合真值表
        for mask in 0u32..16 {
            let g = mask & 1 != 0;
            let ho = mask & 2 != 0;
            let io = mask & 4 != 0;
            let ib = mask & 8 != 0;
            assert_eq!(
                policy_allows_tool(g, ho, io, ib),
                g && if ho { io } else { ib }
            );
            assert_eq!(should_include_tool_in_schema(ho, g), ho || g);
            assert_eq!(
                mcp_visibility_flags(mask & 1 != 0, mask & 2 != 0, mask & 4 != 0, mask & 8 != 0),
                (mask & 1 != 0) || (mask & 2 != 0) || (mask & 4 != 0) || (mask & 8 != 0)
            );
        }
        // mcp_server_gate 全 64 种布尔组合真值表与拒绝优先级
        let reasons = [
            McpDenyReason::ToolDisabled,
            McpDenyReason::ToolNotAllowed,
            McpDenyReason::NotAuthorized,
            McpDenyReason::ServerMissing,
            McpDenyReason::ServerDisabled,
            McpDenyReason::VisibilityExcluded,
        ];
        for mask in 0u32..64 {
            let bits = [
                mask & 1 != 0,
                mask & 2 != 0,
                mask & 4 != 0,
                mask & 8 != 0,
                mask & 16 != 0,
                mask & 32 != 0,
            ];
            let res = mcp_server_gate(bits[0], bits[1], bits[2], bits[3], bits[4], bits[5]);
            let first_fail = bits.iter().position(|b| !*b);
            match first_fail {
                None => assert_eq!(res, Ok(())),
                Some(idx) => assert_eq!(res, Err(reasons[idx])),
            }
            // 技能解锁不能绕过全局停用
            assert!(
                mcp_server_gate(bits[0], bits[1], true, bits[3], bits[4], bits[5]).is_ok()
                    == (bits[0] && bits[1] && bits[3] && bits[4] && bits[5])
            );
        }
        // 自定义工具字符与长度
        assert!(custom_tool_name_char_ok('a'));
        assert!(custom_tool_name_char_ok('Z'));
        assert!(custom_tool_name_char_ok('9'));
        assert!(custom_tool_name_char_ok('_'));
        assert!(custom_tool_name_char_ok('-'));
        assert!(!custom_tool_name_char_ok('.'));
        assert!(!custom_tool_name_char_ok(' '));
        assert!(!custom_tool_name_char_ok('中'));
        assert!(custom_tool_name_len_ok(1));
        assert!(custom_tool_name_len_ok(64));
        assert!(!custom_tool_name_len_ok(0));
        assert!(!custom_tool_name_len_ok(65));
        // search_tools 可见性裁剪模型穷举
        for catalog_len in 1..=70usize {
            let pos = Some(catalog_len / 2);
            for limit in [
                0usize,
                1,
                10,
                38,
                39,
                48,
                49,
                50,
                60,
                120,
                149,
                catalog_len,
                catalog_len + 1,
                usize::MAX,
            ] {
                assert_eq!(
                    visible_search_tools_occurrences(limit, catalog_len, pos),
                    1,
                    "limit={limit} pos={pos:?}"
                );
            }
        }
        assert!(all_ascii_digits_nonempty(b"12"));
        assert!(!all_ascii_digits_nonempty(b""));
        assert!(!all_ascii_digits_nonempty(b"1a"));
        assert!(should_append_dynamic_tool(false, false));
        assert!(!should_append_dynamic_tool(false, true));
        assert!(!should_append_dynamic_tool(true, false));
    }
}

/// Kani 有界模型检验 harness：对符号输入（`kani::any()`）验证所有输入均满足契约不变量。
#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn effective_run_seconds_bounds() {
        let agent_run_seconds: i64 = kani::any();
        let task_remaining_secs: i64 = kani::any();
        let r = effective_run_seconds(agent_run_seconds, task_remaining_secs);
        if agent_run_seconds > 0 {
            assert!(r <= agent_run_seconds as u64);
            assert!(r <= 86400);
        }
        if task_remaining_secs > 0 {
            assert!(r <= task_remaining_secs as u64);
        }
        assert_eq!(r == 0, agent_run_seconds <= 0 && task_remaining_secs <= 0);
    }

    #[kani::proof]
    fn effective_run_seconds_capped_is_min_of_nonzero_caps() {
        let agent_cap: u64 = kani::any();
        let task_cap: u64 = kani::any();
        let r = effective_run_seconds_capped(agent_cap, task_cap);
        if agent_cap > 0 {
            assert!(r <= agent_cap);
        }
        if task_cap > 0 {
            assert!(r <= task_cap);
        }
        if agent_cap > 0 && task_cap > 0 {
            assert_eq!(r, agent_cap.min(task_cap));
            assert!(r == agent_cap || r == task_cap);
        }
        if r == 0 {
            assert!(agent_cap == 0 && task_cap == 0);
        }
    }

    #[kani::proof]
    fn whitelist_never_falls_back_to_all() {
        let list_is_empty: bool = kani::any();
        let exact_match: bool = kani::any();
        let r = whitelist_permits(list_is_empty, exact_match);
        assert_eq!(r, list_is_empty || exact_match);
        if list_is_empty {
            assert!(r);
        }
        if !list_is_empty {
            assert_eq!(r, exact_match);
        }
        if !list_is_empty && !exact_match {
            assert!(!r);
        }
    }

    #[kani::proof]
    fn mcp_allowed_is_union() {
        let direct: bool = kani::any();
        let unlocked: bool = kani::any();
        assert_eq!(mcp_allowed_flags(direct, unlocked), direct || unlocked);
    }

    #[kani::proof]
    fn defaults_only_fill_missing() {
        let missing: bool = kani::any();
        let default_null: bool = kani::any();
        let r = default_should_fill(missing, default_null);
        assert_eq!(r, missing && !default_null);
        if !missing {
            assert!(!r);
        }
        if default_null {
            assert!(!r);
        }
    }

    #[kani::proof]
    fn bash_requires_global_and_policy() {
        let globally_enabled: bool = kani::any();
        let policy_allows: bool = kani::any();
        assert_eq!(
            bash_enabled(globally_enabled, policy_allows),
            globally_enabled && policy_allows
        );
    }

    #[kani::proof]
    fn score_replacement_is_strict_and_enabled() {
        let candidate_enabled: bool = kani::any();
        let candidate_score: i32 = kani::any();
        let best_score: i32 = kani::any();
        let r = agent_score_better(candidate_enabled, candidate_score, best_score);
        assert_eq!(r, candidate_enabled && candidate_score > best_score);
        if !candidate_enabled {
            assert!(!r);
        }
        if candidate_score <= best_score {
            assert!(!r);
        }
    }

    #[kani::proof]
    fn policy_allows_tool_override_and_global_disable() {
        let g: bool = kani::any();
        let ho: bool = kani::any();
        let io: bool = kani::any();
        let ib: bool = kani::any();
        let r = policy_allows_tool(g, ho, io, ib);
        assert_eq!(r, g && if ho { io } else { ib });
        if !g {
            assert!(!r);
        }
        if ho {
            assert_eq!(r, g && io);
        } else {
            assert_eq!(r, g && ib);
        }
    }

    #[kani::proof]
    fn schema_filter_and_runtime_gate_agree_on_global_disable() {
        let keep_disabled: bool = kani::any();
        let g: bool = kani::any();
        let ho: bool = kani::any();
        let io: bool = kani::any();
        let ib: bool = kani::any();
        assert_eq!(
            should_include_tool_in_schema(keep_disabled, g),
            keep_disabled || g
        );
        if !keep_disabled {
            assert_eq!(should_include_tool_in_schema(false, g), g);
        }
        if !should_include_tool_in_schema(false, g) {
            assert!(!policy_allows_tool(g, ho, io, ib));
        }
        // 无 override 时运行期门禁等价于 全局启用 && 基础白名单命中
        assert_eq!(policy_allows_tool(g, false, io, ib), g && ib);
    }

    #[kani::proof]
    fn mcp_visibility_flags_match_list_semantics() {
        let empty: bool = kani::any();
        let star: bool = kani::any();
        let exact: bool = kani::any();
        let canon: bool = kani::any();
        let r = mcp_visibility_flags(empty, star, exact, canon);
        assert_eq!(r, empty || star || exact || canon);
        if empty {
            assert!(r);
        }
        if !empty {
            assert_eq!(r, star || exact || canon);
        }
    }

    #[kani::proof]
    fn mcp_server_gate_priority_and_no_bypass() {
        let a: bool = kani::any();
        let b: bool = kani::any();
        let c: bool = kani::any();
        let d: bool = kani::any();
        let e: bool = kani::any();
        let f: bool = kani::any();
        let res = mcp_server_gate(a, b, c, d, e, f);
        assert_eq!(res.is_ok(), a && b && c && d && e && f);
        if !a {
            assert_eq!(res.err(), Some(McpDenyReason::ToolDisabled));
        } else if !b {
            assert_eq!(res.err(), Some(McpDenyReason::ToolNotAllowed));
        } else if !c {
            assert_eq!(res.err(), Some(McpDenyReason::NotAuthorized));
        } else if !d {
            assert_eq!(res.err(), Some(McpDenyReason::ServerMissing));
        } else if !e {
            assert_eq!(res.err(), Some(McpDenyReason::ServerDisabled));
        } else if !f {
            assert_eq!(res.err(), Some(McpDenyReason::VisibilityExcluded));
        } else {
            assert_eq!(res, Ok(()));
        }
        // 即使已被授权（例如技能 mcps: 解锁），mcp_call 全局停用或服务停用仍恒拒绝
        if !a || !e {
            assert!(mcp_server_gate(a, b, true, d, e, f).is_err());
        }
    }

    #[kani::proof]
    fn custom_tool_name_charset_over_all_chars() {
        let c: char = kani::any();
        let r = custom_tool_name_char_ok(c);
        assert_eq!(r, c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if r {
            assert!(
                ('a'..='z').contains(&c)
                    || ('A'..='Z').contains(&c)
                    || ('0'..='9').contains(&c)
                    || c == '_'
                    || c == '-'
            );
            assert!(c.is_ascii());
        } else {
            assert!(!('a'..='z').contains(&c));
            assert!(!('A'..='Z').contains(&c));
            assert!(!('0'..='9').contains(&c));
            assert!(c != '_' && c != '-');
        }
    }

    #[kani::proof]
    fn custom_tool_name_length_and_flags_bounds() {
        let len: usize = kani::any();
        let all_ok: bool = kani::any();
        assert_eq!(custom_tool_name_len_ok(len), len > 0 && len <= 64);
        let r = custom_tool_name_ok_flags(len, all_ok);
        assert_eq!(r, len > 0 && len <= 64 && all_ok);
        if r {
            assert!(len >= 1 && len <= 64);
            assert!(all_ok);
        }
        if len == 0 || len > 64 || !all_ok {
            assert!(!r);
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn worker_slot_digits_bounded_slice() {
        let arr: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 4);
        let slice = &arr[..len];
        let r = all_ascii_digits_nonempty(slice);
        let mut expected = len > 0;
        let mut i = 0usize;
        while i < len {
            if !slice[i].is_ascii_digit() {
                expected = false;
            }
            i += 1;
        }
        assert_eq!(r, expected);
        if len == 0 {
            assert!(!r);
        }
    }

    #[kani::proof]
    fn search_tools_never_duplicated_or_lost_under_visibility_limit() {
        let limit: usize = kani::any();
        let catalog_len: usize = kani::any();
        let pos: usize = kani::any();
        kani::assume(pos < catalog_len);
        // search_tools 在目录中的任意合法位置（含第 49 位前后），输出中恰好出现 1 次
        assert_eq!(
            visible_search_tools_occurrences(limit, catalog_len, Some(pos)),
            1
        );
        // 即使目录中没有 search_tools，也至多出现 1 次
        assert!(visible_search_tools_occurrences(limit, catalog_len, None) <= 1);
        assert_eq!(
            visible_limit_active(limit, catalog_len),
            limit != 0 && limit < catalog_len
        );
        assert!(!visible_needs_search_tools(limit, catalog_len, true));
        if !visible_limit_active(limit, catalog_len) {
            assert!(!visible_needs_search_tools(limit, catalog_len, false));
        }
    }

    #[kani::proof]
    fn dynamic_tools_merge_never_duplicates_or_appends_empty() {
        let empty: bool = kani::any();
        let present: bool = kani::any();
        let r = should_append_dynamic_tool(empty, present);
        assert_eq!(r, !empty && !present);
        if present {
            assert!(!r);
        }
        if empty {
            assert!(!r);
        }
    }
}
