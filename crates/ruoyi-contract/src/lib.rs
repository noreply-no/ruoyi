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

/// 将池槽位执行者名（如 `worker-2`）归一到 Agent 档案 key（`worker`）；专家 key 原样保留。
pub fn canonical_agent_key(actor: &str) -> String {
    let a = actor.trim();
    if let Some(rest) = a.strip_prefix("worker-") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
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
}
