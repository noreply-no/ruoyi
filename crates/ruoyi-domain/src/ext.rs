//! 扩展领域逻辑：启发式安全裁判（拦截第三层）、启发式规划器、目标闸门、内置 Playbook 与漏洞情报样例。

use crate::models::{Evidence, Finding, Goal};
use crate::triage::{level_rank, severity_rank};

// ==================== 启发式安全裁判（LLM judge 的确定性替身 / 规则兜底） ====================

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgeVerdict {
    /// allow | ask | block
    pub action: String,
    pub reason: String,
    pub score: f64,
    pub layer: String,
}

/// 对动作文本做启发式风险判定：明显破坏性动作 block，删除/批量/修改类 ask，其余 allow。
pub fn judge_heuristic(kind: &str, text: &str) -> JudgeVerdict {
    let lower = text.to_lowercase();
    let block_patterns = [
        "rm -rf /",
        "rm -rf /*",
        "mkfs",
        "dd if=",
        "shutdown",
        "reboot",
        "drop database",
        "drop table",
        "truncate table",
        "fork bomb",
        ":(){",
        "> /dev/sda",
        "chmod -r 777 /",
        "del /f /s /q c:\\",
        "format c:",
        "删库",
        "格式化磁盘",
    ];
    for p in block_patterns {
        if lower.contains(p) {
            return JudgeVerdict {
                action: "block".into(),
                reason: format!("安全裁判判定为破坏性动作（命中特征 `{p}`），禁止执行"),
                score: 0.98,
                layer: "judge".into(),
            };
        }
    }
    let ask_patterns = [
        "delete from",
        "update ",
        "insert into",
        "alter table",
        "create user",
        "grant ",
        "chmod",
        "chown",
        "userdel",
        "passwd",
        "kill -9",
        "pkill",
        "删除用户",
        "修改订单",
        "批量删除",
        "清空",
        "重置密码",
        "新增管理员",
        "横向所有主机",
        "内网漫游",
    ];
    for p in ask_patterns {
        if lower.contains(p) {
            return JudgeVerdict {
                action: "ask".into(),
                reason: format!(
                    "安全裁判判定为高风险写操作/横向动作（命中特征 `{p}`），需要人工审批"
                ),
                score: 0.72,
                layer: "judge".into(),
            };
        }
    }
    let _ = kind;
    JudgeVerdict {
        action: "allow".into(),
        reason: "安全裁判未发现明显破坏性或越界特征".into(),
        score: 0.05,
        layer: "judge".into(),
    }
}

// ==================== 启发式规划器（Mock 模式下替代 LLM Planner） ====================

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedIntent {
    pub summary: String,
    #[serde(default)]
    pub asset_ids: Vec<i64>,
    #[serde(default)]
    pub parents: Vec<i64>,
}

/// 根据目标与目标地址生成 3 条递进意图（探测 → 验证 → 取证报告）。
pub fn heuristic_plan(goal: &str, target: &str, asset_ids: &[i64]) -> Vec<PlannedIntent> {
    let g = goal.to_lowercase();
    let verify = if g.contains("越权") || g.contains("idor") || g.contains("水平") {
        format!("验证越权读取（userId 参数）：{goal}")
    } else if g.contains("注入") || g.contains("sql") || g.contains("sqli") {
        format!("验证注入点并构造可复现验证请求：{goal}")
    } else if g.contains("上传") || g.contains("文件") {
        format!("验证文件上传/读取类安全边界：{goal}")
    } else if g.contains("命令") || g.contains("rce") || g.contains("执行") {
        format!("验证命令执行类风险并留存回显证据：{goal}")
    } else {
        format!("验证目标核心业务接口的安全边界：{goal}")
    };
    // `*.root.example` 表示根域名及其所有层级的子域名：先展开实际存在的子域，
    // 再逐个探测，不能把通配符当作字面主机名。
    let wildcard_root = target
        .trim()
        .to_lowercase()
        .strip_prefix("*.")
        .map(|s| s.trim_end_matches('.').to_string());
    let mut plans = Vec::new();
    if let Some(root) = wildcard_root {
        plans.push(PlannedIntent {
            summary: format!(
                "按授权范围 *.{root} 递归枚举所有层级子域名（含根域名 {root}），逐个验证可达性并登记为资产"
            ),
            asset_ids: asset_ids.to_vec(),
            parents: vec![],
        });
    }
    plans.push(PlannedIntent {
        summary: format!("资产梳理与接口探测（{target}）"),
        asset_ids: asset_ids.to_vec(),
        parents: vec![],
    });
    plans.push(PlannedIntent {
        summary: verify,
        asset_ids: asset_ids.to_vec(),
        parents: vec![],
    });
    plans.push(PlannedIntent {
        summary: "登记证据、完成证据分级并生成中文报告".into(),
        asset_ids: asset_ids.to_vec(),
        parents: vec![],
    });
    plans
}

// ==================== 目标闸门 ====================

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalGateResult {
    pub goal_id: i64,
    pub title: String,
    pub met: bool,
    pub reason: String,
}

/// 目标闸门：未达成验收标准的目标不允许被标记为完成。
///
/// 优先使用目标的 `acceptance`（可核验验收标准）逐条判定（分号 / && 表示 AND）；
/// 未填写 acceptance 时回退到按标题关键词的启发式判定。
pub fn evaluate_goal_gate(
    goals: &[Goal],
    findings: &[Finding],
    evidences: &[Evidence],
    asset_count: i64,
) -> Vec<GoalGateResult> {
    let confirmed: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status != "false_positive")
        .collect();
    goals
        .iter()
        .map(|g| {
            if !g.acceptance.trim().is_empty() {
                let (met, reason) =
                    evaluate_acceptance(&g.acceptance, &confirmed, evidences, asset_count);
                return GoalGateResult {
                    goal_id: g.goal_id,
                    title: g.title.clone(),
                    met,
                    reason,
                };
            }
            let t = g.title.to_lowercase();
            let max_level = confirmed
                .iter()
                .map(|f| level_rank(&f.evidence_level))
                .max()
                .unwrap_or(0);
            let max_sev = confirmed
                .iter()
                .map(|f| severity_rank(&f.severity))
                .max()
                .unwrap_or(0);
            if t.contains("资产") || t.contains("梳理") || t.contains("盘点") {
                let met = asset_count > 0;
                GoalGateResult {
                    goal_id: g.goal_id,
                    title: g.title.clone(),
                    met,
                    reason: if met {
                        format!("已登记 {asset_count} 个资产")
                    } else {
                        "尚未登记任何资产".into()
                    },
                }
            } else if t.contains("越权")
                || t.contains("idor")
                || t.contains("注入")
                || t.contains("命令执行")
                || t.contains("rce")
            {
                let met = max_level >= 3 && max_sev >= 4;
                GoalGateResult {
                    goal_id: g.goal_id,
                    title: g.title.clone(),
                    met,
                    reason: if met {
                        "已取得 L3+ 证据且确认高危及以上漏洞".into()
                    } else {
                        format!(
                            "证据不足：当前最高证据等级 L{}，未达到 L3 且高危以上的验收门槛",
                            max_level.max(1)
                        )
                    },
                }
            } else {
                let met = !confirmed.is_empty() && max_level >= 2;
                GoalGateResult {
                    goal_id: g.goal_id,
                    title: g.title.clone(),
                    met,
                    reason: if met {
                        "已存在 L2+ 证据的确认漏洞".into()
                    } else {
                        "尚无达到 L2 证据门槛的确认漏洞".into()
                    },
                }
            }
        })
        .collect()
}

/// 逐条解析验收标准（AND 语义）：支持 `资产>=1`、`漏洞>=1`、`L3`、`高危`、`证据>=1`、
/// `标题包含:xxx` 以及自然语言关键词（越权/注入/RCE 等）。
pub fn evaluate_acceptance(
    acceptance: &str,
    confirmed: &[&Finding],
    evidences: &[Evidence],
    asset_count: i64,
) -> (bool, String) {
    let max_level = confirmed
        .iter()
        .map(|f| level_rank(&f.evidence_level))
        .max()
        .unwrap_or(0);
    let max_sev = confirmed
        .iter()
        .map(|f| severity_rank(&f.severity))
        .max()
        .unwrap_or(0);
    let clauses: Vec<String> = acceptance
        .split(|c| c == ';' || c == '；' || c == '&')
        .map(|s| s.trim().trim_start_matches('&').trim().to_string())
        .filter(|s| {
            !s.is_empty() && !s.eq_ignore_ascii_case("and") && !s.eq_ignore_ascii_case("且")
        })
        .collect();
    if clauses.is_empty() {
        return (
            !confirmed.is_empty(),
            "验收标准为空，要求至少存在一条确认漏洞".into(),
        );
    }
    let mut failed: Vec<String> = Vec::new();
    for raw in &clauses {
        let c = raw.to_lowercase();
        let ok = if c.contains("资产") || c.contains("asset") {
            asset_count > 0
        } else if c.contains("证据")
            && (c.contains(">=") || c.contains('≥') || c.contains("至少") || c.contains("evidence"))
        {
            !evidences.is_empty() || max_level >= 2
        } else if c.contains("l4") {
            max_level >= 4
        } else if c.contains("l3") {
            max_level >= 3
        } else if c.contains("l2") {
            max_level >= 2
        } else if c.contains("严重") || c.contains("critical") {
            max_sev >= 5
        } else if c.contains("高危") || c.contains("high") || c.contains("cvss") && c.contains("9")
        {
            max_sev >= 4
        } else if c.contains("中危") || c.contains("medium") {
            max_sev >= 3
        } else if c.contains("越权")
            || c.contains("idor")
            || c.contains("注入")
            || c.contains("rce")
            || c.contains("命令执行")
            || c.contains("文件读取")
            || c.contains("登录绕过")
        {
            max_level >= 3 && max_sev >= 4
        } else if let Some(kw) = c
            .split_once("包含:")
            .or_else(|| c.split_once("contains:"))
            .map(|(_, v)| v.trim().to_string())
        {
            !kw.is_empty()
                && confirmed.iter().any(|f| {
                    let hay = format!("{} {} {}", f.title, f.summary, f.detail).to_lowercase();
                    hay.contains(&kw)
                })
        } else if c.contains("漏洞") || c.contains("finding") || c.contains("确认") {
            !confirmed.is_empty() && max_level >= 2
        } else {
            // 自由文本：按中文/英文关键词在确认漏洞的标题/摘要/详情中检索
            let keywords: Vec<String> = raw
                .split(|ch: char| ch.is_whitespace() || ",，、/()（）".contains(ch))
                .map(|s| s.trim().to_lowercase())
                .filter(|s| s.chars().count() >= 2)
                .collect();
            if keywords.is_empty() {
                !confirmed.is_empty()
            } else {
                confirmed.iter().any(|f| {
                    let hay = format!("{} {} {}", f.title, f.summary, f.detail).to_lowercase();
                    keywords.iter().any(|k| hay.contains(k))
                })
            }
        };
        if !ok {
            failed.push(raw.clone());
        }
    }
    if failed.is_empty() {
        (
            true,
            format!(
                "验收标准全部达成（{} 条）：最高证据 L{} / 最高定级 rank {}",
                clauses.len(),
                max_level,
                max_sev
            ),
        )
    } else {
        (false, format!("未达成验收标准：{}", failed.join("；")))
    }
}

/// 语义化版本区间判定（保守）：解析失败返回 None（调用方按「可能受影响」处理）。
pub fn version_in_range(version: &str, start: &str, end: &str) -> Option<bool> {
    let v = parse_version(version)?;
    let mut in_range = true;
    if !start.trim().is_empty() {
        let s = parse_version(start)?;
        in_range &= compare_versions(&v, &s) != std::cmp::Ordering::Less;
    }
    if !end.trim().is_empty() {
        let e = parse_version(end)?;
        in_range &= compare_versions(&v, &e) != std::cmp::Ordering::Greater;
    }
    Some(in_range)
}

fn parse_version(s: &str) -> Option<Vec<u64>> {
    let nums: Vec<u64> = s
        .trim()
        .trim_start_matches('v')
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse::<u64>().ok())
        .collect();
    if nums.is_empty() { None } else { Some(nums) }
}

fn compare_versions(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judge_blocks_destructive_and_asks_for_writes() {
        assert_eq!(
            judge_heuristic("command", "rm -rf / --no-preserve-root").action,
            "block"
        );
        assert_eq!(
            judge_heuristic("http", "DELETE http://x/api/users/1").action,
            "allow"
        );
        assert_eq!(
            judge_heuristic("command", "DELETE FROM users WHERE id=1").action,
            "ask"
        );
        assert_eq!(
            judge_heuristic("http", "GET http://x/api/health").action,
            "allow"
        );
    }

    #[test]
    fn planner_and_goal_gate() {
        let plan = heuristic_plan("验证 /api/users 水平越权", "http://127.0.0.1:8080", &[1]);
        assert_eq!(plan.len(), 3);
        assert!(plan[1].summary.contains("越权"));

        let goals = vec![
            Goal {
                goal_id: 1,
                title: "验证用户查询接口是否存在水平越权".into(),
                ..Default::default()
            },
            Goal {
                goal_id: 2,
                title: "完成授权范围内资产梳理".into(),
                ..Default::default()
            },
        ];
        let findings = vec![Finding {
            severity: "high".into(),
            evidence_level: "L3".into(),
            status: "confirmed".into(),
            ..Default::default()
        }];
        let res = evaluate_goal_gate(&goals, &findings, &[], 2);
        assert!(res[0].met && res[1].met);
        let low = vec![Finding {
            severity: "high".into(),
            evidence_level: "L2".into(),
            status: "confirmed".into(),
            ..Default::default()
        }];
        let res2 = evaluate_goal_gate(&goals, &low, &[], 0);
        assert!(!res2[0].met && !res2[1].met);
    }

    #[test]
    fn acceptance_criteria_and_version_range() {
        let f = Finding {
            severity: "high".into(),
            evidence_level: "L3".into(),
            status: "confirmed".into(),
            title: "水平越权".into(),
            ..Default::default()
        };
        let goals = vec![Goal {
            goal_id: 1,
            title: "g".into(),
            acceptance: "L3；高危；漏洞>=1".into(),
            ..Default::default()
        }];
        let gate = evaluate_goal_gate(&goals, &[f.clone()], &[], 1);
        assert!(gate[0].met, "{}", gate[0].reason);
        let strict = vec![Goal {
            goal_id: 2,
            title: "g2".into(),
            acceptance: "L4".into(),
            ..Default::default()
        }];
        let gate2 = evaluate_goal_gate(&strict, &[f.clone()], &[], 1);
        assert!(!gate2[0].met);
        let asset_goal = vec![Goal {
            goal_id: 3,
            title: "g3".into(),
            acceptance: "资产>=1".into(),
            ..Default::default()
        }];
        assert!(evaluate_goal_gate(&asset_goal, &[], &[], 2)[0].met);
        assert!(evaluate_goal_gate(&asset_goal, &[], &[], 0)[0].met == false);
        assert_eq!(version_in_range("5.3.10", "5.0.0", "5.3.17"), Some(true));
        assert_eq!(version_in_range("5.3.17", "5.0.0", "5.3.17"), Some(true));
        assert_eq!(version_in_range("6.0.0", "5.0.0", "5.3.17"), Some(false));
        assert_eq!(version_in_range("bad", "5.0.0", "5.3.17"), None);
    }
}
