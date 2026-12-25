//! 中文报告与漏洞详情生成（自然语言豁免通道：报告/漏洞详情使用中文）。
//!
//! 结构对齐 交付物：目标达成情况、漏洞统计、漏洞详情（含前置条件/影响证明/证据/修复建议）、
//! 修复路线图与声明。报告中的每个漏洞详情单独成文，可直接经 `seal_finding_detail` 封缄。

use crate::models::{Evidence, Finding, FindingStats, Goal, Task};
use crate::triage::severity_label_cn;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDraft {
    pub title: String,
    pub content: String,
    pub finding_count: usize,
    pub risk_level: String,
    pub stats: FindingStats,
}

pub fn finding_stats(findings: &[Finding]) -> FindingStats {
    let mut s = FindingStats {
        total: findings.len() as i64,
        ..Default::default()
    };
    for f in findings {
        match f.severity.to_lowercase().as_str() {
            "critical" => s.critical += 1,
            "high" => s.high += 1,
            "medium" => s.medium += 1,
            "low" => s.low += 1,
            _ => s.info += 1,
        }
    }
    s
}

pub fn risk_level_of(stats: &FindingStats) -> String {
    if stats.critical > 0 {
        "严重".into()
    } else if stats.high > 0 {
        "高危".into()
    } else if stats.medium > 0 {
        "中危".into()
    } else if stats.low > 0 {
        "低危".into()
    } else {
        "无".into()
    }
}

/// 生成中文漏洞详情（独立文档，用于 `finding_detail` 豁免通道）。
pub fn render_finding_detail_cn(finding: &Finding, evidences: &[Evidence]) -> String {
    let mut out = String::new();
    out.push_str(&format!("## {}\n\n", finding.title));
    out.push_str(&format!(
        "- 严重等级：{}（{}）\n",
        severity_label_cn(&finding.severity),
        finding.severity
    ));
    out.push_str(&format!("- 证据等级：{}\n", finding.evidence_level));
    if finding.cvss > 0.0 {
        out.push_str(&format!("- CVSS 评分：{:.1}\n", finding.cvss));
    }
    if !finding.cwe.is_empty() {
        out.push_str(&format!("- 漏洞类型：{}\n", finding.cwe));
    }
    if !finding.fingerprint.is_empty() {
        out.push_str(&format!("- 漏洞指纹：{}\n", finding.fingerprint));
    }
    out.push_str("\n### 漏洞详情\n\n");
    out.push_str(finding.detail.trim());
    out.push_str("\n\n### 影响证明\n\n");
    out.push_str(finding.summary.trim());
    out.push_str("\n\n### 证据\n\n");
    let related: Vec<&Evidence> = evidences
        .iter()
        .filter(|e| {
            finding.evidence_ids.contains(&e.evidence_id)
                || e.finding_id == Some(finding.finding_id)
        })
        .collect();
    if related.is_empty() {
        out.push_str("本次登记未附独立证据条目，证据内容见漏洞详情中的请求与响应记录。\n");
    } else {
        for (i, e) in related.iter().enumerate() {
            out.push_str(&format!(
                "**证据 {}：{}（{}）**\n\n```\n{}\n```\n\n",
                i + 1,
                e.title,
                e.kind,
                e.content.trim()
            ));
        }
    }
    out.push_str("### 修复建议\n\n");
    out.push_str(finding.remediation.trim());
    out.push('\n');
    out
}

/// 生成任务级中文渗透测试报告（Markdown）。
pub fn generate_report(
    task: &Task,
    goals: &[Goal],
    findings: &[Finding],
    evidences: &[Evidence],
) -> ReportDraft {
    let stats = finding_stats(findings);
    let risk = risk_level_of(&stats);
    let title = format!(
        "{} 渗透测试报告",
        if task.task_name.trim().is_empty() {
            "授权目标"
        } else {
            task.task_name.trim()
        }
    );
    let mut md = String::new();
    md.push_str(&format!("# {title}\n\n"));
    md.push_str(&format!("- 报告编号：RUOYI-RPT-{:06}\n", task.task_id));
    md.push_str(&format!("- 测试目标：{}\n", task.target));
    md.push_str(&format!("- 测试模式：{}\n", task.mode));
    md.push_str(&format!("- Agent 通信档位：{}\n", task.babel_tier));
    md.push_str(&format!(
        "- 生成时间：{}\n\n",
        ruoyi_core::time::now_string()
    ));

    md.push_str("## 一、测试概述\n\n");
    md.push_str(&format!(
        "本次测试依据授权范围对目标开展自主渗透测试，任务目标为：{}。\n\n",
        task.goal.trim()
    ));
    md.push_str(&format!(
        "共登记资产 {} 个，确认漏洞 {} 个（严重 {}、高危 {}、中危 {}、低危 {}、信息 {}），整体风险等级评定为「{}」。\n\n",
        task.asset_count, stats.total, stats.critical, stats.high, stats.medium, stats.low, stats.info, risk
    ));

    md.push_str("## 二、目标达成情况\n\n");
    if goals.is_empty() {
        md.push_str(
            "本任务未设置独立验收目标，默认以完成授权范围内的漏洞发现与证据登记为达成标准。\n\n",
        );
    } else {
        md.push_str("| 序号 | 目标 | 验收标准 | 状态 |\n| --- | --- | --- | --- |\n");
        for (i, g) in goals.iter().enumerate() {
            let status = if g.goal_met || g.status == "met" {
                "已达成"
            } else {
                "未达成"
            };
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                i + 1,
                g.title,
                g.acceptance,
                status
            ));
        }
        md.push('\n');
    }

    md.push_str("## 三、漏洞统计\n\n");
    md.push_str("| 严重等级 | 数量 |\n| --- | --- |\n");
    md.push_str(&format!("| 严重（critical） | {} |\n", stats.critical));
    md.push_str(&format!("| 高危（high） | {} |\n", stats.high));
    md.push_str(&format!("| 中危（medium） | {} |\n", stats.medium));
    md.push_str(&format!("| 低危（low） | {} |\n", stats.low));
    md.push_str(&format!("| 信息（info） | {} |\n\n", stats.info));

    md.push_str("## 四、漏洞详情\n\n");
    if findings.is_empty() {
        md.push_str("本次测试未登记确认漏洞。\n\n");
    } else {
        let mut sorted: Vec<&Finding> = findings.iter().collect();
        sorted.sort_by_key(|f| -crate::triage::severity_rank(&f.severity));
        for (i, f) in sorted.iter().enumerate() {
            md.push_str(&format!("### 4.{} {}\n\n", i + 1, f.title));
            md.push_str(&format!(
                "- 严重等级：{}（{}）\n",
                severity_label_cn(&f.severity),
                f.severity
            ));
            md.push_str(&format!("- 证据等级：{}\n", f.evidence_level));
            if f.cvss > 0.0 {
                md.push_str(&format!("- CVSS 评分：{:.1}\n", f.cvss));
            }
            if !f.cwe.is_empty() {
                md.push_str(&format!("- 漏洞类型：{}\n", f.cwe));
            }
            if !f.fingerprint.is_empty() {
                md.push_str(&format!("- 漏洞指纹：{}\n", f.fingerprint));
            }
            md.push_str("\n**漏洞详情**\n\n");
            md.push_str(f.detail.trim());
            md.push_str("\n\n**影响证明**\n\n");
            md.push_str(f.summary.trim());
            md.push_str("\n\n**证据**\n\n");
            let related: Vec<&Evidence> = evidences
                .iter()
                .filter(|e| {
                    f.evidence_ids.contains(&e.evidence_id) || e.finding_id == Some(f.finding_id)
                })
                .collect();
            if related.is_empty() {
                md.push_str("证据原文见漏洞详情中的请求与响应记录。\n\n");
            } else {
                for (j, e) in related.iter().enumerate() {
                    md.push_str(&format!(
                        "证据 {}：{}（{}）\n\n```\n{}\n```\n\n",
                        j + 1,
                        e.title,
                        e.kind,
                        e.content.trim()
                    ));
                }
            }
            md.push_str("**修复建议**\n\n");
            md.push_str(f.remediation.trim());
            md.push_str("\n\n");
        }
    }

    md.push_str("## 五、修复路线图\n\n");
    md.push_str("- 立即修复（24 小时内）：全部严重与高危漏洞，优先处理可未授权读取敏感数据或执行命令的问题。\n");
    md.push_str("- 限期修复（7 天内）：全部中危漏洞，并补充对应的服务端鉴权与输入校验测试用例。\n");
    md.push_str("- 加固建议（30 天内）：低危与信息类问题，纳入安全基线并定期回归复测。\n\n");
    md.push_str("## 六、声明\n\n");
    md.push_str("本报告仅用于授权范围内的安全评估，所有验证均在批准的目标范围内进行，未对业务数据进行破坏性修改。报告中的漏洞定级与证据等级严格对应，未达到证据门槛的推测性结论未纳入确认漏洞。\n");

    ReportDraft {
        title,
        content: md,
        finding_count: findings.len(),
        risk_level: risk,
        stats,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding() -> Finding {
        Finding {
            finding_id: 1,
            task_id: 1,
            asset_id: 1,
            title: "用户接口水平越权（IDOR）".into(),
            severity: "high".into(),
            status: "confirmed".into(),
            evidence_level: "L3".into(),
            cvss: 7.5,
            cwe: "CWE-639".into(),
            fingerprint: "abc123".into(),
            summary: "无需管理员权限即可读取其他用户的手机号与邮箱。".into(),
            detail: "攻击者登录普通账号后，将请求中的 userId 参数修改为其他用户 ID，即可读取该用户的手机号、邮箱等敏感信息，服务端未校验资源归属。".into(),
            remediation: "服务端在返回用户数据前校验当前会话用户与目标资源归属关系，禁止仅依赖前端传入的用户标识。".into(),
            ..Default::default()
        }
    }

    #[test]
    fn report_is_chinese_and_contains_sections() {
        let task = Task {
            task_id: 1,
            task_name: "示例授权测试".into(),
            target: "http://127.0.0.1:8080".into(),
            goal: "验证用户接口是否存在越权读取".into(),
            mode: "mock".into(),
            babel_tier: "BT-L2".into(),
            asset_count: 2,
            ..Default::default()
        };
        let goals = vec![Goal {
            goal_id: 1,
            task_id: 1,
            title: "验证越权".into(),
            acceptance: "取得可复现证据".into(),
            status: "met".into(),
            goal_met: true,
            ..Default::default()
        }];
        let findings = vec![sample_finding()];
        let draft = generate_report(&task, &goals, &findings, &[]);
        assert_eq!(draft.finding_count, 1);
        assert_eq!(draft.risk_level, "高危");
        for kw in [
            "目标达成情况",
            "漏洞统计",
            "漏洞详情",
            "修复路线图",
            "用户接口水平越权",
            "修复建议",
        ] {
            assert!(draft.content.contains(kw), "missing {kw}");
        }
        let detail = render_finding_detail_cn(&findings[0], &[]);
        assert!(detail.contains("漏洞详情"));
        assert!(detail.contains("水平越权") || detail.contains("userId"));
    }
}
