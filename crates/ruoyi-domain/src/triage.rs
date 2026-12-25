//! 证据分级与漏洞上报门槛（迁移自 证据纪律）。
//!
//! - 证据四级：L1 接口有响应、L2 输入影响后端逻辑、L3 真实影响达成、L4 关键影响；
//! - 只有达到 L3 才允许报 critical / high；L2 最多报 medium；L1 不报漏洞；
//! - 漏洞指纹：asset + title + cwe 的 SHA-256 前 16 位十六进制。

use ruoyi_core::crypto::sha256_hex;

/// 四类流量证据角色（对齐 证据链）。
pub const TRAFFIC_ROLES: &[&str] = &["baseline", "proof", "verification", "supporting"];

/// 规范化流量证据角色；未知值回退 supporting。
pub fn normalize_traffic_role(role: &str) -> &'static str {
    match role.trim().to_ascii_lowercase().as_str() {
        "baseline" => "baseline",
        "proof" => "proof",
        "verification" => "verification",
        _ => "supporting",
    }
}

pub fn level_rank(level: &str) -> i32 {
    match level.trim().to_ascii_uppercase().as_str() {
        "L1" => 1,
        "L2" => 2,
        "L3" => 3,
        "L4" => 4,
        _ => 0,
    }
}

pub fn severity_rank(sev: &str) -> i32 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

pub fn severity_label_cn(sev: &str) -> &'static str {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => "严重",
        "high" => "高危",
        "medium" => "中危",
        "low" => "低危",
        "info" => "信息",
        _ => "未知",
    }
}

/// 校验漏洞定级与证据等级是否匹配。
pub fn validate_finding(severity: &str, evidence_level: &str) -> Result<(), String> {
    let sev = severity.trim().to_ascii_lowercase();
    if severity_rank(&sev) == 0 {
        return Err(format!(
            "非法严重等级: {severity}（允许 critical/high/medium/low/info）"
        ));
    }
    let lvl = level_rank(evidence_level);
    if lvl == 0 {
        return Err(format!(
            "非法证据等级: {evidence_level}（允许 L1/L2/L3/L4）"
        ));
    }
    if lvl < 2 {
        return Err(
            "L1 证据不足以登记漏洞：请先补充能证明输入影响后端逻辑的证据（至少 L2）".into(),
        );
    }
    if matches!(sev.as_str(), "critical" | "high") && lvl < 3 {
        return Err(format!(
            "{sev} 级漏洞必须达到 L3 证据（真实影响达成：数据外带/越权读取/命令回显/登录绕过），当前为 {evidence_level}"
        ));
    }
    if sev == "medium" && lvl < 2 {
        return Err("medium 级漏洞至少需要 L2 证据".into());
    }
    Ok(())
}

/// 计算漏洞指纹（跨任务去重）。
pub fn fingerprint(asset: &str, title: &str, cwe: &str) -> String {
    let norm = format!(
        "{}|{}|{}",
        asset.trim().to_lowercase(),
        title.trim().to_lowercase(),
        cwe.trim().to_uppercase()
    );
    sha256_hex(norm.as_bytes())[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_gate_blocks_high_with_low_evidence() {
        assert!(validate_finding("critical", "L3").is_ok());
        assert!(validate_finding("high", "L3").is_ok());
        assert!(validate_finding("high", "L2").is_err());
        assert!(validate_finding("medium", "L2").is_ok());
        assert!(validate_finding("low", "L2").is_ok());
        assert!(validate_finding("low", "L1").is_err());
        assert!(validate_finding("unknown", "L3").is_err());
    }

    #[test]
    fn fingerprint_is_stable_and_normalized() {
        let a = fingerprint("http://Shop.Example.com/api", "水平越权 (IDOR)", "cwe-639");
        let b = fingerprint("http://shop.example.com/api", "水平越权 (IDOR)", "CWE-639");
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
    }
}
