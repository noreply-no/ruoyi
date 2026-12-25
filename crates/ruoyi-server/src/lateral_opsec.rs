//! 低可见横向移动 OPSEC（红队视角）。
//!
//! 在授权范围内降低横向移动被靶标发现与溯源的概率：
//! - 授权对齐：目标必须在任务已批准 scope 与 Program Profile 允许名单内，否则直接拦截；
//! - 高噪声手法策略：psexec / smbexec / sc create / 批量认证 / 凭据转储默认拦截并给出低噪声替代；
//! - 单资产节奏：同一任务同一目标两次横向动作间隔 ≥ 最小间隔（带确定性抖动），每日不超过上限；
//! - 放行提示：中噪声手法给出更安静的替代与注意事项；
//! - 全程留痕：每次识别到的横向命令（放行/提示/拦截）写入 `biz_lateral_event`，供工作台查看与节奏计算。
//!
//! 所有阈值由系统设置 `biz.opsec.lateral_*` 控制，无内置演示数据。

use crate::state::AppState;
use regex::Regex;
use ruoyi_core::time::{format_ts, now_millis, now_string, today_string};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub struct Technique {
    pub id: &'static str,
    pub label: &'static str,
    /// low / medium / high
    pub noise: &'static str,
    /// 1..5，5 = 最安静
    pub stealth: i64,
    pub signals: &'static [&'static str],
    pub evidence: &'static [&'static str],
    pub alt: &'static str,
    pub note: &'static str,
}

/// 横向手法噪声画像（按靶标常见遥测归类）。
pub const TECHNIQUES: &[Technique] = &[
    Technique {
        id: "ssh",
        label: "SSH 登录",
        noise: "low",
        stealth: 5,
        signals: &["sshd 认证日志", "目标审计登录记录"],
        evidence: &["来源终端审计", "目标审计"],
        alt: "",
        note: "常规运维通道，噪声最低；复用已有密钥/会话，避免连续失败登录。",
    },
    Technique {
        id: "wmiexec",
        label: "WMIExec（wmiexec.py / wmic /node）",
        noise: "medium",
        stealth: 4,
        signals: &["WMI 进程创建 4688", "网络登录 4624 type 3"],
        evidence: &["网络流记录", "目标审计", "资源审计"],
        alt: "ssh",
        note: "不创建服务，比 psexec/smbexec 安静；优先默认手法。",
    },
    Technique {
        id: "winrm",
        label: "WinRM（evil-winrm / winrs）",
        noise: "medium",
        stealth: 4,
        signals: &["WinRM 操作日志", "4624 type 3", "PowerShell 脚本块日志"],
        evidence: &["网络流记录", "目标审计"],
        alt: "wmiexec",
        note: "走 5985/5986 常规管理通道；注意 PowerShell 脚本块日志会记录命令。",
    },
    Technique {
        id: "atexec",
        label: "AtExec / schtasks /s",
        noise: "medium",
        stealth: 3,
        signals: &["计划任务创建 4698", "进程创建 4688"],
        evidence: &["网络流记录", "目标审计", "资源审计"],
        alt: "wmiexec",
        note: "会留下计划任务对象，任务名要像正常运维任务。",
    },
    Technique {
        id: "wmic",
        label: "wmic /node",
        noise: "medium",
        stealth: 3,
        signals: &["WMI 活动", "进程创建 4688"],
        evidence: &["网络流记录", "目标审计"],
        alt: "wmiexec",
        note: "与 wmiexec 同源；避免循环批量调用。",
    },
    Technique {
        id: "rdp",
        label: "RDP（xfreerdp / rdesktop）",
        noise: "medium",
        stealth: 3,
        signals: &["4624 type 10", "RDP 连接日志"],
        evidence: &["网络流记录", "目标审计"],
        alt: "winrm",
        note: "交互会话驻留时间长，容易被行为基线标记；尽量短会话。",
    },
    Technique {
        id: "smbclient",
        label: "SMB 访问（smbclient / net use）",
        noise: "low",
        stealth: 4,
        signals: &["SMB 会话 5140/5145", "4624 type 3"],
        evidence: &["网络流记录", "目标审计"],
        alt: "",
        note: "仅读写必要共享，不枚举目录树。",
    },
    Technique {
        id: "smbexec",
        label: "SMBExec（smbexec.py）",
        noise: "high",
        stealth: 2,
        signals: &["服务创建 7045", "cmd.exe 进程创建 4688"],
        evidence: &["网络流记录", "目标审计", "资源审计"],
        alt: "wmiexec",
        note: "创建服务属高危特征，建议改用 wmiexec/winrm。",
    },
    Technique {
        id: "psexec",
        label: "PsExec（psexec.py / psexec）",
        noise: "high",
        stealth: 1,
        signals: &["服务创建 7045", "命名管道", "进程创建 4688", "落地文件"],
        evidence: &["网络流记录", "目标审计", "资源审计"],
        alt: "wmiexec",
        note: "噪声最高：服务 + 命名管道 + 落盘；非必要不用。",
    },
    Technique {
        id: "sc_create",
        label: "sc \\\\host create",
        noise: "high",
        stealth: 1,
        signals: &["服务创建 7045"],
        evidence: &["网络流记录", "目标审计"],
        alt: "wmiexec",
        note: "服务创建是典型高危告警；改走 WMI/WinRM。",
    },
    Technique {
        id: "cme",
        label: "CrackMapExec / nxc 批量",
        noise: "high",
        stealth: 1,
        signals: &["大量 4624/4625 登录尝试", "告警总量突增"],
        evidence: &["网络流记录", "目标审计"],
        alt: "wmiexec",
        note: "批量扫段会直接抬告警总量与重复告警率；改为单目标逐台。",
    },
    Technique {
        id: "secretsdump",
        label: "凭据转储（secretsdump / mimikatz）",
        noise: "high",
        stealth: 1,
        signals: &["DRSUAPI / LSASS 访问", "凭据访问审计"],
        evidence: &["来源终端审计", "网络流记录", "目标审计"],
        alt: "",
        note: "凭据转储是高危告警源；仅在授权且必要时评估代价后使用。",
    },
];

fn technique_of(id: &str) -> Option<&'static Technique> {
    TECHNIQUES.iter().find(|t| t.id == id)
}

pub fn techniques_json() -> Value {
    Value::Array(
        TECHNIQUES
            .iter()
            .map(|t| {
                json!({
                    "id": t.id, "label": t.label, "noise": t.noise, "stealth": t.stealth,
                    "signals": t.signals, "evidence": t.evidence, "alt": t.alt, "note": t.note
                })
            })
            .collect(),
    )
}

/* ---------------- 策略设置 ---------------- */

pub struct Policy {
    pub enabled: bool,
    pub min_interval_sec: i64,
    pub jitter_pct: i64,
    pub max_per_host_day: i64,
    pub high_noise_block: bool,
}

pub fn policy(state: &AppState) -> Policy {
    let g = |k: &str| state.settings.lock().get(k).cloned();
    Policy {
        enabled: g("biz.opsec.lateral_enabled")
            .map(|v| v != "false")
            .unwrap_or(true),
        min_interval_sec: g("biz.opsec.lateral_min_interval_sec")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(90)
            .clamp(0, 86_400),
        jitter_pct: g("biz.opsec.lateral_jitter_pct")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(30)
            .clamp(0, 100),
        max_per_host_day: g("biz.opsec.lateral_max_per_host_day")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(3)
            .clamp(0, 100),
        high_noise_block: g("biz.opsec.lateral_high_noise_mode")
            .map(|v| v != "allow")
            .unwrap_or(true),
    }
}

pub fn policy_json(state: &AppState) -> Value {
    let p = policy(state);
    json!({
        "enabled": p.enabled,
        "minIntervalSec": p.min_interval_sec,
        "jitterPct": p.jitter_pct,
        "maxPerHostDay": p.max_per_host_day,
        "highNoiseBlock": p.high_noise_block,
    })
}

/* ---------------- 事件留痕（biz_lateral_event） ---------------- */

/// 写入一条横向事件。action: allowed / warned / blocked。
#[allow(clippy::too_many_arguments)]
pub fn record_event(
    state: &AppState,
    task_id: i64,
    host: &str,
    technique: &str,
    noise: &str,
    action: &str,
    reason: &str,
    command: &str,
) {
    let _ = state.db.insert(
        "biz_lateral_event",
        &[
            ("task_id", json!(task_id)),
            ("host", json!(host)),
            ("technique", json!(technique)),
            ("noise", json!(noise)),
            ("action", json!(action)),
            ("reason", json!(crate::context::truncate_bytes(reason, 500))),
            (
                "command",
                json!(crate::context::truncate_bytes(command, 1000)),
            ),
            ("create_time", json!(now_string())),
            ("create_ts", json!(now_millis())),
        ],
    );
}

fn record_for_hosts(
    state: &AppState,
    task_id: i64,
    hosts: &[String],
    hit: &LateralHit,
    action: &str,
    reason: &str,
    cmd: &str,
) {
    if hosts.is_empty() {
        record_event(
            state,
            task_id,
            "",
            hit.technique,
            hit.noise,
            action,
            reason,
            cmd,
        );
    } else {
        for h in hosts {
            record_event(
                state,
                task_id,
                h,
                hit.technique,
                hit.noise,
                action,
                reason,
                cmd,
            );
        }
    }
}

/// 某任务某目标今日已放行/提示的横向动作时间戳（毫秒，倒序）。
fn host_events_today(state: &AppState, task_id: i64, host: &str) -> Vec<i64> {
    let since = format!("{} 00:00:00", today_string());
    state
        .db
        .query_json(
            "SELECT create_ts FROM biz_lateral_event WHERE task_id = ? AND host = ? AND action IN ('allowed','warned') AND create_time >= ? ORDER BY create_ts DESC",
            &[json!(task_id), json!(host), json!(since)],
        )
        .map(|rows| rows.iter().filter_map(|r| r["create_ts"].as_i64()).collect())
        .unwrap_or_default()
}

/// 今日横向事件统计（task_id=0 表示全部任务）。
pub fn stats(state: &AppState, task_id: i64) -> Value {
    let since = format!("{} 00:00:00", today_string());
    let rows = if task_id > 0 {
        state.db.query_json(
            "SELECT action, host FROM biz_lateral_event WHERE task_id = ? AND create_time >= ?",
            &[json!(task_id), json!(since)],
        )
    } else {
        state.db.query_json(
            "SELECT action, host FROM biz_lateral_event WHERE create_time >= ?",
            &[json!(since)],
        )
    }
    .unwrap_or_default();

    let (mut total, mut allowed, mut warned, mut blocked) = (0i64, 0i64, 0i64, 0i64);
    let mut hosts: BTreeMap<String, i64> = BTreeMap::new();
    for r in &rows {
        total += 1;
        let action = r["action"].as_str().unwrap_or("");
        match action {
            "allowed" => allowed += 1,
            "warned" => warned += 1,
            "blocked" => blocked += 1,
            _ => {}
        }
        let h = r["host"].as_str().unwrap_or("");
        if !h.is_empty() && action != "blocked" {
            *hosts.entry(h.to_string()).or_insert(0) += 1;
        }
    }
    let host_list: Vec<Value> = hosts
        .into_iter()
        .map(|(h, n)| json!({ "host": h, "count": n }))
        .collect();
    json!({
        "date": today_string(),
        "total": total,
        "allowed": allowed,
        "warned": warned,
        "blocked": blocked,
        "hosts": host_list,
    })
}

/// 最近横向事件（task_id=0 表示全部任务）。
pub fn recent_events(state: &AppState, task_id: i64, limit: usize) -> Value {
    let lim = limit.clamp(1, 200) as i64;
    let sql_all = "SELECT event_id AS \"eventId\", task_id AS \"taskId\", host, technique, noise, action, reason, command, create_time AS \"createTime\" FROM biz_lateral_event ORDER BY event_id DESC LIMIT ?";
    let sql_task = "SELECT event_id AS \"eventId\", task_id AS \"taskId\", host, technique, noise, action, reason, command, create_time AS \"createTime\" FROM biz_lateral_event WHERE task_id = ? ORDER BY event_id DESC LIMIT ?";
    let rows = if task_id > 0 {
        state.db.query_json(sql_task, &[json!(task_id), json!(lim)])
    } else {
        state.db.query_json(sql_all, &[json!(lim)])
    };
    json!(rows.unwrap_or_default())
}

/* ---------------- 命令识别 ---------------- */

pub struct LateralHit {
    pub technique: &'static str,
    pub noise: &'static str,
    pub stealth: i64,
    pub hosts: Vec<String>,
}

fn rules() -> &'static Vec<(&'static str, Regex)> {
    static R: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    R.get_or_init(|| {
        let mk = |p: &str| Regex::new(p).expect("lateral_opsec regex");
        vec![
            (
                "secretsdump",
                mk(r"(?i)\b(secretsdump(\.py)?|impacket-secretsdump|mimikatz)\b"),
            ),
            (
                "psexec",
                mk(r"(?i)\b(psexec(\.py)?|impacket-psexec|psexec64)\b"),
            ),
            ("smbexec", mk(r"(?i)\b(smbexec(\.py)?|impacket-smbexec)\b")),
            ("atexec", mk(r"(?i)\b(atexec(\.py)?|impacket-atexec)\b")),
            (
                "dcomexec",
                mk(r"(?i)\b(dcomexec(\.py)?|impacket-dcomexec)\b"),
            ),
            ("wmiexec", mk(r"(?i)\b(wmiexec(\.py)?|impacket-wmiexec)\b")),
            ("wmic", mk(r"(?i)\bwmic\b[^\n]*/node:")),
            ("atexec", mk(r"(?i)\bschtasks\b[^\n]*\s/s\s")),
            ("sc_create", mk(r"(?i)(^|[;&|]\s*)sc(\.exe)?\s+\\\\")),
            ("cme", mk(r"(?i)\b(crackmapexec|nxc|netexec)\b")),
            ("cme", mk(r"(?i)\bcme\s+(smb|winrm|ssh|ldap|mssql)\b")),
            ("winrm", mk(r"(?i)\b(evil-winrm|winrs)\b")),
            ("ssh", mk(r"(?i)\bsshpass\b")),
            ("ssh", mk(r"(?i)(^|[\s;&|(])ssh\s")),
            ("smbclient", mk(r"(?i)\bsmbclient\b")),
            ("smbclient", mk(r"(?i)\bnet\s+use\s+\\\\")),
            ("rdp", mk(r"(?i)\b(xfreerdp|rdesktop)\b")),
        ]
    })
}

fn host_patterns() -> &'static Vec<Regex> {
    static H: OnceLock<Vec<Regex>> = OnceLock::new();
    H.get_or_init(|| {
        vec![
            Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("ipv4"),
            Regex::new(r"@([A-Za-z0-9][A-Za-z0-9._-]*)").expect("at-host"),
            Regex::new(r"\\\\([A-Za-z0-9][A-Za-z0-9._-]*)").expect("unc"),
            Regex::new(r"//([A-Za-z0-9][A-Za-z0-9._-]*)").expect("unc2"),
            Regex::new(r#"(?i)/node:([^\s'"]+)"#).expect("node"),
        ]
    })
}

/// 从横向命令中提取目标主机（去重）。
pub fn extract_hosts(cmd: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for re in host_patterns() {
        for c in re.captures_iter(cmd) {
            if let Some(m) = c.get(1) {
                let h = m
                    .as_str()
                    .trim()
                    .trim_matches(|ch| ch == '"' || ch == '\'')
                    .to_lowercase();
                if h.is_empty() || h.contains('=') || h.starts_with('-') {
                    continue;
                }
                if !out.iter().any(|x| x == &h) {
                    out.push(h);
                }
            }
        }
    }
    out
}

/// 识别 bash 命令是否为横向移动，返回手法与目标主机。
pub fn classify(cmd: &str) -> Option<LateralHit> {
    let (tech_id, _) = rules().iter().find_map(|(id, re)| {
        if re.is_match(cmd) {
            Some((*id, ()))
        } else {
            None
        }
    })?;
    let t = technique_of(tech_id)?;
    Some(LateralHit {
        technique: t.id,
        noise: t.noise,
        stealth: t.stealth,
        hosts: extract_hosts(cmd),
    })
}

/* ---------------- 授权与节奏 ---------------- */

fn scope_state(state: &AppState, task_id: i64, host: &str) -> Option<bool> {
    if task_id <= 0 {
        return None;
    }
    if !crate::routes::tools::scope_enforced(state) {
        // 默认开放授权：任意 IPv4/IPv6/域名均视为已授权
        return Some(true);
    }
    let scopes = state.db.list_scopes(task_id).ok()?;
    let has_scope = scopes
        .iter()
        .any(|s| ruoyi_domain::is_authorized(&s.state, &s.source));
    if !has_scope {
        return None;
    }
    Some(ruoyi_domain::scope_allows_host(&scopes, host))
}

fn pattern_match(host: &str, pattern: &str) -> bool {
    let h = host.to_lowercase();
    let p = pattern.trim().to_lowercase();
    if p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return h == suffix || h.ends_with(&format!(".{suffix}"));
    }
    h == p
}

fn profile_block(state: &AppState, task_id: i64, host: &str) -> Option<String> {
    let pp = crate::routes::tools::program_profile_of(state, task_id)?;
    let denied: Vec<String> = pp["deniedHosts"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    if denied.iter().any(|p| pattern_match(host, p)) {
        return Some(format!("目标 {host} 命中 Program Profile 拒绝名单"));
    }
    let allowed: Vec<String> = pp["allowedHosts"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    if !allowed.is_empty() && !allowed.iter().any(|p| pattern_match(host, p)) {
        return Some(format!("目标 {host} 不在 Program Profile 允许名单"));
    }
    None
}

fn jitter_sec(host: &str, p: &Policy) -> i64 {
    if p.jitter_pct <= 0 || p.min_interval_sec <= 0 {
        return 0;
    }
    let mut h: u64 = 1469598103934665603;
    for b in host.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    let frac = (h % 100) as f64 / 100.0;
    (p.min_interval_sec as f64 * (p.jitter_pct as f64 / 100.0) * frac).round() as i64
}

pub enum GuardOutcome {
    Allow {
        hint: String,
        /// 适配器改写后的命令（如扫描器注入限速参数）；None 表示无需改写
        command: Option<String>,
    },
    Block {
        message: String,
    },
}

/// 命令执行适配器：对扫描/横向命令注入低噪声限速参数（纯函数，便于单测）。
/// 返回 (改写后的命令, 已应用的适配说明)。
pub fn adapt_command(cmd: &str) -> (String, Vec<String>) {
    let mut out = cmd.to_string();
    let mut notes: Vec<String> = Vec::new();
    let has_token = |c: &str, t: &str| -> bool {
        c.split(|ch: char| {
            ch.is_whitespace() || ch == ';' || ch == '&' || ch == '|' || ch == '(' || ch == ')'
        })
        .any(|w| w == t)
    };
    let has_prefix = |c: &str, p: &str| -> bool {
        c.split(|ch: char| ch.is_whitespace() || ch == ';' || ch == '&' || ch == '|')
            .any(|w| w.starts_with(p))
    };
    let word = |name: &str| -> bool {
        cmd.split(|ch: char| {
            ch.is_whitespace() || ch == ';' || ch == '&' || ch == '|' || ch == '(' || ch == ')'
        })
        .any(|w| w == name)
    };

    if word("nmap") {
        if !has_prefix(&out, "-T") && !has_token(&out, "--max-rate") {
            out.push_str(" -T2 --max-rate 10 --max-retries 1");
            notes.push("nmap 限速：-T2 --max-rate 10 --max-retries 1".into());
        }
    }
    if word("masscan") {
        if !has_token(&out, "--rate") {
            out.push_str(" --rate 100");
            notes.push("masscan 限速：--rate 100".into());
        }
    }
    if word("nuclei") {
        if !has_token(&out, "-rl") && !has_token(&out, "-rate-limit") {
            out.push_str(" -rl 10 -c 2");
            notes.push("nuclei 限速：-rl 10 -c 2".into());
        }
    }
    if word("ffuf") {
        if !has_token(&out, "-rate") {
            out.push_str(" -rate 10");
            notes.push("ffuf 限速：-rate 10".into());
        }
    }
    if word("gobuster") {
        if !has_token(&out, "--threads") && !has_token(&out, "-t") {
            out.push_str(" --threads 5");
            notes.push("gobuster 限速：--threads 5".into());
        }
    }
    if word("sqlmap") {
        if !has_token(&out, "--delay")
            && !has_token(&out, "--delay=1")
            && !has_prefix(&out, "--delay=")
        {
            out.push_str(" --delay=1 --threads=1");
            notes.push("sqlmap 限速：--delay=1 --threads=1".into());
        }
    }
    if word("hydra") {
        if !has_token(&out, "-t") {
            out.push_str(" -t 4 -W 3");
            notes.push("hydra 限速：-t 4 -W 3".into());
        }
    }
    if word("nikto") {
        if !has_prefix(&out, "-Pause") {
            out.push_str(" -Pause 2");
            notes.push("nikto 限速：-Pause 2".into());
        }
    }
    if word("wpscan") {
        if !has_token(&out, "--max-threads") {
            out.push_str(" --max-threads 4");
            notes.push("wpscan 限速：--max-threads 4".into());
        }
    }
    (out, notes)
}

/// 横向命令执行前的 OPSEC 守卫：授权对齐 → 高噪声策略 → 单资产节奏（间隔+抖动+每日上限）。
/// 返回 None 表示不是横向命令（不干预）。每次命中都会写入 `biz_lateral_event`。
pub fn guard(state: &AppState, task_id: i64, cmd: &str) -> Option<GuardOutcome> {
    let hit = classify(cmd)?;
    let p = policy(state);
    let t = technique_of(hit.technique);

    if !p.enabled {
        let (adapted, notes) = adapt_command(cmd);
        record_for_hosts(
            state,
            task_id,
            &hit.hosts,
            &hit,
            "allowed",
            "OPSEC 守卫已关闭，未做校验",
            &adapted,
        );
        return Some(GuardOutcome::Allow {
            hint: notes.join("；"),
            command: if adapted != cmd { Some(adapted) } else { None },
        });
    }

    // 1) 授权对齐：目标必须在已批准 scope / Program Profile 内
    for host in &hit.hosts {
        if let Some(msg) = profile_block(state, task_id, host) {
            let message = format!("[lateral_opsec] {msg}，命令未执行。");
            record_for_hosts(
                state,
                task_id,
                std::slice::from_ref(host),
                &hit,
                "blocked",
                &message,
                cmd,
            );
            return Some(GuardOutcome::Block { message });
        }
        if scope_state(state, task_id, host) == Some(false) {
            let message =
                format!("[lateral_opsec] 目标 {host} 不在本任务已批准 scope 内，横向命令未执行。");
            record_for_hosts(
                state,
                task_id,
                std::slice::from_ref(host),
                &hit,
                "blocked",
                &message,
                cmd,
            );
            return Some(GuardOutcome::Block { message });
        }
    }

    // 2) 高噪声手法策略
    if hit.noise == "high" && p.high_noise_block {
        let alt = t.map(|x| x.alt).unwrap_or("");
        let alt_txt = if alt.is_empty() {
            "请评估是否必要并改用更低噪声手法".to_string()
        } else {
            format!("建议改用 {alt}（低噪声）")
        };
        let message = format!(
            "[lateral_opsec] 手法 {} 属高噪声（{}），会抬高靶标高危告警特征；{alt_txt}。如确需使用，请管理员把 biz.opsec.lateral_high_noise_mode 设为 allow。",
            hit.technique,
            t.map(|x| x.note).unwrap_or("服务创建/凭据访问特征")
        );
        record_for_hosts(state, task_id, &hit.hosts, &hit, "blocked", &message, cmd);
        return Some(GuardOutcome::Block { message });
    }

    // 3) 单资产节奏：间隔（含抖动）+ 每日上限，数据来自 biz_lateral_event
    let now = now_millis();
    if !hit.hosts.is_empty() {
        for host in &hit.hosts {
            let past = host_events_today(state, task_id, host);
            if let Some(&last) = past.first() {
                let gap_ms = (p.min_interval_sec + jitter_sec(host, &p)).max(0) * 1000;
                if gap_ms > 0 && now - last < gap_ms {
                    let wait = ((gap_ms - (now - last)) + 999) / 1000;
                    let message = format!(
                        "[lateral_opsec] 对 {host} 的横向动作间隔不足（最小间隔 {} 秒，抖动 ±{}%），请等待约 {wait} 秒后再试。",
                        p.min_interval_sec, p.jitter_pct
                    );
                    record_for_hosts(
                        state,
                        task_id,
                        std::slice::from_ref(host),
                        &hit,
                        "blocked",
                        &message,
                        cmd,
                    );
                    return Some(GuardOutcome::Block { message });
                }
            }
            if p.max_per_host_day > 0 && past.len() as i64 >= p.max_per_host_day {
                let message = format!(
                    "[lateral_opsec] 今日对 {host} 的横向动作已达上限 {} 次，请改天再试或换目标。",
                    p.max_per_host_day
                );
                record_for_hosts(
                    state,
                    task_id,
                    std::slice::from_ref(host),
                    &hit,
                    "blocked",
                    &message,
                    cmd,
                );
                return Some(GuardOutcome::Block { message });
            }
        }
    }

    // 4) 放行提示：中/高噪声给替代建议
    let mut hint = String::new();
    if let Some(t) = t {
        if hit.noise != "low" && !t.alt.is_empty() {
            hint = format!(
                "手法 {} 噪声 {}；如需更安静可改用 {}。{}",
                t.id, t.noise, t.alt, t.note
            );
        }
    }
    // 5) 执行适配器：扫描器/口令工具注入低噪声限速参数
    let (adapted, notes) = adapt_command(cmd);
    if !notes.is_empty() {
        let adapt_txt = format!("执行适配器已改写命令：{}", notes.join("；"));
        hint = if hint.is_empty() {
            adapt_txt
        } else {
            format!("{hint}；{adapt_txt}")
        };
    }
    let action = if hint.is_empty() { "allowed" } else { "warned" };
    record_for_hosts(state, task_id, &hit.hosts, &hit, action, &hint, &adapted);
    Some(GuardOutcome::Allow {
        hint,
        command: if adapted != cmd { Some(adapted) } else { None },
    })
}

/* ---------------- 低可见执行计划 ---------------- */

/// 生成低可见横向计划：逐目标节奏（含今日真实用量与上次动作时间）、推荐手法、授权状态、检查单。
pub fn plan(state: &AppState, task_id: i64, targets: &[String], technique_hint: &str) -> Value {
    let p = policy(state);
    let chosen = technique_of(technique_hint.trim())
        .or_else(|| technique_of("wmiexec"))
        .expect("wmiexec technique");

    let now = now_millis();
    let mut steps = Vec::new();
    let mut total_wait = 0i64;
    for (i, raw) in targets.iter().enumerate() {
        let host = raw.trim().to_string();
        if host.is_empty() {
            continue;
        }
        let past = host_events_today(state, task_id, &host);
        let used_today = past.len() as i64;
        let gap_sec = (p.min_interval_sec + jitter_sec(&host, &p)).max(0);
        let wait_from_last = past
            .first()
            .map(|last| {
                let elapsed_sec = (now - *last) / 1000;
                (gap_sec - elapsed_sec).max(0)
            })
            .unwrap_or(0);
        let wait_before = if i == 0 {
            wait_from_last
        } else {
            gap_sec.max(wait_from_last)
        };
        total_wait += wait_before;
        let in_scope = scope_state(state, task_id, &host);
        let cap_reached = p.max_per_host_day > 0 && used_today >= p.max_per_host_day;
        steps.push(json!({
            "order": i + 1,
            "target": host,
            "waitBeforeSec": wait_before,
            "technique": chosen.id,
            "label": chosen.label,
            "noise": chosen.noise,
            "stealth": chosen.stealth,
            "dwellLimitMin": 3,
            "inScope": in_scope,
            "usedToday": used_today,
            "dailyCap": p.max_per_host_day,
            "capReached": cap_reached,
            "lastActionAt": past.first().map(|ts| format_ts(*ts)),
            "advice": chosen.note
        }));
    }

    let checklist = vec![
        "授权对齐：只对已批准 scope / Program Profile 内的主机横向；范围外目标永不发起。",
        "节奏：同一目标两次横向动作间隔 ≥ 最小间隔并带抖动，单资产每日不超过上限（见上方策略）。",
        "去重：同一目标同一手法不重复执行，失败后不要立即换手法重试。",
        "低噪声优先：ssh / wmiexec / winrm 优于 atexec / wmic；psexec / smbexec / sc create 会创建服务，属高危特征。",
        "短驻留：单目标停留控制在 3 分钟内并退出，不长时间保持交互会话。",
        "归因模糊：复用已有会话与凭据，减少新建登录；必要时经代理或跳板。",
        "证据面最小化：只读取必要资源，不批量枚举目录与网段。",
        "失败即停：认证失败或被拒绝时停止该目标，不重试同一目标。",
    ];

    json!({
        "policy": policy_json(state),
        "technique": {
            "id": chosen.id, "label": chosen.label, "noise": chosen.noise,
            "stealth": chosen.stealth, "signals": chosen.signals, "evidence": chosen.evidence,
            "alt": chosen.alt, "note": chosen.note
        },
        "techniques": techniques_json(),
        "steps": steps,
        "estimatedMinutes": ((total_wait as f64) / 60.0 * 10.0).round() / 10.0,
        "checklist": checklist,
        "stopConditions": [
            "目标返回认证失败（如 4625）或连接被拒 → 停止该目标，不重试",
            "同一资产出现告警迹象或响应异常变慢 → 暂停至少 15 分钟",
            "单目标操作超过 3 分钟 → 立即退出会话",
            "目标不在授权范围 → 永不发起"
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_lateral_tools() {
        assert_eq!(
            classify("python3 psexec.py corp/admin:pass@10.0.0.5 cmd").map(|h| h.technique),
            Some("psexec")
        );
        assert_eq!(
            classify("wmiexec.py user@10.0.0.6 whoami").map(|h| h.technique),
            Some("wmiexec")
        );
        assert_eq!(
            classify("evil-winrm -i 10.0.0.7 -u admin -p pass").map(|h| h.technique),
            Some("winrm")
        );
        assert_eq!(
            classify("crackmapexec smb 10.0.0.0/24 -u a -p b").map(|h| h.technique),
            Some("cme")
        );
        assert_eq!(
            classify("ssh root@10.0.0.8").map(|h| h.technique),
            Some("ssh")
        );
        assert_eq!(
            classify("wmic /node:10.0.0.9 process call create calc").map(|h| h.technique),
            Some("wmic")
        );
        assert_eq!(
            classify("schtasks /s 10.0.0.9 /create /tn x").map(|h| h.technique),
            Some("atexec")
        );
        assert_eq!(
            classify("sc \\\\10.0.0.9 create svc binPath= x").map(|h| h.technique),
            Some("sc_create")
        );
    }

    #[test]
    fn ignores_non_lateral_commands() {
        assert!(classify("curl -sS http://10.0.0.1/api").is_none());
        assert!(classify("nmap -sV 10.0.0.1").is_none());
        assert!(classify("python3 -c 'print(1)'").is_none());
    }

    #[test]
    fn extracts_hosts_from_multiple_syntaxes() {
        let hs = extract_hosts("psexec.py corp/admin:pw@10.0.0.5 cmd & smbclient //10.0.0.6/share");
        assert!(hs.contains(&"10.0.0.5".to_string()));
        assert!(hs.contains(&"10.0.0.6".to_string()));
        let hs2 = extract_hosts("wmic /node:WIN-SRV01 process list");
        assert!(hs2.contains(&"win-srv01".to_string()));
    }

    #[test]
    fn high_noise_flagged() {
        let p = classify("psexec.py a@10.0.0.5 cmd").unwrap();
        assert_eq!(p.noise, "high");
        let w = classify("wmiexec.py a@10.0.0.5 whoami").unwrap();
        assert_eq!(w.noise, "medium");
        let s = classify("ssh a@10.0.0.5").unwrap();
        assert_eq!(s.noise, "low");
    }

    #[test]
    fn jitter_is_deterministic_and_bounded() {
        let p = Policy {
            enabled: true,
            min_interval_sec: 90,
            jitter_pct: 30,
            max_per_host_day: 3,
            high_noise_block: true,
        };
        let j1 = jitter_sec("10.0.0.5", &p);
        let j2 = jitter_sec("10.0.0.5", &p);
        assert_eq!(j1, j2);
        assert!((0..=27).contains(&j1));
    }

    #[test]
    fn adapter_injects_rate_limits() {
        let (c, n) = adapt_command("nmap -sV 10.0.0.1");
        assert!(c.contains("-T2 --max-rate 10 --max-retries 1"), "{c}");
        assert!(!n.is_empty());
        // 已有节奏参数不重复注入
        let (c2, n2) = adapt_command("nmap -T4 --max-rate 50 10.0.0.1");
        assert_eq!(c2, "nmap -T4 --max-rate 50 10.0.0.1");
        assert!(n2.is_empty());
        // 各工具限速
        for (cmd, expect) in [
            ("nuclei -u http://x -t cves", "-rl 10 -c 2"),
            ("ffuf -u http://x/FUZZ -w list.txt", "-rate 10"),
            ("gobuster dir -u http://x -w list.txt", "--threads 5"),
            ("sqlmap -u http://x/?id=1 --batch", "--delay=1 --threads=1"),
            ("hydra -l admin -P p.txt ssh://10.0.0.1", "-t 4 -W 3"),
            ("masscan 10.0.0.0/24 -p80", "--rate 100"),
        ] {
            let (c, _) = adapt_command(cmd);
            assert!(c.contains(expect), "{cmd} => {c}");
        }
        // 非扫描器不触碰
        let (c3, n3) = adapt_command("curl -sS http://127.0.0.1/api");
        assert_eq!(c3, "curl -sS http://127.0.0.1/api");
        assert!(n3.is_empty());
    }

    #[test]
    fn technique_catalog_has_alternatives_for_high_noise() {
        for t in TECHNIQUES {
            if t.noise == "high" && t.id != "secretsdump" {
                assert!(!t.alt.is_empty(), "{} 缺少低噪声替代", t.id);
            }
        }
    }
}
