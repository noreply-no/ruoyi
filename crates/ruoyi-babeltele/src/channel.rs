//! Agent 强制 BabelTele 通信通道 + 报告/漏洞详情中文豁免通道。
//!
//! 策略（对应需求）：
//! 1. 所有 agent 之间的对话必须走 `babeltele/1.0` 信封并经过三层审计网关；
//! 2. 报告撰写（`report`）与漏洞详情（`finding_detail`）保持中文自然语言，
//!    使用 `NATURAL-ZH` 档位与 `natural_language_exempt` 标记，仍封装在统一信封内。

use crate::BabelError;
use crate::audit::{AuditGateway, AuditReport};
use crate::compiler::{Tier, compile};
use crate::decode::decode;
use crate::entity::extract_entities;
use crate::envelope::{
    BabelEnvelope, BtMetadata, CONTENT_ENCODING, EXEMPT_FINDING_DETAIL, EXEMPT_REPORT,
    TIER_NATURAL_ZH,
};
use crate::fidelity::{est_tokens, fidelity_check};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// Agent 间对话：强制 BabelTele 压缩
    Agent,
    /// 报告撰写：中文自然语言豁免
    Report,
    /// 漏洞详情：中文自然语言豁免
    FindingDetail,
}

impl Channel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Channel::Agent => "agent",
            Channel::Report => "report",
            Channel::FindingDetail => "finding_detail",
        }
    }

    pub fn parse(s: &str) -> Option<Channel> {
        match s.trim() {
            "agent" => Some(Channel::Agent),
            "report" => Some(Channel::Report),
            "finding_detail" => Some(Channel::FindingDetail),
            _ => None,
        }
    }
}

/// 打开信封后的结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenedMessage {
    pub id: String,
    pub from: String,
    pub to: String,
    pub channel: String,
    pub tier: String,
    /// 是否走中文自然语言豁免（报告 / 漏洞详情）
    pub natural_language: bool,
    /// 解码后的文本（agent 通道为近似回译；豁免通道为原文）
    pub text: String,
    pub audit: AuditReport,
    pub envelope: BabelEnvelope,
}

/// 通道运行统计（原子计数，可跨任务共享）。
#[derive(Debug, Default)]
pub struct MessageStats {
    pub sent: AtomicU64,
    pub agent_messages: AtomicU64,
    pub report_messages: AtomicU64,
    pub finding_messages: AtomicU64,
    pub source_tokens: AtomicU64,
    pub encoded_tokens: AtomicU64,
    /// 仅统计 agent 通道（强制 BabelTele 压缩）的源/编码 token，用于计算压缩节省率
    pub agent_source_tokens: AtomicU64,
    pub agent_encoded_tokens: AtomicU64,
    pub rejected: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageStatsSnapshot {
    pub sent: u64,
    pub agent_messages: u64,
    pub report_messages: u64,
    pub finding_messages: u64,
    pub source_tokens: u64,
    pub encoded_tokens: u64,
    pub agent_source_tokens: u64,
    pub agent_encoded_tokens: u64,
    pub rejected: u64,
    /// agent 通道压缩节省率 = 1 - encoded / source
    pub token_saving_ratio: f64,
}

impl MessageStats {
    pub fn snapshot(&self) -> MessageStatsSnapshot {
        let sent = self.sent.load(Ordering::Relaxed);
        let src = self.source_tokens.load(Ordering::Relaxed);
        let enc = self.encoded_tokens.load(Ordering::Relaxed);
        let agent_src = self.agent_source_tokens.load(Ordering::Relaxed);
        let agent_enc = self.agent_encoded_tokens.load(Ordering::Relaxed);
        let ratio = if agent_src > 0 {
            1.0 - (agent_enc as f64 / agent_src as f64)
        } else {
            0.0
        };
        MessageStatsSnapshot {
            sent,
            agent_messages: self.agent_messages.load(Ordering::Relaxed),
            report_messages: self.report_messages.load(Ordering::Relaxed),
            finding_messages: self.finding_messages.load(Ordering::Relaxed),
            source_tokens: src,
            encoded_tokens: enc,
            agent_source_tokens: agent_src,
            agent_encoded_tokens: agent_enc,
            rejected: self.rejected.load(Ordering::Relaxed),
            token_saving_ratio: (ratio * 1000.0).round() / 1000.0,
        }
    }
}

/// BabelTele 通信通道。
#[derive(Clone)]
pub struct BabelChannel {
    pub stats: Arc<MessageStats>,
    pub default_tier: Tier,
    pub compressor_model: String,
}

impl Default for BabelChannel {
    fn default() -> Self {
        Self::new(Tier::L2)
    }
}

impl BabelChannel {
    pub fn new(default_tier: Tier) -> Self {
        Self {
            stats: Arc::new(MessageStats::default()),
            default_tier,
            compressor_model: "ruoyi-babeltele/1.0".to_string(),
        }
    }

    /// 封缄一条 Agent 间消息：强制编译为 BabelTele + 保真闸门 + 三层审计。
    /// 若审计不通过（例如压缩后像自然语言或锚点丢失），返回错误并计入 rejected。
    pub fn seal_agent(
        &self,
        id: &str,
        from: &str,
        to: &str,
        text: &str,
        tier: Option<Tier>,
    ) -> Result<BabelEnvelope, BabelError> {
        let tier = tier.unwrap_or(self.default_tier);
        let compiled = compile(text, tier);
        let report = fidelity_check(text, &compiled);
        if !report.passed {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(BabelError::Fidelity {
                retention: report.entity_retention,
                missing: report.missing,
            });
        }
        let mut anchors = extract_entities(text, true);
        anchors.sort();
        anchors.dedup();
        let meta = BtMetadata {
            content_encoding: CONTENT_ENCODING.into(),
            bt_tier: tier.as_str().into(),
            compressor_model: self.compressor_model.clone(),
            source_sha256: sha256_hex(text.as_bytes()),
            source_tokens: est_tokens(text) as u64,
            encoded_tokens: est_tokens(&compiled) as u64,
            anchors,
            natural_language_exempt: None,
            channel: Channel::Agent.as_str().into(),
            from: from.into(),
            to: to.into(),
        };
        let src_tokens = meta.source_tokens;
        let enc_tokens = meta.encoded_tokens;
        let env = BabelEnvelope::new("agent/message", id, meta, &compiled);
        let audit = AuditGateway::audit(&env);
        if !audit.passed {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(BabelError::AuditRejected(format!(
                "{} | {} | {}",
                audit.tier1_anchor.detail,
                audit.tier2_structural.detail,
                audit.tier3_guardrail.detail
            )));
        }
        self.stats.sent.fetch_add(1, Ordering::Relaxed);
        self.stats.agent_messages.fetch_add(1, Ordering::Relaxed);
        self.stats
            .source_tokens
            .fetch_add(src_tokens, Ordering::Relaxed);
        self.stats
            .encoded_tokens
            .fetch_add(enc_tokens, Ordering::Relaxed);
        self.stats
            .agent_source_tokens
            .fetch_add(src_tokens, Ordering::Relaxed);
        self.stats
            .agent_encoded_tokens
            .fetch_add(enc_tokens, Ordering::Relaxed);
        Ok(env)
    }

    /// 封缄报告撰写消息（中文自然语言豁免，不压缩）。
    pub fn seal_report(
        &self,
        id: &str,
        from: &str,
        to: &str,
        chinese_markdown: &str,
    ) -> Result<BabelEnvelope, BabelError> {
        self.seal_exempt(id, from, to, chinese_markdown, Channel::Report)
    }

    /// 封缄漏洞详情消息（中文自然语言豁免，不压缩）。
    pub fn seal_finding_detail(
        &self,
        id: &str,
        from: &str,
        to: &str,
        chinese_detail: &str,
    ) -> Result<BabelEnvelope, BabelError> {
        self.seal_exempt(id, from, to, chinese_detail, Channel::FindingDetail)
    }

    fn seal_exempt(
        &self,
        id: &str,
        from: &str,
        to: &str,
        text: &str,
        channel: Channel,
    ) -> Result<BabelEnvelope, BabelError> {
        let exempt = if channel == Channel::Report {
            EXEMPT_REPORT
        } else {
            EXEMPT_FINDING_DETAIL
        };
        let mut anchors = extract_entities(text, true);
        anchors.sort();
        anchors.dedup();
        let tokens = est_tokens(text) as u64;
        let meta = BtMetadata {
            content_encoding: CONTENT_ENCODING.into(),
            bt_tier: TIER_NATURAL_ZH.into(),
            compressor_model: "none(natural-language-exempt)".into(),
            source_sha256: sha256_hex(text.as_bytes()),
            source_tokens: tokens,
            encoded_tokens: tokens,
            anchors,
            natural_language_exempt: Some(exempt.into()),
            channel: channel.as_str().into(),
            from: from.into(),
            to: to.into(),
        };
        let env = BabelEnvelope::new("agent/message", id, meta, text);
        let audit = AuditGateway::audit(&env);
        if !audit.passed {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(BabelError::AuditRejected(format!(
                "{} | {} | {}",
                audit.tier1_anchor.detail,
                audit.tier2_structural.detail,
                audit.tier3_guardrail.detail
            )));
        }
        self.stats.sent.fetch_add(1, Ordering::Relaxed);
        match channel {
            Channel::Report => self.stats.report_messages.fetch_add(1, Ordering::Relaxed),
            Channel::FindingDetail => self.stats.finding_messages.fetch_add(1, Ordering::Relaxed),
            Channel::Agent => 0,
        };
        self.stats
            .source_tokens
            .fetch_add(tokens, Ordering::Relaxed);
        self.stats
            .encoded_tokens
            .fetch_add(tokens, Ordering::Relaxed);
        Ok(env)
    }

    /// 接收端打开信封：先过三层审计网关，再按通道解码。
    pub fn open(&self, env: &BabelEnvelope) -> Result<OpenedMessage, BabelError> {
        let audit = AuditGateway::audit(env);
        if !audit.passed {
            self.stats.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(BabelError::AuditRejected(format!(
                "{} | {} | {}",
                audit.tier1_anchor.detail,
                audit.tier2_structural.detail,
                audit.tier3_guardrail.detail
            )));
        }
        let meta = env.metadata();
        let channel = Channel::parse(&meta.channel).ok_or_else(|| {
            BabelError::ChannelPolicy(format!("unknown channel {}", meta.channel))
        })?;
        let raw = env.joined_text();
        let (text, natural_language) = match channel {
            Channel::Agent => (decode(&raw), false),
            Channel::Report | Channel::FindingDetail => (raw, true),
        };
        Ok(OpenedMessage {
            id: env.params.id.clone(),
            from: meta.from.clone(),
            to: meta.to.clone(),
            channel: meta.channel.clone(),
            tier: meta.bt_tier.clone(),
            natural_language,
            text,
            audit,
            envelope: env.clone(),
        })
    }

    /// 供审计接口使用：审计一个任意信封并返回报告。
    pub fn audit_envelope(env: &BabelEnvelope) -> AuditReport {
        AuditGateway::audit(env)
    }

    /// 强制策略检查：给定通道与文本，验证能否封缄；用于 API 层预检。
    pub fn preview(
        &self,
        channel: Channel,
        text: &str,
        tier: Option<Tier>,
    ) -> Result<BabelEnvelope, BabelError> {
        let id = format!("preview-{}", now_string().replace([':', ' ', '-'], ""));
        match channel {
            Channel::Agent => self.seal_agent(&id, "preview", "preview", text, tier),
            Channel::Report => self.seal_report(&id, "preview", "preview", text),
            Channel::FindingDetail => self.seal_finding_detail(&id, "preview", "preview", text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::BtPart;

    #[test]
    fn agent_message_is_forced_into_babeltele() {
        let ch = BabelChannel::default();
        let src = "请对 http://10.0.0.1:8080/api/users?userId=7 进行未授权访问测试，目标是读取其他用户的密码，并且不要影响正常业务。";
        let env = ch
            .seal_agent("m1", "planner", "worker", src, None)
            .expect("sealed");
        assert_eq!(env.metadata().content_encoding, "babeltele/1.0");
        assert_eq!(env.metadata().channel, "agent");
        assert!(
            env.metadata()
                .anchors
                .iter()
                .any(|a| a == "http://10.0.0.1:8080/api/users?userId=7")
        );
        let opened = ch.open(&env).expect("opened");
        assert!(!opened.natural_language);
        assert!(
            opened
                .text
                .contains("http://10.0.0.1:8080/api/users?userId=7")
        );
    }

    #[test]
    fn plain_chinese_prose_on_agent_channel_is_rejected() {
        let ch = BabelChannel::default();
        // 手工伪造一条未压缩的纯中文自然语言信封，必须被 Tier-3 护栏拒收
        let text = "我们已经完成了对目标系统的初步检查，目前没有发现明显的高危漏洞，建议继续深入测试其他接口。";
        let env = BabelEnvelope::new(
            "agent/message",
            "fake",
            BtMetadata {
                content_encoding: CONTENT_ENCODING.into(),
                bt_tier: "BT-L2".into(),
                compressor_model: "none".into(),
                source_sha256: sha256_hex(text.as_bytes()),
                source_tokens: est_tokens(text) as u64,
                encoded_tokens: est_tokens(text) as u64,
                anchors: vec![],
                natural_language_exempt: None,
                channel: "agent".into(),
                from: "worker".into(),
                to: "planner".into(),
            },
            text,
        );
        let audit = AuditGateway::audit(&env);
        assert!(!audit.passed);
        assert!(!audit.tier3_guardrail.passed);
        assert!(ch.open(&env).is_err());
    }

    #[test]
    fn report_and_finding_detail_are_chinese() {
        let ch = BabelChannel::default();
        let report = "## 目标达成情况\n本次授权测试共发现 2 个确认漏洞，其中高危 1 个、中危 1 个，目标已达成。";
        let env = ch
            .seal_report("r1", "reporter", "user", report)
            .expect("report sealed");
        assert_eq!(env.metadata().bt_tier, "NATURAL-ZH");
        assert_eq!(
            env.metadata().natural_language_exempt.as_deref(),
            Some("report")
        );
        let opened = ch.open(&env).expect("open");
        assert!(opened.natural_language);
        assert_eq!(opened.text, report);

        let detail = "漏洞详情：攻击者无需登录即可通过 userId 参数读取任意用户的手机号与邮箱，属于水平越权（IDOR）。";
        let env2 = ch
            .seal_finding_detail("f1", "worker", "reporter", detail)
            .expect("detail sealed");
        assert_eq!(
            env2.metadata().natural_language_exempt.as_deref(),
            Some("finding_detail")
        );
        let opened2 = ch.open(&env2).expect("open");
        assert!(opened2.natural_language);
        assert!(opened2.text.contains("水平越权"));

        // 报告通道若塞入非中文/过短内容应被拒收
        let bad = ch.seal_report("r2", "reporter", "user", "ok done");
        assert!(bad.is_err());
    }

    #[test]
    fn tampered_anchor_is_rejected() {
        let ch = BabelChannel::default();
        let mut env = ch
            .seal_agent(
                "m2",
                "planner",
                "worker",
                "对 10.0.0.5:8080 执行端口扫描，然后记录证据。",
                None,
            )
            .expect("sealed");
        env.params.message.parts = vec![BtPart::text("scan done")];
        let audit = AuditGateway::audit(&env);
        assert!(!audit.passed);
        assert!(!audit.tier1_anchor.passed);
    }
}
