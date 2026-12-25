//! Agent 总线：所有 Agent 间消息强制经 BabelTele 通道封缄与审计。
//!
//! - `send_agent`：planner/worker/mainagent 之间的对话 -> 必须编译为 BabelTele；
//! - `send_report` / `send_finding_detail`：报告撰写与漏洞详情 -> 中文自然语言豁免通道；
//! - 历史记录保存完整信封，可供 API 查询与审计复核。

use ruoyi_babeltele::BabelError;
use ruoyi_babeltele::channel::{BabelChannel, MessageStatsSnapshot, OpenedMessage};
use ruoyi_babeltele::compiler::Tier;
use ruoyi_babeltele::envelope::BabelEnvelope;
use ruoyi_core::time::now_string;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusRecord {
    pub id: String,
    pub from: String,
    pub to: String,
    pub channel: String,
    pub tier: String,
    pub envelope: BabelEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened: Option<OpenedMessage>,
    pub created_at: String,
}

/// 进程内 Agent 消息总线（可跨任务共享）。
pub struct AgentBus {
    channel: BabelChannel,
    history: Mutex<Vec<BusRecord>>,
}

impl AgentBus {
    pub fn new(tier: Tier) -> Self {
        Self {
            channel: BabelChannel::new(tier),
            history: Mutex::new(Vec::new()),
        }
    }

    pub fn channel(&self) -> &BabelChannel {
        &self.channel
    }

    fn next_id() -> String {
        let u = uuid::Uuid::new_v4().simple().to_string();
        format!("msg-{}", &u[..12])
    }

    /// 发送 Agent 间消息（强制 BabelTele）。接收端立即打开并保存解码结果。
    pub fn send_agent(
        &self,
        from: &str,
        to: &str,
        text: &str,
        tier: Option<Tier>,
    ) -> Result<BusRecord, BabelError> {
        let id = Self::next_id();
        let env = self.channel.seal_agent(&id, from, to, text, tier)?;
        let opened = self.channel.open(&env)?;
        let rec = BusRecord {
            id,
            from: from.into(),
            to: to.into(),
            channel: "agent".into(),
            tier: env.metadata().bt_tier.clone(),
            envelope: env,
            opened: Some(opened),
            created_at: now_string(),
        };
        self.history.lock().unwrap().push(rec.clone());
        Ok(rec)
    }

    /// 发送报告撰写消息（中文自然语言豁免）。
    pub fn send_report(
        &self,
        from: &str,
        to: &str,
        chinese_markdown: &str,
    ) -> Result<BusRecord, BabelError> {
        let id = Self::next_id();
        let env = self.channel.seal_report(&id, from, to, chinese_markdown)?;
        let opened = self.channel.open(&env)?;
        let rec = BusRecord {
            id,
            from: from.into(),
            to: to.into(),
            channel: "report".into(),
            tier: env.metadata().bt_tier.clone(),
            envelope: env,
            opened: Some(opened),
            created_at: now_string(),
        };
        self.history.lock().unwrap().push(rec.clone());
        Ok(rec)
    }

    /// 发送漏洞详情消息（中文自然语言豁免）。
    pub fn send_finding_detail(
        &self,
        from: &str,
        to: &str,
        chinese_detail: &str,
    ) -> Result<BusRecord, BabelError> {
        let id = Self::next_id();
        let env = self
            .channel
            .seal_finding_detail(&id, from, to, chinese_detail)?;
        let opened = self.channel.open(&env)?;
        let rec = BusRecord {
            id,
            from: from.into(),
            to: to.into(),
            channel: "finding_detail".into(),
            tier: env.metadata().bt_tier.clone(),
            envelope: env,
            opened: Some(opened),
            created_at: now_string(),
        };
        self.history.lock().unwrap().push(rec.clone());
        Ok(rec)
    }

    /// 接收一个外部信封：过三层审计网关并解码。
    pub fn receive(&self, env: &BabelEnvelope) -> Result<OpenedMessage, BabelError> {
        self.channel.open(env)
    }

    /// 历史记录（可按任务前缀/参与方过滤由调用方处理）。
    pub fn history(&self) -> Vec<BusRecord> {
        self.history.lock().unwrap().clone()
    }

    pub fn recent(&self, limit: usize) -> Vec<BusRecord> {
        let h = self.history.lock().unwrap();
        let skip = h.len().saturating_sub(limit);
        h[skip..].to_vec()
    }

    pub fn stats(&self) -> MessageStatsSnapshot {
        self.channel.stats.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_enforces_babeltele_for_agents_and_chinese_for_reports() {
        let bus = AgentBus::new(Tier::L2);
        let m1 = bus
            .send_agent(
                "planner",
                "worker",
                "请对 http://10.0.0.8:8080/api/orders?orderId=1001 进行越权读取测试，目标是读取其他用户的订单数据，并且不要修改任何数据。",
                None,
            )
            .expect("agent message sealed");
        assert_eq!(m1.channel, "agent");
        assert_eq!(m1.envelope.metadata().content_encoding, "babeltele/1.0");
        assert!(
            m1.envelope
                .metadata()
                .anchors
                .iter()
                .any(|a| a.contains("orderId=1001"))
        );
        let opened = m1.opened.clone().unwrap();
        assert!(!opened.natural_language);
        assert!(
            opened
                .text
                .contains("http://10.0.0.8:8080/api/orders?orderId=1001")
        );

        let r = bus
            .send_report("reporter", "user", "## 渗透测试报告\n本次授权测试共确认 2 个漏洞，其中高危 1 个、中危 1 个，所有结论均有可复现证据支撑。")
            .expect("report sealed");
        assert_eq!(r.channel, "report");
        assert_eq!(r.tier, "NATURAL-ZH");
        assert!(r.opened.unwrap().natural_language);

        let f = bus
            .send_finding_detail("worker", "reporter", "漏洞详情：攻击者无需登录即可通过 orderId 参数读取其他用户的订单记录，属于水平越权漏洞（IDOR）。")
            .expect("detail sealed");
        assert_eq!(f.channel, "finding_detail");

        let stats = bus.stats();
        assert_eq!(stats.agent_messages, 1);
        assert_eq!(stats.report_messages, 1);
        assert_eq!(stats.finding_messages, 1);
        assert!(
            stats.token_saving_ratio > 0.0,
            "agent message should be compressed"
        );
    }
}
