//! ruoyi-babeltele — BabelTele（巴别语）BT-Spec v1.0 的 Rust 实现。
//!
//! 组成：
//! - [`compiler`]：自然语言 -> BabelTele 确定性编译（BT-L0 ~ BT-L3）
//! - [`decode`]：BabelTele -> 可读中文近似回译（供人工复核）
//! - [`fidelity`]：硬数据保真闸门（实体保留率必须为 1.0）
//! - [`envelope`]：`babeltele/1.0` JSON-RPC 信封（`content_encoding` 元数据）
//! - [`audit`]：三层确定性安全审计网关（硬锚点 / 结构 / 护栏）
//! - [`channel`]：Agent 强制 BabelTele 通道 + 报告/漏洞详情中文豁免通道
//! - [`smft`]：语义默克尔折叠树（T1/T2/T3 记忆折叠）

pub mod audit;
pub mod channel;
pub mod compiler;
pub mod decode;
pub mod entity;
pub mod envelope;
pub mod fidelity;
pub mod lexicon;
pub mod smft;

pub use audit::{AuditGateway, AuditReport, TierAudit};
pub use channel::{BabelChannel, Channel, MessageStats, OpenedMessage};
pub use compiler::{Tier, compile};
pub use decode::decode;
pub use envelope::{
    BabelEnvelope, BtMetadata, BtPart, CONTENT_ENCODING, EnvelopeMessage, EnvelopeParams,
};
pub use fidelity::{FidelityReport, est_tokens, fidelity_check};

/// BabelTele 错误类型。
#[derive(Debug, thiserror::Error)]
pub enum BabelError {
    #[error("babeltele fidelity failure: entity_retention={retention}, missing={missing:?}")]
    Fidelity {
        retention: f64,
        missing: Vec<String>,
    },
    #[error("babeltele audit rejected: {0}")]
    AuditRejected(String),
    #[error("babeltele envelope error: {0}")]
    Envelope(String),
    #[error("babeltele channel policy error: {0}")]
    ChannelPolicy(String),
}
