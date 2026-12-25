//! `babeltele/1.0` JSON-RPC 信封（对齐白皮书第 5.1 节）。
//!
//! ```json
//! {
//!   "jsonrpc": "2.0",
//!   "method": "agent/message",
//!   "params": {
//!     "id": "task_9f82a1",
//!     "message": {
//!       "role": "agent",
//!       "metadata": {
//!         "content_encoding": "babeltele/1.0",
//!         "bt_tier": "BT-L2",
//!         "compressor_model": "ruoyi-babeltele/1.0",
//!         "source_sha256": "..."
//!       },
//!       "parts": [{ "type": "text", "text": "..." }]
//!     }
//!   }
//! }
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CONTENT_ENCODING: &str = "babeltele/1.0";
/// 报告 / 漏洞详情中文豁免标记
pub const EXEMPT_REPORT: &str = "report";
pub const EXEMPT_FINDING_DETAIL: &str = "finding_detail";
/// 豁免通道的档位标识（不做 BabelTele 压缩）
pub const TIER_NATURAL_ZH: &str = "NATURAL-ZH";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BabelEnvelope {
    pub jsonrpc: String,
    pub method: String,
    pub params: EnvelopeParams,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeParams {
    pub id: String,
    pub message: EnvelopeMessage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeMessage {
    pub role: String,
    pub metadata: BtMetadata,
    pub parts: Vec<BtPart>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtMetadata {
    pub content_encoding: String,
    pub bt_tier: String,
    pub compressor_model: String,
    pub source_sha256: String,
    pub source_tokens: u64,
    pub encoded_tokens: u64,
    /// 硬锚点列表：编译期提取的硬数据实体，接收端逐字复核（Tier-1 审计）
    #[serde(default)]
    pub anchors: Vec<String>,
    /// 中文自然语言豁免：`report` 或 `finding_detail`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub natural_language_exempt: Option<String>,
    /// 通道类型：`agent` / `report` / `finding_detail`
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtPart {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

impl BtPart {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            kind: "text".into(),
            text: text.into(),
        }
    }
}

impl BabelEnvelope {
    /// 拼接所有 text part。
    pub fn joined_text(&self) -> String {
        self.params
            .message
            .parts
            .iter()
            .filter(|p| p.kind == "text")
            .map(|p| p.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn metadata(&self) -> &BtMetadata {
        &self.params.message.metadata
    }

    /// 信封是否携带 `babeltele/1.0` 编码声明。
    pub fn has_babeltele_encoding(&self) -> bool {
        self.params.message.metadata.content_encoding == CONTENT_ENCODING
    }

    /// 构造一个标准信封（不做压缩，由 channel 层填充 parts/metadata）。
    pub fn new(method: &str, id: &str, metadata: BtMetadata, text: &str) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            method: method.into(),
            params: EnvelopeParams {
                id: id.into(),
                message: EnvelopeMessage {
                    role: "agent".into(),
                    metadata,
                    parts: vec![BtPart::text(text)],
                },
            },
        }
    }

    /// 从任意 JSON 值解析信封（用于审计接口）。
    pub fn from_value(v: &Value) -> Result<Self, String> {
        serde_json::from_value(v.clone()).map_err(|e| format!("invalid babeltele envelope: {e}"))
    }

    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}
