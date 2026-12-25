//! ruoyi-harness — 融合 HarnessMM 与 FreeHand 设计理念的 Agent 运行时。
//!
//! - **HarnessMM**：把 harness 建模为可执行决策图（EDG）；通过守卫决策复用（GDR）
//!   与认证回调替换（CCS）跳过可预测的模型慢调用，并在证书中记录被绕过的回调；
//!   完整 Token 账本量化节省。
//! - **FreeHand**：极简运行时（约 200 词说明）、唯一 `bash` 工具、模型拥有并可编辑
//!   自己的上下文文件、不设 plan mode / todo / 子 Agent 工具 / 自动压缩。
//! - **BabelTele**：所有 Agent 间消息经 [`bus::AgentBus`] 强制编码为 `babeltele/1.0`；
//!   报告与漏洞详情走中文自然语言豁免通道。

pub mod bus;
pub mod ccs;
pub mod edg;
pub mod executor;
pub mod freehand;
pub mod gdr;
pub mod guard;
pub mod http;
pub mod meter;
pub mod provider;
pub mod runtime;

pub use bus::{AgentBus, BusRecord};
pub use ccs::{SubstitutionCertificate, SubstitutionLedger};
pub use edg::{
    DecisionEdge, DecisionNode, EdgeKind, ExecutableDecisionGraph, NodeKind,
    build_pentest_harness_graph,
};
pub use executor::{BashExecutor, MockBashExecutor, ToolExecutor};
pub use freehand::{
    FreehandConfig, RUNTIME_PROMPT, TOOL_NAMES, Transcript, TranscriptMessage, bash_tool_spec,
    render_runtime_prompt,
};
pub use gdr::{Candidate, DecisionBank, admit_bank, evaluate_bank, rebind_root};
pub use guard::{Guard, GuardResult, JsonEquals, Receipt, local_guard};
pub use http::{
    HttpReceipt, HttpRequestSpec, build_login_body, cookie_header, host_min_interval_ms,
    host_of_url, host_wait_url, looks_like_proxy_failure, merge_set_cookies, send_http,
    send_http_resilient, set_host_min_interval_ms,
};
pub use meter::{CostEstimate, LedgerEntry, TokenLedger, Usage};
pub use provider::{
    MockProvider, MockStep, ModelProvider, ModelRequest, ModelResponse, OpenAiCompatProvider,
    ProviderConfig, ToolCall,
};
pub use runtime::{DynamicToolsProvider, HarnessRuntime, RunObserver, RunOptions, RunReport};
