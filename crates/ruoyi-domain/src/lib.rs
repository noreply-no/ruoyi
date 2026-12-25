//! ruoyi-domain — ruoyi 业务领域层（纯逻辑，无 IO）。
//!
//! 核心不变量：
//! - 范围控制：授权谓词 = `state='approved' AND source<>'auto'`；覆盖谓词 = `state IN ('approved','coverage')`
//! - 拦截规则：命令 / HTTP / 资产三类确定性匹配（block > ask > log）+ 启发式安全裁判（第三层）
//! - 证据分级：L1–L4 阶梯；critical/high 必须达到 L3 才允许上报
//! - 中文交付：报告撰写与漏洞详情使用中文自然语言（BabelTele 通道豁免）；支持轻量 OOXML（.docx）导出

pub mod builtin;
pub mod docx;
pub mod ext;
pub mod intercept;
pub mod models;
pub mod models_ext;
pub mod report;
pub mod scope;
pub mod triage;

pub use builtin::{builtin_intel, builtin_knowledge, builtin_skills, builtin_templates};
pub use docx::{
    DocxBlock, blocks_to_docx, build_stored_zip, markdown_to_docx, markdown_to_html,
    read_stored_entry,
};
pub use ext::{
    GoalGateResult, JudgeVerdict, PlannedIntent, evaluate_acceptance, evaluate_goal_gate,
    heuristic_plan, judge_heuristic, version_in_range,
};
pub use intercept::{
    InterceptDecision, check_asset, check_command, check_http, injection_warning, wrap_untrusted,
};
pub use models::*;
pub use models_ext::*;
pub use report::{ReportDraft, generate_report, render_finding_detail_cn};
pub use scope::{is_authorized, is_covered, scope_allows_host, validate_scope_entry};
pub use triage::{
    TRAFFIC_ROLES, fingerprint, normalize_traffic_role, severity_label_cn, validate_finding,
};
