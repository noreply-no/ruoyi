//! BabelTele 协议接口：编译 / 回译 / 保真校验 / 封缄 / 审计 / 打开 / 消息记录 / 统计 / 词表。

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_str, db_err, json_ok};
use axum::extract::{Query, State};
use axum::{Extension, Json};
use ruoyi_babeltele::channel::Channel;
use ruoyi_babeltele::compiler::{Tier, compile as bt_compile};
use ruoyi_babeltele::decode::decode as bt_decode;
use ruoyi_babeltele::envelope::BabelEnvelope;
use ruoyi_babeltele::fidelity::fidelity_check;
use ruoyi_babeltele::lexicon;
use ruoyi_babeltele::{AuditGateway, CONTENT_ENCODING};
use ruoyi_core::response::{ApiError, RuoYi};
use serde_json::{Value, json};
use std::collections::HashMap;

fn parse_tier(v: &str, default: Tier) -> Tier {
    if v.trim().is_empty() {
        default
    } else {
        Tier::parse(v).unwrap_or(default)
    }
}

/// POST /business/babel/compile
pub async fn babel_compile(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:babel:compile")?;
    let text = body_str(&body, "text");
    if text.trim().is_empty() {
        return Err(ApiError::bad_request("text 不能为空"));
    }
    let default_tier = Tier::parse(&state.config.babeltele_tier).unwrap_or(Tier::L2);
    let tier = parse_tier(&body_str(&body, "tier"), default_tier);
    let compiled = bt_compile(&text, tier);
    let fidelity = fidelity_check(&text, &compiled);
    // 通过 Agent 通道封缄并审计（不写入总线历史）
    let preview = state
        .bus
        .channel()
        .preview(Channel::Agent, &text, Some(tier));
    match preview {
        Ok(env) => {
            let audit = AuditGateway::audit(&env);
            json_ok(RuoYi::ok_data(json!({
                "tier": tier.as_str(),
                "contentEncoding": CONTENT_ENCODING,
                "text": compiled,
                "fidelity": fidelity,
                "anchors": env.metadata().anchors,
                "sourceTokens": env.metadata().source_tokens,
                "encodedTokens": env.metadata().encoded_tokens,
                "envelope": env.to_value(),
                "audit": audit
            })))
        }
        Err(e) => Err(ApiError::bad_request(format!(
            "编译结果未通过 BabelTele 审计：{e}"
        ))),
    }
}

/// POST /business/babel/decode
pub async fn babel_decode(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:babel:query")?;
    let text = body_str(&body, "text");
    if text.trim().is_empty() {
        return Err(ApiError::bad_request("text 不能为空"));
    }
    let decoded = bt_decode(&text);
    json_ok(RuoYi::ok_data(json!({
        "text": decoded,
        "note": "回译结果为近似中文，仅供人工复核；对外报告与漏洞详情请走中文豁免通道"
    })))
}

/// POST /business/babel/check
pub async fn babel_check(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:babel:query")?;
    let src = body_str(&body, "src");
    let dst = body_str(&body, "dst");
    if src.trim().is_empty() || dst.trim().is_empty() {
        return Err(ApiError::bad_request("src 与 dst 不能为空"));
    }
    let report = fidelity_check(&src, &dst);
    json_ok(RuoYi::ok_data(json!({
        "passed": report.passed,
        "entityRetention": report.entity_retention,
        "compression": report.compression,
        "report": report
    })))
}

/// POST /business/babel/seal：按通道封缄一条消息（agent 强制 BabelTele；report/finding_detail 中文豁免）。
pub async fn babel_seal(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:babel:compile")?;
    let from = {
        let f = body_str(&body, "from");
        if f.is_empty() {
            user.user_name.clone()
        } else {
            f
        }
    };
    let to = {
        let t = body_str(&body, "to");
        if t.is_empty() { "planner".into() } else { t }
    };
    let channel_str = {
        let c = body_str(&body, "channel");
        if c.is_empty() { "agent".into() } else { c }
    };
    let content = body_str(&body, "content");
    if content.trim().is_empty() {
        return Err(ApiError::bad_request("content 不能为空"));
    }
    let channel = Channel::parse(&channel_str)
        .ok_or_else(|| ApiError::bad_request("channel 仅支持 agent/report/finding_detail"))?;
    let default_tier = Tier::parse(&state.config.babeltele_tier).unwrap_or(Tier::L2);
    let tier = parse_tier(&body_str(&body, "tier"), default_tier);
    // 走真实 Agent 总线：计入总线统计并持久化到 biz_babel_message（与任务/对话链路一致）
    let rec = match channel {
        Channel::Agent => state.bus.send_agent(&from, &to, &content, Some(tier)),
        Channel::Report => state.bus.send_report(&from, &to, &content),
        Channel::FindingDetail => state.bus.send_finding_detail(&from, &to, &content),
    }
    .map_err(|e| ApiError::bad_request(format!("BabelTele 封缄失败：{e}")))?;
    let task_id = body["taskId"].as_i64().unwrap_or(0);
    let msg_id = crate::routes::business::record_babel_message(&state, task_id, &rec)?;
    let opened = rec.opened.clone();
    let audit = opened
        .as_ref()
        .map(|o| o.audit.clone())
        .unwrap_or_else(|| AuditGateway::audit(&rec.envelope));
    json_ok(RuoYi::ok_data(json!({
        "id": rec.id,
        "messageId": msg_id,
        "taskId": task_id,
        "channel": rec.channel,
        "tier": rec.tier,
        "contentEncoding": rec.envelope.metadata().content_encoding,
        "naturalLanguage": opened.as_ref().map(|o| o.natural_language).unwrap_or(false),
        "decoded": opened.as_ref().map(|o| o.text.clone()).unwrap_or_default(),
        "envelope": rec.envelope.to_value(),
        "audit": audit
    })))
}

/// POST /business/babel/audit
pub async fn babel_audit(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:babel:query")?;
    let value = body
        .get("envelope")
        .cloned()
        .unwrap_or_else(|| body.clone());
    let env = BabelEnvelope::from_value(&value).map_err(ApiError::bad_request)?;
    let report = AuditGateway::audit(&env);
    json_ok(RuoYi::ok_data(report))
}

/// POST /business/babel/open
pub async fn babel_open(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:babel:query")?;
    let value = body
        .get("envelope")
        .cloned()
        .unwrap_or_else(|| body.clone());
    let env = BabelEnvelope::from_value(&value).map_err(ApiError::bad_request)?;
    let opened = state
        .bus
        .receive(&env)
        .map_err(|e| ApiError::bad_request(format!("BabelTele 审计/解码失败：{e}")))?;
    json_ok(RuoYi::ok_data(json!({
        "id": opened.id,
        "from": opened.from,
        "to": opened.to,
        "channel": opened.channel,
        "tier": opened.tier,
        "naturalLanguage": opened.natural_language,
        "text": opened.text,
        "audit": opened.audit
    })))
}

/// GET /business/babel/messages
pub async fn babel_messages(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:babel:list")?;
    let task_id = q.get("taskId").and_then(|v| v.parse::<i64>().ok());
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let rows = state
        .db
        .list_babel_messages(task_id, limit)
        .map_err(db_err)?;
    let total = rows.len() as i64;
    json_ok(RuoYi::table(
        serde_json::to_value(rows).unwrap_or(json!([])),
        total,
    ))
}

/// GET /business/babel/stats
pub async fn babel_stats(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:babel:list")?;
    json_ok(RuoYi::ok_data(json!({
        "contentEncoding": CONTENT_ENCODING,
        "defaultTier": state.config.babeltele_tier,
        "bus": state.bus.stats(),
        "persisted": state.db.babel_aggregate().map_err(db_err)?,
        "policy": {
            "agent": "强制 BabelTele 压缩（BT-L0..BT-L3）+ 三层确定性审计网关；纯自然语言对话拒收",
            "report": "中文自然语言豁免（NATURAL-ZH，natural_language_exempt=report）",
            "finding_detail": "中文自然语言豁免（NATURAL-ZH，natural_language_exempt=finding_detail）"
        },
        "lexicon": lexicon::global().stats()
    })))
}

/// GET /business/babel/lexicon
pub async fn babel_lexicon(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:babel:list")?;
    json_ok(RuoYi::ok_data(json!({
        "stats": lexicon::global().stats(),
        "tiers": {
            "BT-L0": "电报体散文：去寒暄/礼貌语（保留率 55%–70%）",
            "BT-L1": "结构化混合：词表替换 + 缩写，保留标点（40%–55%）",
            "BT-L2": "标准巴别语（默认）：六类算子坍缩 + 分句（25%–40%）",
            "BT-L3": "极限 ASCII 骨架：剥离虚词 + 去空格（5%–25%）"
        },
        "hardDataInvariance": "URL/IP/路径/标识符/引号串/数字与单位逐字保留，实体保留率必须为 1.0"
    })))
}
