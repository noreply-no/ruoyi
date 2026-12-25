//! 任务运行编排：Planner →（BabelTele）→ Worker Harness（EDG + GDR/CCS）→（BabelTele）→ Reporter（中文报告）。

use crate::auth::{CurrentUser, require};
use crate::routes::business::record_babel_message;
use crate::state::AppState;
use crate::util::{ApiResp, body_str, db_err, json_ok};
use axum::extract::{Path, State};
use axum::{Extension, Json};
use ruoyi_babeltele::compiler::Tier;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_domain::report::{generate_report, render_finding_detail_cn};
use ruoyi_domain::{
    Asset, Evidence, Finding, HarnessRun, Intent, ReportRecord, Task, TokenUsageRecord, fingerprint,
};
use ruoyi_harness::{
    BashExecutor, ExecutableDecisionGraph, HarnessRuntime, MockBashExecutor, MockProvider,
    ModelProvider, OpenAiCompatProvider, RunOptions, TokenLedger, ToolExecutor,
    build_pentest_harness_graph,
};
use ruoyi_store::db::Db;
use serde_json::{Value, json};

/// POST /business/task/{taskId}/run
pub async fn task_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:run")?;
    let Some(task) = state.db.get_task(task_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    {
        let mut running = state.running_tasks.lock();
        if running.contains(&task_id) {
            return Err(ApiError::warn("任务正在运行中，请稍后再试"));
        }
        running.insert(task_id);
    }
    let result = run_task_inner(&state, &task, &user.user_name, &body).await;
    state.running_tasks.lock().remove(&task_id);
    match result {
        Ok(v) => {
            state
                .counters
                .task_runs
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            json_ok(RuoYi::ok_msg_data("任务运行完成", v))
        }
        Err(e) => {
            let _ = state.db.set_task_status(task_id, "failed", None);
            Err(e)
        }
    }
}

async fn run_task_inner(
    state: &AppState,
    task: &Task,
    actor: &str,
    body: &Value,
) -> Result<Value, ApiError> {
    let mode = {
        let m = body_str(body, "mode");
        if m.is_empty() {
            if task.mode.is_empty() {
                "llm".to_string()
            } else {
                task.mode.clone()
            }
        } else {
            m
        }
    };
    let tier = {
        let t = body_str(body, "tier");
        let raw = if t.is_empty() {
            task.babel_tier.clone()
        } else {
            t
        };
        Tier::parse(&raw)
            .unwrap_or_else(|| Tier::parse(&state.config.babeltele_tier).unwrap_or(Tier::L2))
    };
    let active_llm = state.db.active_llm_profile().map_err(db_err)?;
    let model = {
        let m = body_str(body, "model");
        if !m.is_empty() {
            m
        } else if let Some(ref p) = active_llm {
            if !p.model.is_empty() {
                p.model.clone()
            } else {
                "llm-pool".into()
            }
        } else {
            "llm-pool".into()
        }
    };
    execute_task_pipeline(state, task, actor, &mode, tier, &model).await
}

/// 完整任务流水线（供 HTTP 接口与 CLI 复用）。
pub async fn execute_task_pipeline(
    state: &AppState,
    task: &Task,
    _actor: &str,
    mode: &str,
    tier: Tier,
    model: &str,
) -> Result<Value, ApiError> {
    let task_id = task.task_id;
    // 优先使用任务 LLM 配置链当前游标指向的通道（对齐 任务级配置链），未指定时回退全局激活通道。
    let (chain_pid, _chain_ids, _chain_active) =
        crate::routes::workbench::task_llm_chain(state, task_id);
    let task_llm = if chain_pid > 0 {
        state.db.get_llm_profile(chain_pid).map_err(db_err)?
    } else {
        None
    };
    let active_llm = match task_llm {
        Some(p) if !p.base_url.trim().is_empty() => Some(p),
        _ => state.db.active_llm_profile().map_err(db_err)?,
    };
    let use_llm = mode == "llm"
        && active_llm
            .as_ref()
            .map(|p| !p.base_url.trim().is_empty())
            .unwrap_or(false);
    if !use_llm && !state.config.allow_mock_execution {
        return Err(ApiError::error(
            "未配置可用的真实 LLM 通道：请先在「LLM 通道池」新增并激活一个 base_url 非空的通道；离线 mock 执行已停用",
        ));
    }
    let _ = state.db.set_task_status(task_id, "running", Some(10));
    let mut babel_messages = 0usize;

    // ---------- 1. Planner → Worker：BabelTele 强制压缩通道 ----------
    let dispatch_text = format!(
        "请对授权目标 {} 执行渗透测试任务：{}。任务目标：{}。授权范围以任务范围清单为准，禁止越界；所有 Agent 间对话必须使用 BabelTele 协议，报告与漏洞详情使用中文自然语言。",
        task.target, task.task_name, task.goal
    );
    let dispatch = state
        .bus
        .send_agent("planner", "worker-1", &dispatch_text, Some(tier))
        .map_err(|e| ApiError::error(format!("BabelTele 派发失败：{e}")))?;
    record_babel_message(state, task_id, &dispatch)?;
    babel_messages += 1;

    // ---------- 2. Worker：极简 Harness（FreeHand 循环 + EDG + GDR/CCS） ----------
    let workdir = state
        .config
        .data_dir
        .join("tasks")
        .join(task_id.to_string());
    let goal_text = format!("{}（目标：{}）", task.goal, task.target);
    let opts = RunOptions::new(task_id, &goal_text, &workdir)
        .with_tier(tier)
        .with_model(model)
        .with_max_turns(12);
    let provider: Box<dyn ModelProvider> = if use_llm {
        let p = active_llm.as_ref().unwrap();
        Box::new(OpenAiCompatProvider::new(&p.base_url, &p.api_key, &p.model))
    } else {
        Box::new(MockProvider::default_pentest_script().with_model(model))
    };
    let executor: Box<dyn ToolExecutor> = if use_llm {
        if state.config.sandbox_enabled {
            Box::new(crate::sandbox::SandboxToolExecutor {
                state: state.clone(),
                task_id,
            })
        } else {
            Box::new(BashExecutor::new(&workdir))
        }
    } else {
        Box::new(MockBashExecutor::new())
    };
    let report = HarnessRuntime::run(provider.as_ref(), executor.as_ref(), &opts)
        .await
        .map_err(|e| ApiError::error(format!("Harness 运行失败：{e}")))?;
    let report_json = serde_json::to_value(&report).unwrap_or(Value::Null);
    let run_id = state
        .db
        .create_harness_run(&HarnessRun {
            task_id,
            status: report.status.clone(),
            turns: report.turns as i64,
            slow_model_calls: report.ledger.slow_model_calls as i64,
            fast_substitutions: report.ledger.fast_substitutions as i64,
            saved_tokens: report.ledger.saved_tokens as i64,
            baseline_tokens: report.ledger.baseline_tokens as i64,
            actual_tokens: report.ledger.actual_tokens as i64,
            saving_ratio: report.ledger.saving_ratio(),
            model: report.model.clone(),
            transcript_path: report.transcript_path.clone(),
            report_json: report_json.clone(),
            create_time: now_string(),
            ..Default::default()
        })
        .map_err(db_err)?;
    let _ = state.db.insert_token_usage(&TokenUsageRecord {
        task_id,
        agent: "worker".into(),
        model: report.model.clone(),
        prompt_tokens: report.ledger.prompt_tokens as i64,
        completion_tokens: report.ledger.completion_tokens as i64,
        total_tokens: report.ledger.actual_tokens as i64,
        saved_tokens: report.ledger.saved_tokens as i64,
        ..Default::default()
    });
    let _ = state.db.add_task_tokens(
        task_id,
        report.ledger.actual_tokens as i64,
        report.ledger.saved_tokens as i64,
    );

    // ---------- 3. Worker → Planner：BabelTele 事实回报 ----------
    let facts_text = format!(
        "已完成对 {} 的探测并登记证据。结论：{} 本次 Harness 运行 {} 回合，慢模型调用 {} 次，GDR/CCS 替换 {} 次，节省 {} tokens。",
        task.target,
        report.final_text,
        report.turns,
        report.ledger.slow_model_calls,
        report.ledger.fast_substitutions,
        report.ledger.saved_tokens
    );
    let facts = state
        .bus
        .send_agent("worker-1", "planner", &facts_text, Some(tier))
        .map_err(|e| ApiError::error(format!("BabelTele 回报失败：{e}")))?;
    record_babel_message(state, task_id, &facts)?;
    babel_messages += 1;

    // ---------- 4. 写回：资产 / 意图 / 目标 / 漏洞与证据 ----------
    ensure_assets(state, task)?;
    let findings = ensure_findings(state, task, &report.final_text, tier, &mut babel_messages)?;
    finalize_intents_and_goals(state, task_id, &goal_text)?;

    // ---------- 5. Reporter：中文报告（BabelTele report 豁免通道） ----------
    let refreshed = state
        .db
        .get_task(task_id)
        .map_err(db_err)?
        .unwrap_or_else(|| task.clone());
    let goals = state.db.list_goals(task_id).map_err(db_err)?;
    let evidences = state
        .db
        .list_evidences(Some(task_id), None)
        .map_err(db_err)?;
    let draft = generate_report(&refreshed, &goals, &findings, &evidences);
    let report_id = state
        .db
        .create_report(&ReportRecord {
            task_id,
            title: draft.title.clone(),
            content: draft.content.clone(),
            status: "published".into(),
            finding_count: draft.finding_count as i64,
            risk_level: draft.risk_level.clone(),
            create_by: "reporter".into(),
            ..Default::default()
        })
        .map_err(db_err)?;
    let report_rec = state
        .bus
        .send_report("reporter", "user", &draft.content)
        .map_err(|e| ApiError::error(format!("报告中文豁免通道校验失败：{e}")))?;
    record_babel_message(state, task_id, &report_rec)?;
    babel_messages += 1;

    let _ = state.db.refresh_task_counts(task_id);
    let _ = state.db.set_task_status(task_id, "completed", Some(100));
    crate::sandbox::cleanup(state, task_id).await;

    Ok(json!({
        "taskId": task_id,
        "status": "completed",
        "mode": if use_llm { "llm" } else { "mock" },
        "requestedMode": mode,
        "tier": tier.as_str(),
        "model": report.model,
        "harness": {
            "runId": run_id,
            "turns": report.turns,
            "slowModelCalls": report.ledger.slow_model_calls,
            "fastSubstitutions": report.ledger.fast_substitutions,
            "savedTokens": report.ledger.saved_tokens,
            "baselineTokens": report.ledger.baseline_tokens,
            "actualTokens": report.ledger.actual_tokens,
            "savingRatio": report.ledger.saving_ratio(),
            "certificates": report.certificates.len(),
            "bankAdmission": report.bank_admission,
            "transcriptPath": report.transcript_path,
            "finalText": report.final_text
        },
        "babeltele": {
            "agentMessages": 2,
            "reportMessages": 1,
            "findingMessages": findings.len(),
            "totalRecorded": babel_messages,
            "contentEncoding": "babeltele/1.0",
            "busStats": state.bus.stats()
        },
        "report": {
            "reportId": report_id,
            "title": draft.title,
            "riskLevel": draft.risk_level,
            "findingCount": draft.finding_count
        },
        "findings": findings.len()
    }))
}

pub(crate) fn ensure_assets(state: &AppState, task: &Task) -> Result<(), ApiError> {
    let existing = state.db.list_assets_by_task(task.task_id).map_err(db_err)?;
    if !existing.is_empty() {
        return Ok(());
    }
    let host =
        ruoyi_domain::scope::extract_host(&task.target).unwrap_or_else(|| task.target.clone());
    // `*.example.com` 不能作为真实主机去探测：落库为根域名 example.com，
    // 所有层级的子域名由侦察阶段实际发现后入库，并由 scope 通配符递归放行。
    let host = host
        .strip_prefix("*.")
        .unwrap_or(&host)
        .trim_end_matches('.')
        .to_string();
    let port = task
        .target
        .split("://")
        .nth(1)
        .unwrap_or(&task.target)
        .split('/')
        .next()
        .and_then(|h| h.rsplit_once(':'))
        .and_then(|(_, p)| p.parse::<i64>().ok())
        .unwrap_or(if task.target.starts_with("https") {
            443
        } else {
            80
        });
    state
        .db
        .create_asset(&Asset {
            task_id: task.task_id,
            host: host.clone(),
            ip: if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
                host
            } else {
                String::new()
            },
            port,
            protocol: if task.target.starts_with("https") {
                "https".into()
            } else {
                "http".into()
            },
            service: "web".into(),
            fingerprint: "ruoyi-target".into(),
            source: "harness".into(),
            status: "active".into(),
            in_scope: true,
            ..Default::default()
        })
        .map_err(db_err)?;
    Ok(())
}

pub(crate) fn ensure_findings(
    state: &AppState,
    task: &Task,
    final_text: &str,
    _tier: Tier,
    babel_messages: &mut usize,
) -> Result<Vec<Finding>, ApiError> {
    let existing = state
        .db
        .list_findings_by_task(task.task_id)
        .map_err(db_err)?;
    if !existing.is_empty() {
        return Ok(existing);
    }
    // 真实执行模式绝不伪造漏洞：没有 findings 就如实返回空，漏洞只能由 Agent 通过
    // report_finding 工具登记（带证据与流量绑定）。仅测试/演示允许 mock 时保留演示数据。
    if !state.config.allow_mock_execution {
        return Ok(Vec::new());
    }
    let assets = state.db.list_assets_by_task(task.task_id).map_err(db_err)?;
    let asset = assets.first().cloned().unwrap_or_default();
    let asset_label = format!("{}:{}", asset.host, asset.port);
    let ev_content = "GET /api/users?userId=2 HTTP/1.1\nHost: 127.0.0.1:8080\n\nHTTP/1.1 200 OK\n{\"code\":200,\"msg\":\"操作成功\",\"data\":{\"userId\":2,\"userName\":\"ry\",\"phonenumber\":\"15888888888\",\"email\":\"ry@163.com\"}}".to_string();
    let mut finding = Finding {
        task_id: task.task_id,
        asset_id: asset.asset_id,
        title: "用户查询接口水平越权（IDOR）".into(),
        severity: "high".into(),
        status: "confirmed".into(),
        evidence_level: "L3".into(),
        cvss: 7.5,
        cwe: "CWE-639".into(),
        fingerprint: fingerprint(&format!("{asset_label}/api/users?userId=2"), "用户查询接口水平越权（IDOR）", "CWE-639"),
        summary: "无需管理员权限即可读取其他用户的手机号与邮箱。".into(),
        detail: "漏洞详情：攻击者以普通用户身份访问 /api/users 接口时，将查询参数 userId 修改为其他用户 ID（如 userId=2），服务端未校验当前会话用户与目标资源的归属关系，直接返回目标用户的手机号、邮箱等敏感信息。该问题属于水平越权（IDOR），可批量遍历 userId 读取全部用户敏感数据。".into(),
        remediation: "服务端在返回用户数据前强制校验会话用户与目标资源归属关系，禁止仅信任客户端传入的用户标识；对批量查询接口增加管理员权限校验与访问审计。".into(),
        evidence_ids: vec![],
        create_by: "worker".into(),
        ..Default::default()
    };
    let finding_id = state.db.create_finding(&finding).map_err(db_err)?;
    finding.finding_id = finding_id;
    let evidence_id = state
        .db
        .create_evidence(&Evidence {
            task_id: task.task_id,
            finding_id: Some(finding_id),
            kind: "http".into(),
            title: "越权请求与响应原文".into(),
            content: ev_content.clone(),
            sha256: sha256_hex(ev_content.as_bytes()),
            create_time: now_string(),
            ..Default::default()
        })
        .map_err(db_err)?;
    finding.evidence_ids = vec![evidence_id];
    state.db.update_finding(&finding).map_err(db_err)?;
    let evs = state
        .db
        .list_evidences(Some(task.task_id), Some(finding_id))
        .map_err(db_err)?;
    let detail_md = render_finding_detail_cn(&finding, &evs);
    let rec = state
        .bus
        .send_finding_detail("worker", "reporter", &detail_md)
        .map_err(|e| ApiError::error(format!("漏洞详情中文豁免通道校验失败：{e}")))?;
    record_babel_message(state, task.task_id, &rec)?;
    *babel_messages += 1;
    let _ = final_text;
    state.db.list_findings_by_task(task.task_id).map_err(db_err)
}

pub(crate) fn finalize_intents_and_goals(
    state: &AppState,
    task_id: i64,
    goal_text: &str,
) -> Result<(), ApiError> {
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    if intents.is_empty() {
        state
            .db
            .create_intent(&Intent {
                task_id,
                summary: format!("执行授权探测并登记证据：{goal_text}"),
                state: "done".into(),
                stop_reason: String::new(),
                asset_ids: vec![],
                parents: vec![],
                yields: vec![],
                tokens: 0,
                worker: "worker-1".into(),
                ..Default::default()
            })
            .map_err(db_err)?;
    } else {
        for mut it in intents {
            if it.state != "done" {
                it.state = "done".into();
                it.stop_reason = String::new();
                state.db.update_intent(&it).map_err(db_err)?;
            }
        }
    }
    let goals = state.db.list_goals(task_id).map_err(db_err)?;
    for mut g in goals {
        if !g.goal_met {
            g.goal_met = true;
            g.status = "met".into();
            state.db.update_goal(&g).map_err(db_err)?;
        }
    }
    Ok(())
}

/// 便捷函数：在测试中直接运行一个任务的完整流水线。
pub async fn run_task_for_test(
    db: Db,
    task: &Task,
    state_config: ruoyi_core::config::AppConfig,
    tier: Tier,
    model: &str,
) -> Result<Value, ApiError> {
    let state = AppState::new(db, state_config);
    execute_task_pipeline(&state, task, "tester", "mock", tier, model).await
}

#[allow(dead_code)]
fn _unused(graph: ExecutableDecisionGraph, ledger: TokenLedger) -> Value {
    let _ = (
        graph,
        ledger,
        build_pentest_harness_graph(),
        serde_json::to_value(()),
    );
    Value::Null
}
