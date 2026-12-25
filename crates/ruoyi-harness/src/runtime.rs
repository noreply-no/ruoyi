//! 极简 Harness 主循环：FreeHand 循环 + EDG 追踪 + GDR/CCS 快速路径 + Token 账本。

use crate::ccs::{SubstitutionCertificate, SubstitutionLedger};
use crate::edg::{ExecutableDecisionGraph, build_pentest_harness_graph};
use crate::executor::ToolExecutor;
use crate::freehand::{Transcript, TranscriptMessage, bash_tool_spec, render_runtime_prompt};
use crate::gdr::{BankAdmission, Candidate, DecisionBank, admit_bank, evaluate_bank, rebind_root};
use crate::guard::{Guard, Receipt};
use crate::meter::TokenLedger;
use crate::provider::{ModelProvider, ModelRequest, ToolCall};
use ruoyi_babeltele::compiler::{Tier, compile as bt_compile};
use ruoyi_babeltele::fidelity::est_tokens;
use ruoyi_core::time::now_string;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

/// 运行过程观察者：模型每回合、每次工具调用都会回调一次（供宿主落活动流水 / 推进进度）。
pub type RunObserver = std::sync::Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>;

/// GDR/CCS 快路径提示（追加到运行时系统提示）：真实模型只有在被明确告知格式时才会
/// 输出 `<CHISEL_PLAN>` 决策库；没有这段提示时 185 次真实运行 0 次替换、节省恒为 0。
pub const GDR_HINT: &str = "\n\n【GDR/CCS 省 Token 快路径（可选）】当你本轮工具调用返回后能预判结果，并且能确定接下来连续 3 个工具调用（例如：登录成功后立即带会话请求某接口、再 record_fact 登记事实、再 report_finding 登记漏洞），请在回复正文末尾追加一个决策库块：\n<CHISEL_PLAN>{\"root_id\":\"root\",\"candidates\":[{\"label\":\"A\",\"after\":\"root\",\"guard\":{\"return_code\":0,\"stdout_contains\":\"响应中必然出现的片段\"},\"tool\":\"工具名\",\"arguments\":{}},{\"label\":\"B\",\"after\":\"A\",\"guard\":{\"return_code\":0,\"stdout_contains\":\"片段\"},\"tool\":\"工具名\",\"arguments\":{}},{\"label\":\"C\",\"after\":\"B\",\"guard\":{\"return_code\":0,\"stdout_contains\":\"片段\"},\"tool\":\"工具名\",\"arguments\":{}}]}</CHISEL_PLAN>\n规则：root 指你本轮最新一次工具调用结果；after 填 root 或上一个候选标签；guard 只用 return_code 与 stdout_contains（写确定会出现的字面量，不要写猜测内容）；tool/arguments 必须与工具 schema 完全一致；整块 JSON 不超过 8KB。命中后这些调用由快速路径直接执行、跳过对应模型回合以节省 token；不确定就不要写（写错只会退回正常模型调用）。";

/// 追加在最后一回合工具结果后的 GDR 提醒（只在尚未有生效决策库时注入）。
/// 模型在工具调用回合通常不写正文，仅靠系统提示时几乎不会产出 `<CHISEL_PLAN>`；
/// 把提醒放在最近一条工具结果里能显著提高遵从率。
pub const GDR_NUDGE: &str = "\n[GDR] 若已确定后续 3 个工具调用（工具名+完整参数），在回复末尾附 <CHISEL_PLAN>[{\"tool\":\"...\",\"arguments\":{...}}, ...]</CHISEL_PLAN>，运行时将直接执行并跳过对应模型回合（省 token）；不确定可忽略。";

/// 一次 Harness 运行的选项。
#[derive(Clone)]
pub struct RunOptions {
    pub task_id: i64,
    pub goal: String,
    pub workdir: PathBuf,
    pub transcript_path: PathBuf,
    pub tier: Tier,
    pub max_turns: u32,
    pub model: String,
    /// 平台领域工具（除 bash 外由宿主注入；默认空 = 保持 FreeHand 单一 bash 工具）。
    pub extra_tools: Vec<serde_json::Value>,
    /// 领域工具使用说明（非空时追加到运行时说明之后）。
    pub extra_note: String,
    /// 断点续跑：transcript_path 已存在时从上次回合继续，而不是新建覆盖。
    pub resume: bool,
    /// 实时进度观察者（None = 不回调）。
    pub observer: Option<RunObserver>,
    /// 引擎注入：工具输出命中框架/组件指纹时自动注入「联网搜洞」指令（默认开启）。
    pub engine_hints: bool,
    /// Stop 收工门禁：模型给出最终答复前先做三问自检（默认关闭，真实 LLM 任务开启）。
    pub stop_gate: bool,
    /// 无增量自动收尾（对齐原版 idleStop）：连续多回合没有写回 fact/finding/证据时
    /// 先提示、再强制收尾，避免模型死磕同一失败动作烧光步数（默认关闭，真实 LLM 任务开启）。
    pub idle_stop: bool,
    /// idleStop 起跑宽限期（秒，对齐原版 idleStopMinElapsed=300s）：运行未满该时长时
    /// 只提示不强制收尾，避免开局正常探测阶段就被误杀（0 = 立即生效）。
    pub idle_min_elapsed_secs: u64,
    /// 单次工具回执字符上限（0=不限）。超大输出会挤爆上下文，默认截断到 12000 字符。
    pub tool_output_limit: usize,
    /// 是否注入 harness 自带的 bash 工具（默认 true；Planner/MainAgent 或禁用 bash 的 Agent 设为 false）。
    pub bash_enabled: bool,
    /// 单次运行墙钟超时秒数（对齐原版 runTimeout -> MaxDuration；0 = 不限）。
    pub max_duration_secs: u64,
    /// 每回合动态补充的工具 Schema 提供者（用于 search_tools 检索解锁延迟工具 / 技能 mcps 解锁后立即下发 Schema）。
    pub dynamic_tools: Option<DynamicToolsProvider>,
    /// 完整替换默认运行时系统提示（Planner/MainAgent 等非 bash 角色工具循环使用）。
    pub system_override: Option<String>,
}

/// 动态工具 Schema 提供者：每回合在模型调用前重新求值，与基础工具按名称去重后下发。
pub type DynamicToolsProvider = std::sync::Arc<dyn Fn() -> Vec<serde_json::Value> + Send + Sync>;

impl std::fmt::Debug for RunOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunOptions")
            .field("task_id", &self.task_id)
            .field("goal", &self.goal)
            .field("workdir", &self.workdir)
            .field("transcript_path", &self.transcript_path)
            .field("tier", &self.tier)
            .field("max_turns", &self.max_turns)
            .field("model", &self.model)
            .field("extra_tools", &self.extra_tools.len())
            .field("bash_enabled", &self.bash_enabled)
            .field("max_duration_secs", &self.max_duration_secs)
            .field("dynamic_tools", &self.dynamic_tools.is_some())
            .field("resume", &self.resume)
            .field("observer", &self.observer.is_some())
            .finish()
    }
}

impl RunOptions {
    pub fn new(task_id: i64, goal: &str, workdir: impl Into<PathBuf>) -> Self {
        let workdir = workdir.into();
        let transcript_path = workdir.join(format!("task-{task_id}.transcript.json"));
        Self {
            task_id,
            goal: goal.to_string(),
            workdir,
            transcript_path,
            tier: Tier::L2,
            max_turns: 12,
            model: "mock-ruoyi-agent".into(),
            extra_tools: vec![],
            extra_note: String::new(),
            resume: false,
            observer: None,
            engine_hints: true,
            stop_gate: false,
            idle_stop: false,
            idle_min_elapsed_secs: 300,
            tool_output_limit: 12000,
            bash_enabled: true,
            max_duration_secs: 0,
            dynamic_tools: None,
            system_override: None,
        }
    }
    pub fn with_system_override(mut self, s: impl Into<String>) -> Self {
        self.system_override = Some(s.into());
        self
    }
    pub fn with_bash_enabled(mut self, on: bool) -> Self {
        self.bash_enabled = on;
        self
    }
    pub fn with_max_duration_secs(mut self, secs: u64) -> Self {
        self.max_duration_secs = secs;
        self
    }
    pub fn with_dynamic_tools(mut self, f: DynamicToolsProvider) -> Self {
        self.dynamic_tools = Some(f);
        self
    }
    /// 引擎注入开关（指纹触发联网搜洞指令）。
    pub fn with_engine_hints(mut self, on: bool) -> Self {
        self.engine_hints = on;
        self
    }
    /// Stop 收工门禁开关（回合结束前三问自检）。
    pub fn with_stop_gate(mut self, on: bool) -> Self {
        self.stop_gate = on;
        self
    }
    /// 无增量自动收尾开关（连续无写回时提示/强制收尾）。
    pub fn with_idle_stop(mut self, on: bool) -> Self {
        self.idle_stop = on;
        self
    }
    /// idleStop 起跑宽限期（秒）；默认 300s（对齐原版 idleStopMinElapsed）。
    pub fn with_idle_min_elapsed_secs(mut self, secs: u64) -> Self {
        self.idle_min_elapsed_secs = secs;
        self
    }
    /// 注入实时进度观察者（模型回合 / 工具调用回调）。
    pub fn with_observer(mut self, observer: RunObserver) -> Self {
        self.observer = Some(observer);
        self
    }
    pub fn with_resume(mut self, resume: bool) -> Self {
        self.resume = resume;
        self
    }
    pub fn with_extra_tools(
        mut self,
        tools: Vec<serde_json::Value>,
        note: impl Into<String>,
    ) -> Self {
        self.extra_tools = tools;
        self.extra_note = note.into();
        self
    }
    pub fn with_tier(mut self, tier: Tier) -> Self {
        self.tier = tier;
        self
    }
    pub fn with_model(mut self, model: &str) -> Self {
        self.model = model.to_string();
        self
    }
    pub fn with_max_turns(mut self, n: u32) -> Self {
        self.max_turns = n;
        self
    }
}

/// 运行结果（可序列化落库）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub task_id: i64,
    /// completed | max_turns
    pub status: String,
    pub turns: u32,
    pub final_text: String,
    pub ledger: TokenLedger,
    pub certificates: Vec<SubstitutionCertificate>,
    pub graph: ExecutableDecisionGraph,
    pub bank_admission: Option<BankAdmission>,
    pub transcript_path: String,
    pub messages: Vec<TranscriptMessage>,
    pub model: String,
    pub started_at: String,
    pub finished_at: String,
}

pub struct HarnessRuntime;

impl HarnessRuntime {
    /// 运行极简 harness 循环。
    ///
    /// 每回合：
    /// 1. 若上下文文件被模型编辑过，重新加载模型版本（FreeHand：模型自控上下文）；
    /// 2. 若决策库存在合格候选，走 GDR + CCS 快速路径（跳过慢模型调用并签发证书）；
    /// 3. 否则调用模型（慢路径），执行 bash 工具，记录回执与 Token 账本；
    /// 4. 模型不调用工具即结束任务。
    pub async fn run(
        provider: &dyn ModelProvider,
        executor: &dyn ToolExecutor,
        opts: &RunOptions,
    ) -> Result<RunReport, String> {
        std::fs::create_dir_all(&opts.workdir)
            .map_err(|e| format!("create workdir failed: {e}"))?;
        let resumed = opts.resume && opts.transcript_path.exists();
        let mut transcript = if resumed {
            Transcript::load(&opts.transcript_path)
                .map_err(|e| format!("load transcript failed: {e}"))?
        } else {
            Transcript::create(
                &opts.transcript_path,
                &opts.workdir.display().to_string(),
                &opts.goal,
                opts.tier.as_str(),
            )
            .map_err(|e| format!("create transcript failed: {e}"))?
        };

        let mut folded_saved_total = transcript.folded_saved_tokens;
        let graph = build_pentest_harness_graph();
        let mut ledger = TokenLedger::new();
        let mut subs = SubstitutionLedger::new();
        let mut bank: Option<DecisionBank> = None;
        let mut bank_admission: Option<BankAdmission> = None;
        let mut receipts: Vec<Receipt> = Vec::new();
        let mut call_seq = 0u64;
        let mut turns = if resumed {
            (transcript.turn as u32).min(opts.max_turns)
        } else {
            0u32
        };
        let mut final_text = String::new();
        let mut tool_seq = 0usize;
        let mut hinted_fps: HashSet<String> = HashSet::new();
        let mut stop_gate_used = false;
        // 无增量收尾（idleStop）状态：连续无写回回合数 / 是否已提示 / 是否已强制收尾
        let mut idle_rounds: u32 = 0;
        let mut idle_nudged = false;
        let mut idle_stopped = false;
        // 重复失败检测：同一工具 + 同一参数连续失败次数
        let mut last_fail_key: Option<(String, String)> = None;
        let mut fail_streak: u32 = 0;
        let mut fail_nudged_at: u32 = 0;
        let mut last_assistant_text = String::new();
        let started = Instant::now();
        let started_at = now_string();
        let mut system_prompt = match &opts.system_override {
            Some(s) => s.clone(),
            None => render_runtime_prompt(&transcript.path, "{image_part}"),
        };
        if !opts.extra_tools.is_empty() {
            system_prompt.push_str("\n\nPlatform tools (in addition to bash): ");
            let names: Vec<String> = opts
                .extra_tools
                .iter()
                .filter_map(|t| {
                    t.pointer("/function/name")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
            system_prompt.push_str(&names.join(", "));
            if !opts.extra_note.trim().is_empty() {
                system_prompt.push_str("\n");
                system_prompt.push_str(&opts.extra_note);
            }
        }
        if opts.engine_hints {
            system_prompt.push_str(GDR_HINT);
        }
        let mut base_tools: Vec<serde_json::Value> = Vec::new();
        if opts.bash_enabled {
            base_tools.push(bash_tool_spec("root"));
        }
        merge_unique_tools(&mut base_tools, opts.extra_tools.iter().cloned());
        let mut timed_out = false;

        while turns < opts.max_turns {
            if opts.max_duration_secs > 0 && started.elapsed().as_secs() >= opts.max_duration_secs {
                timed_out = true;
                break;
            }
            turns += 1;
            // FreeHand：模型可能编辑了上下文文件，下一回合以模型版本为准
            let _ = transcript.reload_if_changed();
            // SMFT 上下文折叠：只保留最近 8 条工具输出原文，更早的编译为摘要，
            // 避免 transcript 随回合线性膨胀（每回合少发的 token 计入节省账本）。
            {
                let base = transcript.folded_saved_tokens;
                let newly = fold_old_tool_messages(&mut transcript, 8);
                if newly > 0 {
                    transcript.folded_saved_tokens = base + newly;
                    folded_saved_total = transcript.folded_saved_tokens;
                    let _ = transcript.save();
                }
            }

            // ---------- GDR + CCS 快速路径 ----------
            if let Some(ref mut b) = bank {
                // 真实模型在任意回合给出的计划都以「本轮最新工具结果」为 root：
                // 若仍指向运行中的第一个回执，守卫基本判否，GDR/CCS 永远不会触发。
                if !receipts.is_empty() && b.candidates.iter().any(|c| c.after == "root") {
                    if let Some(last) = receipts.last() {
                        *b = rebind_root(b, &last.call_id);
                    }
                }
                let done: HashSet<String> = receipts.iter().map(|r| r.call_id.clone()).collect();
                let decision = evaluate_bank(b, &receipts, ledger.slow_tokens, &done);
                if let Some(cand) = decision.eligible.first().cloned() {
                    let net = decision
                        .rejected
                        .iter()
                        .find(|r| r.label == cand.label)
                        .map(|r| r.estimated_net_saving)
                        .unwrap_or(0);
                    ledger.record_gdr_hit(
                        &cand.label,
                        &format!(
                            "eligible: net_saving={net} threshold={}",
                            decision.threshold_tokens
                        ),
                    );
                    call_seq += 1;
                    let call_id = format!("call-{call_seq}_{}", cand.label);
                    let bypassed = format!("slow-turn-{turns}");
                    subs.register(
                        &call_id,
                        &cand,
                        &b.sha256,
                        &format!("decision-turn-{turns}"),
                        &bypassed,
                    )
                    .map_err(|e| e)?;
                    let cmd_preview = preview_from_args(&cand.arguments);
                    transcript.append_assistant(
                        format!("[CCS {}] 复用已授权决策：{}", cand.label, cmd_preview),
                        vec![ToolCall {
                            id: call_id.clone(),
                            name: cand.tool.clone(),
                            arguments: cand.arguments.clone(),
                        }],
                    );
                    let t0 = Instant::now();
                    let receipt = match execute_with_budget(
                        executor,
                        &call_id,
                        &cand.tool,
                        &cand.arguments,
                        opts,
                        started,
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => {
                            timed_out = true;
                            let r = timeout_receipt(&call_id, &cand.tool);
                            transcript.append_tool(&call_id, &cand.tool, format_receipt(&r));
                            let _ = transcript.save();
                            break;
                        }
                    };
                    if let Some(obs) = &opts.observer {
                        obs(
                            "tool_call",
                            serde_json::json!({
                                "turn": turns,
                                "name": cand.tool,
                                "preview": crate::runtime::preview_text(&cmd_preview, 120),
                                "returnCode": receipt.return_code,
                                "durationMs": t0.elapsed().as_millis() as u64,
                                "gdr": true
                            }),
                        );
                    }
                    let cert =
                        subs.observe_tool(&call_id, &cand.tool, &cand.arguments, &receipt)?;
                    // 按最近一次慢调用的 token 计节省（此前用累计值会重复放大节省量）
                    let saved = ledger.last_slow_tokens;
                    ledger.record_substitution(
                        &cand.label,
                        saved,
                        &format!("bypassed {bypassed}; cert={} call={call_id}", cert.schema),
                    );
                    if let Some(obs) = &opts.observer {
                        obs(
                            "fast_substitution",
                            serde_json::json!({
                                "turn": turns,
                                "label": cand.label,
                                "tool": cand.tool,
                                "savedTokens": saved,
                                "preview": preview_text(&cmd_preview, 100)
                            }),
                        );
                    }
                    let (tool_text, trimmed) =
                        format_receipt_limited_saved(&receipt, opts.tool_output_limit);
                    if trimmed > 0 {
                        ledger.record_context_trim(
                            &cand.tool,
                            trimmed,
                            &format!("fast-path call {call_id}"),
                        );
                    }
                    transcript.append_tool(&call_id, &cand.tool, tool_text);
                    tool_seq += 1;
                    maybe_inject_fingerprint_hint(
                        &mut transcript,
                        &cand.tool,
                        &receipt,
                        &mut hinted_fps,
                        tool_seq,
                        opts,
                    );
                    receipts.push(receipt);
                    transcript.turn = turns as u64;
                    transcript.total_tokens = ledger.actual_tokens;
                    transcript.cost_usd = ledger.cost_estimate(&opts.model).total_cost_usd;
                    transcript
                        .save()
                        .map_err(|e| format!("save transcript failed: {e}"))?;
                    continue;
                }
            }

            // ---------- 慢路径：调用模型 ----------
            let mut req_messages = transcript.messages.clone();
            if opts.engine_hints && bank.is_none() {
                if let Some(last) = req_messages.last_mut() {
                    if last.role == "tool" {
                        last.content.push_str(GDR_NUDGE);
                    }
                }
            }
            let turn_tools = current_turn_tools(&base_tools, opts);
            let req = ModelRequest {
                model: opts.model.clone(),
                system: system_prompt.clone(),
                messages: req_messages,
                tools: turn_tools.clone(),
            };
            if folded_saved_total > 0 {
                ledger.record_prompt_saving(
                    "smft_fold",
                    folded_saved_total,
                    &format!("SMFT 折叠历史工具输出：本轮提示词少发约 {folded_saved_total} tokens"),
                );
            }
            let t_model = Instant::now();
            let resp = match remaining_budget(opts, started) {
                Some(d) if d.is_zero() => {
                    timed_out = true;
                    break;
                }
                Some(d) => match tokio::time::timeout(d, provider.complete(req)).await {
                    Ok(r) => r?,
                    Err(_) => {
                        timed_out = true;
                        break;
                    }
                },
                None => provider.complete(req).await?,
            };
            if let Some(obs) = &opts.observer {
                obs(
                    "model_turn",
                    serde_json::json!({
                        "turn": turns,
                        "toolCalls": resp.tool_calls.len(),
                        "promptTokens": resp.usage.prompt_tokens,
                        "completionTokens": resp.usage.completion_tokens,
                        "durationMs": t_model.elapsed().as_millis() as u64,
                        "preview": preview_text(&strip_plan_block(&resp.content), 100)
                    }),
                );
            }
            subs.record_slow_call(&format!("slow-turn-{turns}"));
            ledger.record_slow_call(
                &format!("turn-{turns}"),
                resp.usage,
                &format!("slow model call via {}", provider.name()),
            );

            if let Some(draft) = parse_bank_from_content(&resp.content) {
                let adm = admit_bank(&draft);
                if adm.admitted {
                    bank = Some(draft);
                }
                if let Some(obs) = &opts.observer {
                    obs(
                        "engine_hint",
                        serde_json::json!({
                            "kind": "gdr_plan",
                            "turn": turns,
                            "admitted": adm.admitted,
                            "depth": adm.depth,
                            "bytes": adm.bytes,
                            "reason": adm.reason
                        }),
                    );
                }
                bank_admission = Some(adm);
            } else if resp.content.contains("CHISEL_PLAN") {
                if let Some(obs) = &opts.observer {
                    obs(
                        "engine_hint",
                        serde_json::json!({
                            "kind": "gdr_plan_invalid",
                            "turn": turns,
                            "preview": preview_text(&resp.content, 200)
                        }),
                    );
                }
            }
            let visible = strip_plan_block(&resp.content);
            if !visible.trim().is_empty() {
                last_assistant_text = visible.trim().to_string();
            }
            transcript.turn = turns as u64;
            transcript.total_tokens = ledger.actual_tokens;
            transcript.cost_usd = ledger.cost_estimate(&opts.model).total_cost_usd;

            if resp.tool_calls.is_empty() {
                // Stop 收工门禁：真实 LLM 任务在最终答复前强制三问自检（每轮最多一次）
                if opts.stop_gate && !stop_gate_used && turns < opts.max_turns {
                    stop_gate_used = true;
                    transcript.append_assistant(visible.clone(), vec![]);
                    transcript.append_user(
                        "【引擎·收工门禁】收工前请先完成三问自检并逐条简要回答：\n1. 五视角（信息收集 / 认证授权 / 注入 / 业务逻辑 / 配置与依赖）跑完了吗？\n2. 每个放弃点是否记录了 3 种尝试姿势？\n3. 还有哪些角度未测？\n若仍有未测角度、未记录放弃姿势或未验证的高价值方向，请继续调用工具补齐后再收工；确认完成后再给出最终答复（不调用工具）。"
                            .to_string(),
                    );
                    if let Some(obs) = &opts.observer {
                        obs(
                            "engine_hint",
                            serde_json::json!({
                                "kind": "stop_gate",
                                "turn": turns,
                                "preview": preview_text(&visible, 100)
                            }),
                        );
                    }
                    transcript
                        .save()
                        .map_err(|e| format!("save transcript failed: {e}"))?;
                    continue;
                }
                final_text = visible.trim().to_string();
                if let Some(obs) = &opts.observer {
                    obs(
                        "final",
                        serde_json::json!({
                            "turn": turns,
                            "preview": preview_text(&final_text, 140),
                            "promptTokens": resp.usage.prompt_tokens,
                            "completionTokens": resp.usage.completion_tokens
                        }),
                    );
                }
                transcript.append_assistant(visible, vec![]);
                let footer = transcript.footer_line(started.elapsed().as_millis() as u64);
                transcript.append_user(format!("[footer] {footer}"));
                transcript
                    .save()
                    .map_err(|e| format!("save transcript failed: {e}"))?;
                break;
            }

            transcript.append_assistant(visible, resp.tool_calls.clone());
            let mut writes_this_turn = 0u32;
            let mut repeat_hint: Option<String> = None;
            for (tc_idx, tc) in resp.tool_calls.iter().enumerate() {
                call_seq += 1;
                let call_id = if tc.id.trim().is_empty() {
                    format!("call-{call_seq}")
                } else {
                    tc.id.clone()
                };
                let t_tool = Instant::now();
                let receipt = match execute_with_budget(
                    executor,
                    &call_id,
                    &tc.name,
                    &tc.arguments,
                    opts,
                    started,
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => {
                        timed_out = true;
                        timeout_receipt(&call_id, &tc.name)
                    }
                };
                let preview = preview_from_args(&tc.arguments);
                if let Some(obs) = &opts.observer {
                    obs(
                        "tool_call",
                        serde_json::json!({
                            "turn": turns,
                            "name": tc.name,
                            "preview": preview_text(&preview, 120),
                            "returnCode": receipt.return_code,
                            "durationMs": t_tool.elapsed().as_millis() as u64
                        }),
                    );
                }
                ledger.record_tool(&tc.name, &format!("call {call_id}"));
                let (tool_text, trimmed) =
                    format_receipt_limited_saved(&receipt, opts.tool_output_limit);
                if trimmed > 0 {
                    ledger.record_context_trim(
                        &tc.name,
                        trimmed,
                        &format!("call {call_id} 超大回执截断"),
                    );
                }
                transcript.append_tool(&call_id, &tc.name, tool_text);
                tool_seq += 1;
                maybe_inject_fingerprint_hint(
                    &mut transcript,
                    &tc.name,
                    &receipt,
                    &mut hinted_fps,
                    tool_seq,
                    opts,
                );
                // 写回统计：只有成功落库的 fact/finding/证据/资产才算产出
                if receipt.return_code == 0 && is_writeback_tool(&tc.name) {
                    writes_this_turn += 1;
                }
                // 重复失败检测：同一工具 + 同一动作连续失败 ≥3 次 → 注入纠偏提示
                if receipt.return_code != 0 {
                    let key = tool_call_key(&tc.name, &tc.arguments);
                    let same = last_fail_key
                        .as_ref()
                        .map(|(t, k)| t == &tc.name && k == &key)
                        .unwrap_or(false);
                    if same {
                        fail_streak += 1;
                    } else {
                        last_fail_key = Some((tc.name.clone(), key));
                        fail_streak = 1;
                        fail_nudged_at = 0;
                    }
                    if fail_streak >= 3
                        && fail_streak >= fail_nudged_at + 3
                        && repeat_hint.is_none()
                    {
                        fail_nudged_at = fail_streak;
                        repeat_hint = Some(format!(
                            "【引擎·重复失败】同一动作（{}：{}）已连续失败 {} 次（最近退出码 {}）。停止重复同一命令/URL：换工具或换路径（如 session_login 登录后直接用 http_request 调业务接口；接口发现用 js_audit / api_contract），或把已有结论用 record_fact / report_finding / save_evidence 写回后收工。",
                            tc.name,
                            preview_text(&preview, 100),
                            fail_streak,
                            receipt.return_code
                        ));
                    }
                } else {
                    last_fail_key = None;
                    fail_streak = 0;
                    fail_nudged_at = 0;
                }
                receipts.push(receipt);
                if timed_out {
                    // 保证 OpenAI 消息序列完整：本回合未执行的 tool_calls 也补齐超时回执后再跳出。
                    for (j, rest) in resp.tool_calls.iter().enumerate().skip(tc_idx + 1) {
                        let rest_id = if rest.id.trim().is_empty() {
                            format!("call-timeout-{turns}-{j}")
                        } else {
                            rest.id.clone()
                        };
                        let r = timeout_receipt(&rest_id, &rest.name);
                        transcript.append_tool(&rest_id, &rest.name, format_receipt(&r));
                    }
                    break;
                }
            }
            if timed_out {
                let _ = transcript.save();
                break;
            }
            if let Some(h) = repeat_hint {
                transcript.append_user(h);
                if let Some(obs) = &opts.observer {
                    obs(
                        "engine_hint",
                        serde_json::json!({
                            "kind": "repeat_fail",
                            "turn": turns,
                            "streak": fail_streak,
                            "tool": last_fail_key.as_ref().map(|(t, _)| t.clone()).unwrap_or_default()
                        }),
                    );
                }
            }
            // 无增量自动收尾（idleStop）：连续多回合没有写回任何产出
            if opts.idle_stop {
                if writes_this_turn > 0 {
                    idle_rounds = 0;
                    idle_nudged = false;
                } else {
                    idle_rounds += 1;
                    if idle_rounds >= 3 && !idle_nudged {
                        idle_nudged = true;
                        transcript.append_user(
                            "【引擎·无增量提示】你已连续 3 回合没有写回任何 fact / finding / 资产 / 证据。立即用 record_fact 写回已确认结论（接口路径、账号、响应特征、失败原因），发现漏洞立即 report_finding（critical/high 需 L3：真实越权数据/命令回显并绑定流量）；若当前方向走不通，直接换策略或给出最终答复收工，禁止继续重复无效动作。"
                                .to_string(),
                        );
                        if let Some(obs) = &opts.observer {
                            obs(
                                "engine_hint",
                                serde_json::json!({
                                    "kind": "idle_nudge",
                                    "turn": turns,
                                    "idleRounds": idle_rounds
                                }),
                            );
                        }
                    }
                    // 起跑宽限期内只提示不强制收尾（对齐原版 idleStopMinElapsed=300s）：
                    // 开局几回合的登录/探测不写回是正常的，避免刚建立会话就被误杀。
                    if idle_rounds >= 5 && started.elapsed().as_secs() >= opts.idle_min_elapsed_secs
                    {
                        idle_stopped = true;
                        transcript.append_user(
                            "【引擎·强制收尾】连续 5 回合没有任何写回，本意图判定为无增量，立即收尾。"
                                .to_string(),
                        );
                        if let Some(obs) = &opts.observer {
                            obs(
                                "engine_hint",
                                serde_json::json!({
                                    "kind": "idle_stop",
                                    "turn": turns,
                                    "idleRounds": idle_rounds
                                }),
                            );
                        }
                        transcript
                            .save()
                            .map_err(|e| format!("save transcript failed: {e}"))?;
                        break;
                    }
                }
            }
            transcript
                .save()
                .map_err(|e| format!("save transcript failed: {e}"))?;
        }

        // 收尾回合（对齐原版 settlement）：步数耗尽/无增量收尾时若没有最终答复，
        // 再给模型一次总结机会（禁止工具调用），把已确认结论写进 final_text。
        let finished_normally = !final_text.is_empty();
        if final_text.is_empty() {
            if idle_stopped {
                final_text = last_assistant_text.clone();
            } else {
                transcript.append_user(
                    if timed_out {
                        format!(
                            "【引擎·运行超时】运行墙钟预算 {} 秒已耗尽，禁止再调用工具。请用一段最终答复总结已完成的动作与结论、未完成方向与原因。",
                            opts.max_duration_secs
                        )
                    } else {
                        "【引擎·步数收尾】本意图步数预算已耗尽，禁止再调用工具。请用一段最终答复总结：已确认的事实/接口/账号、已登记的 finding 与证据、未完成的方向与原因（供规划者换角度继续）。"
                            .to_string()
                    },
                );
                let req = ModelRequest {
                    model: opts.model.clone(),
                    system: system_prompt.clone(),
                    messages: transcript.messages.clone(),
                    tools: vec![],
                };
                let wrap_result = if timed_out {
                    // 超时时给一个短总结窗口，失败或超时再退回最后一段助手正文。
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(20),
                        provider.complete(req),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err("wrapup timeout".to_string()),
                    }
                } else {
                    provider.complete(req).await
                };
                if let Ok(resp) = wrap_result {
                    subs.record_slow_call(&format!("slow-turn-{turns}-wrapup"));
                    ledger.record_slow_call(
                        &format!("turn-{turns}-wrapup"),
                        resp.usage,
                        &format!("wrapup model call via {}", provider.name()),
                    );
                    let visible = strip_plan_block(&resp.content);
                    if !visible.trim().is_empty() {
                        final_text = visible.trim().to_string();
                    }
                    if let Some(obs) = &opts.observer {
                        obs(
                            "model_turn",
                            serde_json::json!({
                                "turn": turns + 1,
                                "toolCalls": 0,
                                "promptTokens": resp.usage.prompt_tokens,
                                "completionTokens": resp.usage.completion_tokens,
                                "preview": preview_text(&final_text, 100),
                                "wrapup": true
                            }),
                        );
                    }
                    transcript.append_assistant(visible, vec![]);
                    let _ = transcript.save();
                }
                if final_text.is_empty() {
                    final_text = if last_assistant_text.trim().is_empty() {
                        format!(
                            "运行达到{}（{} 回合），未产生文本总结。",
                            if timed_out {
                                "墙钟超时"
                            } else {
                                "步数上限"
                            },
                            turns
                        )
                    } else {
                        last_assistant_text.clone()
                    };
                }
            }
        }
        let status = if timed_out {
            "timeout"
        } else if idle_stopped {
            "idle_stop"
        } else if finished_normally {
            "completed"
        } else {
            "max_turns"
        }
        .to_string();
        Ok(RunReport {
            task_id: opts.task_id,
            status,
            turns,
            final_text,
            ledger,
            certificates: subs.certificates().to_vec(),
            graph,
            bank_admission,
            transcript_path: transcript.path.clone(),
            messages: transcript.messages.clone(),
            model: opts.model.clone(),
            started_at,
            finished_at: now_string(),
        })
    }
}

// ==================== 引擎注入：指纹触发联网搜洞 ====================

/// 常见框架/组件/中间件指纹（小写子串匹配）。工具输出出现这些信号时，
/// 引擎自动注入联网搜洞指令（最新披露 + 漏洞总量 + PoC 取用），避免漏掉 EOL 平台的新洞。
const FINGERPRINT_SIGNALS: &[(&str, &str)] = &[
    ("microsoft-iis", "Microsoft IIS"),
    ("iis/", "Microsoft IIS"),
    ("tomcat", "Apache Tomcat"),
    ("serv-u", "Serv-U FTP"),
    ("weblogic", "Oracle WebLogic"),
    ("jboss", "JBoss"),
    ("wildfly", "WildFly"),
    ("websphere", "IBM WebSphere"),
    ("tongweb", "TongWeb"),
    ("apache/", "Apache HTTPD"),
    ("apache httpd", "Apache HTTPD"),
    ("nginx/", "Nginx"),
    ("openresty", "OpenResty"),
    ("lighttpd", "Lighttpd"),
    ("jetty", "Jetty"),
    ("undertow", "Undertow"),
    ("php/", "PHP"),
    ("asp.net", "ASP.NET"),
    ("x-powered-by", "X-Powered-By"),
    ("thinkphp", "ThinkPHP"),
    ("spring boot", "Spring Boot"),
    ("springboot", "Spring Boot"),
    ("shiro", "Apache Shiro"),
    ("fastjson", "Fastjson"),
    ("log4j", "Log4j"),
    ("struts", "Struts2"),
    ("宝塔", "宝塔面板"),
    ("baota", "宝塔面板"),
    ("phpstudy", "phpStudy"),
    ("discuz", "Discuz!"),
    ("dedecms", "DedeCMS"),
    ("ecshop", "ECShop"),
    ("seacms", "SeaCMS"),
    ("wordpress", "WordPress"),
    ("drupal", "Drupal"),
    ("joomla", "Joomla"),
    ("jenkins", "Jenkins"),
    ("gitlab", "GitLab"),
    ("confluence", "Confluence"),
    ("jira", "Jira"),
    ("zabbix", "Zabbix"),
    ("grafana", "Grafana"),
    ("kibana", "Kibana"),
    ("elasticsearch", "Elasticsearch"),
    ("solr", "Apache Solr"),
    ("hadoop", "Hadoop"),
    ("couchdb", "CouchDB"),
    ("rabbitmq", "RabbitMQ"),
    ("redis", "Redis"),
    ("mysql", "MySQL"),
    ("mariadb", "MariaDB"),
    ("postgresql", "PostgreSQL"),
    ("mongodb", "MongoDB"),
    ("microsoft sql server", "MSSQL"),
    ("exchange", "Microsoft Exchange"),
    ("sharepoint", "SharePoint"),
    ("citrix", "Citrix"),
    ("fortinet", "Fortinet"),
    ("fortigate", "FortiGate"),
    ("hikvision", "Hikvision"),
    ("dahua", "Dahua"),
    ("ruijie", "Ruijie"),
    ("d-link", "D-Link"),
    ("tp-link", "TP-Link"),
    ("vmware", "VMware"),
    ("esxi", "VMware ESXi"),
    ("openssh", "OpenSSH"),
    ("vsftpd", "vsftpd"),
    ("proftpd", "ProFTPD"),
    ("pure-ftpd", "Pure-FTPd"),
    ("filezilla", "FileZilla"),
    ("bind9", "BIND"),
    ("dnsmasq", "dnsmasq"),
    ("docker", "Docker"),
    ("kubernetes", "Kubernetes"),
    ("minio", "MinIO"),
    ("nexus", "Nexus"),
    ("harbor", "Harbor"),
    ("sonarqube", "SonarQube"),
    ("nextcloud", "Nextcloud"),
    ("owncloud", "ownCloud"),
    ("roundcube", "Roundcube"),
    ("coremail", "Coremail"),
    ("seeyon", "致远 OA"),
    ("weaver", "泛微 OA"),
    ("landray", "蓝凌 OA"),
    ("kingdee", "金蝶"),
    ("yonyou", "用友"),
    ("traefik", "Traefik"),
    ("haproxy", "HAProxy"),
    ("caddy", "Caddy"),
    ("f5 big-ip", "F5 BIG-IP"),
    ("netscaler", "Citrix NetScaler"),
    ("sangfor", "深信服"),
    ("h3c", "H3C"),
];

/// 从工具输出中识别框架/组件指纹（最多返回 4 个，按匹配顺序去重）。
pub fn detect_fingerprints(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    let mut out: Vec<String> = Vec::new();
    for (pat, label) in FINGERPRINT_SIGNALS {
        if lower.contains(pat) && !out.iter().any(|x| x == label) {
            out.push((*label).to_string());
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}

/// 工具输出命中指纹且尚未提示过 → 注入「联网搜洞」指令（同指纹只提示一次，且至少间隔 4 次工具调用）。
fn maybe_inject_fingerprint_hint(
    transcript: &mut Transcript,
    tool: &str,
    receipt: &Receipt,
    seen: &mut HashSet<String>,
    tool_seq: usize,
    opts: &RunOptions,
) {
    if !opts.engine_hints {
        return;
    }
    // 仅对「目标侧」工具输出做指纹识别：技能文档/情报检索/写回/图谱/作业控制类输出
    // 常提到 Redis、MySQL、Shiro 等组件名，命中后会注入虚假的「联网搜洞」提示，干扰 worker。
    if matches!(
        tool,
        "web_search"
            | "search_vulns"
            | "get_poc"
            | "vision_analyze"
            | "load_skill"
            | "record_fact"
            | "report_finding"
            | "save_evidence"
            | "insert_assets"
            | "graph_overview"
            | "list_assets"
            | "traffic_search"
            | "diff_responses"
            | "job_status"
            | "job_output"
            | "oast_new"
            | "oast_poll"
            | "send_agent_message"
    ) {
        return;
    }
    let text = format!("{}\n{}", receipt.stdout, receipt.stderr);
    if text.len() < 12 {
        return;
    }
    let fps: Vec<String> = detect_fingerprints(&text)
        .into_iter()
        .filter(|f| !seen.contains(f))
        .collect();
    if fps.is_empty() {
        return;
    }
    // 同一 run 内同指纹只注入一次
    for f in &fps {
        seen.insert(f.clone());
    }
    let hint = format!(
        "【引擎注入·联网搜洞】工具输出出现框架/组件指纹：{}。EOL 平台 ≠ 无新洞：请立即调用 web_search（或 search_vulns / get_poc）检索上述组件及版本的最新披露、漏洞总量与 PoC 取用方式，再决定后续利用路径；不要仅凭历史经验下结论。",
        fps.join("、")
    );
    transcript.append_user(hint);
    if let Some(obs) = &opts.observer {
        obs(
            "engine_hint",
            serde_json::json!({
                "kind": "fingerprint_search",
                "turn": tool_seq,
                "fingerprints": fps,
                "tool": tool
            }),
        );
    }
}

fn preview_text(s: &str, max_chars: usize) -> String {
    let one: String = s
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect();
    if s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .count()
        > max_chars
    {
        format!("{one}…")
    } else {
        one
    }
}

/// SMFT 折叠标记：带此标记的工具消息不再重复折叠。
pub const SMFT_MARK: &str = "[SMFT T1 折叠]";

/// 把较早的工具输出折叠为 BabelTele 摘要（实体 100% 保留）+ 首尾截断。
fn fold_tool_content(raw: &str) -> String {
    let compiled = bt_compile(raw, Tier::L2);
    let total = compiled.chars().count();
    let head: String = compiled.chars().take(400).collect();
    let tail: String = compiled.chars().skip(total.saturating_sub(150)).collect();
    // 硬数据保真：摘要附上原文提取出的关键实体（URL/路径/标识符/数字），
    // 即使实体落在被截掉的中间部分也不会丢。
    let mut seen: Vec<String> = Vec::new();
    for e in ruoyi_babeltele::entity::extract_entities(raw, true) {
        let e: String = e.chars().take(80).collect();
        if !e.trim().is_empty() && !seen.contains(&e) {
            seen.push(e);
        }
        if seen.len() >= 24 {
            break;
        }
    }
    let anchors = if seen.is_empty() {
        String::new()
    } else {
        format!("\n关键实体: {}", seen.join(" "))
    };
    format!(
        "{head}{anchors}\n…{SMFT_MARK} 原始 {total} 字符已折叠，完整内容请重新调用工具或查 state.md / 事实库…\n{tail}"
    )
}

/// 保留最近 `keep_recent` 条工具输出原文，其余较早且足够长的工具输出折叠为摘要。
/// 返回本次新折叠在后续每回合提示词里省下的 token 数。
pub fn fold_old_tool_messages(transcript: &mut Transcript, keep_recent: usize) -> u64 {
    let candidates: Vec<usize> = transcript
        .messages
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            m.role == "tool" && !m.content.contains(SMFT_MARK) && m.content.chars().count() >= 300
        })
        .map(|(i, _)| i)
        .collect();
    if candidates.len() <= keep_recent {
        return 0;
    }
    let fold_n = candidates.len() - keep_recent;
    let mut saved = 0u64;
    for &idx in candidates.iter().take(fold_n) {
        let raw = transcript.messages[idx].content.clone();
        let raw_tokens = est_tokens(&raw) as u64;
        let digest = fold_tool_content(&raw);
        let dst_tokens = est_tokens(&digest) as u64;
        if dst_tokens >= raw_tokens {
            continue;
        }
        saved += raw_tokens - dst_tokens;
        transcript.messages[idx].content = digest;
    }
    saved
}

fn tool_spec_name(t: &serde_json::Value) -> &str {
    t.pointer("/function/name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

fn merge_unique_tools<I>(base: &mut Vec<serde_json::Value>, extra: I)
where
    I: IntoIterator<Item = serde_json::Value>,
{
    for t in extra {
        let name = tool_spec_name(&t);
        let already_present = base.iter().any(|b| tool_spec_name(b) == name);
        if !ruoyi_contract::should_append_dynamic_tool(name.is_empty(), already_present) {
            continue;
        }
        base.push(t);
    }
}

fn current_turn_tools(
    base_tools: &[serde_json::Value],
    opts: &RunOptions,
) -> Vec<serde_json::Value> {
    let mut out = base_tools.to_vec();
    if let Some(dyn_fn) = &opts.dynamic_tools {
        merge_unique_tools(&mut out, dyn_fn());
    }
    out
}

fn remaining_budget(opts: &RunOptions, started: Instant) -> Option<std::time::Duration> {
    if opts.max_duration_secs == 0 {
        return None;
    }
    Some(std::time::Duration::from_secs(opts.max_duration_secs).saturating_sub(started.elapsed()))
}

async fn execute_with_budget(
    executor: &dyn ToolExecutor,
    call_id: &str,
    tool: &str,
    args: &serde_json::Value,
    opts: &RunOptions,
    started: Instant,
) -> Result<Receipt, ()> {
    match remaining_budget(opts, started) {
        Some(d) if d.is_zero() => Err(()),
        Some(d) => tokio::time::timeout(d, executor.execute(call_id, tool, args))
            .await
            .map_err(|_| ()),
        None => Ok(executor.execute(call_id, tool, args).await),
    }
}

fn timeout_receipt(call_id: &str, tool: &str) -> Receipt {
    Receipt::new(
        call_id,
        tool,
        &serde_json::json!({}),
        124,
        "",
        "run_seconds 运行超时预算耗尽，已中止该工具执行",
        0,
    )
}

fn format_receipt(r: &Receipt) -> String {
    format!(
        "exit_code={}\nstdout:\n{}\nstderr:\n{}",
        r.return_code, r.stdout, r.stderr
    )
}

/// 写回型工具：成功调用才算本回合有产出（idleStop 判据）。
fn is_writeback_tool(name: &str) -> bool {
    matches!(
        name,
        "record_fact" | "report_finding" | "save_evidence" | "insert_assets"
    )
}

/// 单次工具回执截断：保留首尾、中间标注，避免超大输出挤爆上下文。
fn format_receipt_limited(r: &Receipt, limit: usize) -> String {
    let raw = format_receipt(r);
    if limit == 0 {
        return raw;
    }
    let total = raw.chars().count();
    if total <= limit {
        return raw;
    }
    let head_n = limit * 3 / 4;
    let tail_n = limit - head_n;
    let head: String = raw.chars().take(head_n).collect();
    let tail: String = raw.chars().skip(total - tail_n).collect();
    format!(
        "{head}\n…[工具输出已截断：原始 {total} 字符，仅保留首尾共 {limit} 字符；完整内容请用 grep/head/tail 或更精确的命令查看]…\n{tail}"
    )
}

/// 截断回执并返回 (文本, 节省 token 估算)：被截掉的部分本会进入下一回合上下文。
fn format_receipt_limited_saved(r: &Receipt, limit: usize) -> (String, u64) {
    let raw = format_receipt(r);
    if limit == 0 {
        return (raw, 0);
    }
    if raw.chars().count() <= limit {
        return (raw, 0);
    }
    let out = format_receipt_limited(r, limit);
    let saved = est_tokens(&raw).saturating_sub(est_tokens(&out)) as u64;
    (out, saved)
}

/// 重复失败判定的动作指纹：工具名 + 关键参数（命令/URL/URL 列表）摘要。
fn tool_call_key(tool: &str, args: &serde_json::Value) -> String {
    let raw = args
        .get("command")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            args.get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .or_else(|| args.get("urls").map(|v| v.to_string()))
        .unwrap_or_else(|| args.to_string());
    format!("{tool}::{}", preview_text(&raw, 160))
}

/// 工具调用参数摘要（日志预览）：覆盖常见参数名，避免 http_probe 等参数不在
/// command/url/target 时预览为空。
fn preview_from_args(args: &serde_json::Value) -> String {
    for key in [
        "command", "url", "target", "base_url", "urls", "query", "name", "path", "title", "domain",
        "image",
    ] {
        if let Some(v) = args.get(key) {
            if let Some(s) = v.as_str() {
                if !s.trim().is_empty() {
                    return s.to_string();
                }
            }
            if let Some(a) = v.as_array() {
                let joined = a
                    .iter()
                    .filter_map(|x| x.as_str())
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(", ");
                if !joined.is_empty() {
                    return joined;
                }
            }
        }
    }
    String::new()
}

/// 从模型回复中解析 `<CHISEL_PLAN>...</CHISEL_PLAN>` 决策库（HarnessMM 风格）。
pub fn parse_bank_from_content(content: &str) -> Option<DecisionBank> {
    let start = content.find("<CHISEL_PLAN>")? + "<CHISEL_PLAN>".len();
    let end_rel = content[start..].find("</CHISEL_PLAN>")?;
    let raw = content[start..start + end_rel].trim();
    // 容忍模型把 JSON 包在 ```json ... ``` 代码块里
    let raw = raw.strip_prefix("```json").unwrap_or(raw);
    let raw = raw.strip_prefix("```").unwrap_or(raw);
    let raw = raw.strip_suffix("```").unwrap_or(raw).trim();
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    // 简化格式：模型只需按顺序给出 3 个工具调用（最自然的写法），
    // 自动补 A/B/C 标签、链式 after 与默认守卫 return_code=0。
    if let Some(arr) = v.as_array() {
        if arr.len() < crate::gdr::GDR_DEPTH_MIN {
            return None;
        }
        let labels = ["A", "B", "C", "D", "E", "F", "G", "H"];
        let mut candidates: Vec<Candidate> = Vec::new();
        for (i, item) in arr.iter().take(labels.len()).enumerate() {
            let tool = item.get("tool")?.as_str()?.trim().to_string();
            if tool.is_empty() {
                return None;
            }
            let arguments = item
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let guard = item
                .get("guard")
                .cloned()
                .and_then(|g| serde_json::from_value::<Guard>(g).ok())
                .unwrap_or(Guard {
                    return_code: Some(0),
                    ..Default::default()
                });
            let after = if i == 0 {
                "root".to_string()
            } else {
                labels[i - 1].to_string()
            };
            candidates.push(Candidate {
                label: labels[i].to_string(),
                after,
                guard,
                tool,
                arguments,
                dependency_ids: vec![],
                expected_local_cost_tokens: 0,
                bypassable: true,
            });
        }
        return Some(DecisionBank::new("root", candidates));
    }
    let root_id = v
        .get("root_id")
        .and_then(|x| x.as_str())
        .unwrap_or("root")
        .to_string();
    let candidates: Vec<Candidate> = serde_json::from_value(v.get("candidates")?.clone()).ok()?;
    Some(DecisionBank::new(&root_id, candidates))
}

/// 去掉决策库声明块，只保留给上下文/用户看的正文。
pub fn strip_plan_block(content: &str) -> String {
    if let (Some(s), Some(e)) = (
        content.find("<CHISEL_PLAN>"),
        content.find("</CHISEL_PLAN>"),
    ) {
        let end = e + "</CHISEL_PLAN>".len();
        if s < end {
            let mut out = String::new();
            out.push_str(&content[..s]);
            out.push_str(&content[end..]);
            return out.trim().to_string();
        }
    }
    content.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::MockBashExecutor;
    use crate::meter::Usage;
    use crate::provider::{MockProvider, ModelProvider, ModelResponse, ToolCall};
    use async_trait::async_trait;
    use serde_json::Value;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[test]
    fn fingerprint_hint_ignores_skill_and_writeback_tools() {
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let path = dir.join("transcript.json");
        let mut tr = Transcript::create(&path, "/tmp", "fp test", "L2").unwrap();
        let opts = RunOptions::new(1, "fp test", &dir);
        let receipt = Receipt::new(
            "c1",
            "load_skill",
            &serde_json::json!({}),
            0,
            "redis mysql shiro log4j",
            "",
            1,
        );
        let mut seen = HashSet::new();
        // 技能/写回类工具输出里的组件名不应触发「联网搜洞」提示
        maybe_inject_fingerprint_hint(&mut tr, "load_skill", &receipt, &mut seen, 1, &opts);
        assert!(seen.is_empty());
        // 目标侧工具（bash）输出命中指纹时才注入
        maybe_inject_fingerprint_hint(&mut tr, "bash", &receipt, &mut seen, 2, &opts);
        assert!(seen.contains("Redis"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn harness_demo_runs_gdr_ccs_and_saves_tokens() {
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let opts = RunOptions::new(
            42,
            "对授权目标 http://127.0.0.1:8080 进行越权测试并登记证据",
            &dir,
        );
        let provider = MockProvider::default_pentest_script();
        let executor = MockBashExecutor::new();
        let report = HarnessRuntime::run(&provider, &executor, &opts)
            .await
            .expect("run ok");
        assert_eq!(report.status, "completed");
        assert!(!report.final_text.is_empty());
        assert_eq!(report.ledger.slow_model_calls, 2, "root + final slow calls");
        assert_eq!(report.ledger.fast_substitutions, 3, "A/B/C substituted");
        assert_eq!(report.certificates.len(), 3);
        assert!(
            report
                .certificates
                .iter()
                .all(|c| c.valid_substitution && c.schema == "certified-native-substitution/v1")
        );
        assert!(report.ledger.saved_tokens > 0);
        assert!(
            report.ledger.saving_ratio() > 0.5,
            "ratio={}",
            report.ledger.saving_ratio()
        );
        let adm = report.bank_admission.as_ref().expect("admission recorded");
        assert!(adm.admitted, "{}", adm.reason);
        assert_eq!(adm.depth, 3);
        // 证书链：A 绕过 slow-turn-2，B 绕过 slow-turn-3，C 绕过 slow-turn-4
        let ids: Vec<String> = report
            .certificates
            .iter()
            .map(|c| c.bypassed_slow_callback_id.clone())
            .collect();
        assert_eq!(ids, vec!["slow-turn-2", "slow-turn-3", "slow-turn-4"]);
        // transcript 存在且包含 footer
        let saved = std::fs::read_to_string(&report.transcript_path).unwrap();
        assert!(saved.contains("turn "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn idle_stop_and_max_turns_wrapup_statuses() {
        use crate::provider::{MockProvider, MockStep, ToolCall};
        let tool_step = |i: usize| MockStep::Tool {
            content: format!("step {i}"),
            calls: vec![ToolCall {
                id: format!("c{i}"),
                name: "bash".into(),
                arguments: serde_json::json!({"command": "echo hi"}),
            }],
            prompt_tokens: 10,
            completion_tokens: 5,
        };

        // 连续 5 回合无写回 → idle_stop（且提示过无增量；测试关闭起跑宽限期）
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let opts = RunOptions::new(7, "idle stop test", &dir)
            .with_max_turns(10)
            .with_idle_stop(true)
            .with_idle_min_elapsed_secs(0);
        let provider = MockProvider::new((0..5).map(tool_step).collect());
        let executor = MockBashExecutor::new();
        let rep = HarnessRuntime::run(&provider, &executor, &opts)
            .await
            .expect("run ok");
        assert_eq!(rep.status, "idle_stop");
        assert_eq!(rep.turns, 5);
        assert!(
            rep.messages
                .iter()
                .any(|m| m.content.contains("无增量提示")),
            "missing idle nudge"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // 起跑宽限期内（默认 300s）即使连续无写回也不强制收尾
        let dir3 =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let opts3 = RunOptions::new(9, "idle grace test", &dir3)
            .with_max_turns(10)
            .with_idle_stop(true);
        let provider3 = MockProvider::new((0..5).map(tool_step).collect());
        let rep3 = HarnessRuntime::run(&provider3, &executor, &opts3)
            .await
            .expect("run ok");
        assert_ne!(
            rep3.status, "idle_stop",
            "grace period should prevent early idle stop"
        );
        let _ = std::fs::remove_dir_all(&dir3);

        // 步数耗尽 → 收尾回合调用模型总结，但状态仍是 max_turns（不是 completed）
        let dir2 =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let opts2 = RunOptions::new(8, "wrapup test", &dir2).with_max_turns(2);
        let provider2 = MockProvider::new(vec![tool_step(0), tool_step(1)]);
        let rep2 = HarnessRuntime::run(&provider2, &executor, &opts2)
            .await
            .expect("run ok");
        assert_eq!(rep2.status, "max_turns");
        assert_eq!(rep2.turns, 2);
        assert!(!rep2.final_text.is_empty());
        assert!(rep2.messages.iter().any(|m| m.content.contains("步数收尾")));
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// 真实模型场景：计划在后续回合才给出、root 指向「最新工具结果」、JSON 包在代码块里。
    /// 修复前 root 固定指向 receipts[0] 导致守卫判否，GDR/CCS 永不命中、节省恒为 0。
    #[tokio::test]
    async fn plan_emitted_later_rebinds_root_to_latest_receipt() {
        use crate::provider::{MockProvider, MockStep, ToolCall};
        let bash = |cmd: &str| {
            vec![ToolCall {
                id: String::new(),
                name: "bash".into(),
                arguments: serde_json::json!({ "command": cmd }),
            }]
        };
        let plan = r#"```json
{"root_id":"root","candidates":[
{"label":"A","after":"root","guard":{"return_code":0,"stdout_contains":"step2 done"},"tool":"bash","arguments":{"command":"echo A-executed"}},
{"label":"B","after":"A","guard":{"return_code":0,"stdout_contains":"A-executed"},"tool":"bash","arguments":{"command":"echo B-executed"}},
{"label":"C","after":"B","guard":{"return_code":0,"stdout_contains":"B-executed"},"tool":"bash","arguments":{"command":"echo C-executed"}}
]}
```"#;
        let steps = vec![
            MockStep::Tool {
                content: "先做登录".into(),
                calls: bash("echo login ok"),
                prompt_tokens: 1000,
                completion_tokens: 100,
            },
            MockStep::Tool {
                content: format!("接着验证并预判后续动作\n<CHISEL_PLAN>{plan}</CHISEL_PLAN>"),
                calls: bash("echo step2 done"),
                prompt_tokens: 5000,
                completion_tokens: 500,
            },
            MockStep::Final {
                content: "已完成".into(),
                prompt_tokens: 800,
                completion_tokens: 100,
            },
        ];
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let opts = RunOptions::new(43, "真实计划回合测试", &dir).with_max_turns(12);
        let provider = MockProvider::new(steps);
        let executor = MockBashExecutor::new();
        let report = HarnessRuntime::run(&provider, &executor, &opts)
            .await
            .expect("run ok");
        assert_eq!(report.status, "completed");
        assert_eq!(
            report.ledger.fast_substitutions, 3,
            "A/B/C should run on fast path"
        );
        assert_eq!(report.certificates.len(), 3);
        // 每次替换按最近一次慢调用（5500 tokens）计节省，不再用累计值放大
        assert_eq!(report.ledger.saved_tokens, 5500 * 3);
        assert!(report.bank_admission.as_ref().expect("admission").admitted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_simplified_plan_array_form() {
        let content = r#"先登录再验证
<CHISEL_PLAN>[
{"tool":"http_request","arguments":{"url":"http://t/api/user/profile","method":"GET"}},
{"tool":"record_fact","arguments":{"title":"越权读取"}},
{"tool":"report_finding","arguments":{"title":"IDOR","severity":"high"}}
]</CHISEL_PLAN>"#;
        let bank = parse_bank_from_content(content).expect("simplified plan parsed");
        assert_eq!(bank.candidates.len(), 3);
        assert_eq!(bank.candidates[0].label, "A");
        assert_eq!(bank.candidates[0].after, "root");
        assert_eq!(bank.candidates[1].after, "A");
        assert_eq!(bank.candidates[2].after, "B");
        assert_eq!(bank.candidates[0].guard.return_code, Some(0));
        let adm = admit_bank(&bank);
        assert!(adm.admitted, "{}", adm.reason);
        assert_eq!(adm.depth, 3);
        // 少于 3 个候选不构成决策库
        assert!(
            parse_bank_from_content(
                "<CHISEL_PLAN>[{\"tool\":\"bash\",\"arguments\":{}}]</CHISEL_PLAN>"
            )
            .is_none()
        );
        // strip_plan_block 去掉计划块
        assert!(!strip_plan_block(content).contains("CHISEL_PLAN"));
    }

    #[test]
    fn smft_folds_old_tool_outputs_and_preserves_entities() {
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let path = dir.join("t.json");
        let mut tr = Transcript::create(&path, "/tmp", "fold test", "L2").unwrap();
        for i in 0..12 {
            let body = format!(
                "exit_code=0\nstdout://n{} http://10.0.0.{i}:8080/api/orders/{i} 返回订单数据：{}",
                "这是一个较长的中文工具输出用于测试折叠效果。".repeat(20),
                i
            );
            tr.messages
                .push(TranscriptMessage::tool(&format!("c{i}"), "bash", body));
        }
        let saved = fold_old_tool_messages(&mut tr, 8);
        assert!(saved > 0, "folding should save tokens");
        let folded = tr
            .messages
            .iter()
            .filter(|m| m.content.contains(SMFT_MARK))
            .count();
        assert_eq!(folded, 4, "only oldest 4 of 12 tool outputs folded");
        // 实体（URL/订单号）在折叠摘要里保留（messages[0] 是初始 user 说明，工具消息从 1 开始）
        assert!(
            tr.messages[1]
                .content
                .contains("http://10.0.0.0:8080/api/orders/0")
        );
        // 幂等：再次折叠不会重复处理
        assert_eq!(fold_old_tool_messages(&mut tr, 8), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn long_run_folds_context_and_reports_prompt_savings() {
        use crate::provider::{MockProvider, MockStep, ToolCall};
        let long_text = "接口返回数据片段用于验证上下文折叠与节省统计。".repeat(20);
        let mut steps: Vec<MockStep> = Vec::new();
        for i in 0..12 {
            steps.push(MockStep::Tool {
                content: String::new(),
                calls: vec![ToolCall {
                    id: String::new(),
                    name: "bash".into(),
                    arguments: serde_json::json!({ "command": format!("echo out-{i} {long_text}") }),
                }],
                prompt_tokens: 5000,
                completion_tokens: 200,
            });
        }
        steps.push(MockStep::Final {
            content: "完成".into(),
            prompt_tokens: 5000,
            completion_tokens: 100,
        });
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let opts = RunOptions::new(44, "上下文折叠测试", &dir).with_max_turns(20);
        let provider = MockProvider::new(steps);
        let executor = MockBashExecutor::new();
        let report = HarnessRuntime::run(&provider, &executor, &opts)
            .await
            .expect("run ok");
        assert_eq!(report.status, "completed");
        assert!(
            report.ledger.prompt_saved_tokens > 0,
            "folding should report prompt savings"
        );
        assert!(report.ledger.saved_tokens >= report.ledger.prompt_saved_tokens);
        assert!(report.ledger.saving_ratio() > 0.0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct SlowThenFastProvider {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl ModelProvider for SlowThenFastProvider {
        async fn complete(&self, _req: ModelRequest) -> Result<ModelResponse, String> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Ok(ModelResponse {
                content: "超时收尾摘要".into(),
                tool_calls: vec![],
                usage: Usage::new(10, 5),
                finish_reason: "stop".into(),
            })
        }
        fn name(&self) -> &str {
            "slow-then-fast"
        }
    }

    struct OkExecutor;

    #[async_trait]
    impl ToolExecutor for OkExecutor {
        async fn execute(&self, call_id: &str, tool: &str, args: &Value) -> Receipt {
            Receipt::new(call_id, tool, args, 0, "ok", "", 1)
        }
    }

    #[tokio::test]
    async fn timeout_budget_sets_timeout_status_and_fallback_text() {
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let opts = RunOptions::new(45, "超时预算测试", &dir)
            .with_max_turns(4)
            .with_max_duration_secs(1);
        let provider = SlowThenFastProvider {
            calls: AtomicUsize::new(0),
        };
        let started = Instant::now();
        let report = HarnessRuntime::run(&provider, &OkExecutor, &opts)
            .await
            .expect("run ok");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout budget should cut slow model call, elapsed={:?}",
            started.elapsed()
        );
        assert_eq!(report.status, "timeout");
        assert!(
            report.final_text.contains("超时收尾摘要"),
            "final_text={}",
            report.final_text
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct CaptureProvider {
        seen: Mutex<Vec<Vec<String>>>,
    }

    #[async_trait]
    impl ModelProvider for CaptureProvider {
        async fn complete(&self, req: ModelRequest) -> Result<ModelResponse, String> {
            let names: Vec<String> = req
                .tools
                .iter()
                .filter_map(|t| {
                    t.pointer("/function/name")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
            let turn = {
                let mut g = self.seen.lock().unwrap_or_else(|e| e.into_inner());
                g.push(names);
                g.len()
            };
            if turn == 1 {
                Ok(ModelResponse {
                    content: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "call-1".into(),
                        name: "dyn_tool".into(),
                        arguments: serde_json::json!({}),
                    }],
                    usage: Usage::new(10, 5),
                    finish_reason: "tool_calls".into(),
                })
            } else {
                Ok(ModelResponse {
                    content: "完成".into(),
                    tool_calls: vec![],
                    usage: Usage::new(10, 5),
                    finish_reason: "stop".into(),
                })
            }
        }
        fn name(&self) -> &str {
            "capture"
        }
    }

    #[tokio::test]
    async fn bash_disabled_and_dynamic_tools_merge_per_turn() {
        let dir =
            std::env::temp_dir().join(format!("ruoyi-harness-{}", uuid::Uuid::new_v4().simple()));
        let base_spec = serde_json::json!({
            "type": "function",
            "function": {"name": "base_tool", "description": "base", "parameters": {"type": "object", "properties": {}}}
        });
        let dyn_spec = serde_json::json!({
            "type": "function",
            "function": {"name": "dyn_tool", "description": "dynamic", "parameters": {"type": "object", "properties": {}}}
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let opts = RunOptions::new(46, "动态工具测试", &dir)
            .with_max_turns(4)
            .with_bash_enabled(false)
            .with_extra_tools(vec![base_spec], "")
            .with_dynamic_tools(Arc::new(move || {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                vec![dyn_spec.clone()]
            }));
        let provider = CaptureProvider {
            seen: Mutex::new(Vec::new()),
        };
        let report = HarnessRuntime::run(&provider, &OkExecutor, &opts)
            .await
            .expect("run ok");
        assert_eq!(report.status, "completed");
        let seen = provider.seen.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            seen.len() >= 2,
            "expected at least two model turns: {seen:?}"
        );
        for turn in seen.iter() {
            assert!(turn.contains(&"base_tool".to_string()), "turn={turn:?}");
            assert!(turn.contains(&"dyn_tool".to_string()), "turn={turn:?}");
            assert!(
                !turn.contains(&"bash".to_string()),
                "bash must be omitted when bash_enabled=false: {turn:?}"
            );
        }
        assert!(
            calls.load(Ordering::SeqCst) >= seen.len(),
            "dynamic provider should be evaluated every turn"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
