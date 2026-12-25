// Harness 图谱 / BabelTele 通信视图 — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
// 注：views.agents 已迁移至 agent-workbench.js（卡片网格 + 多 Tab 抽屉，对齐原版），此处不再提供。
export function registerAgentsViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;

views.harness = async (el) => {
  const [g, st, runs] = await Promise.all([api("/business/harness/graph"), api("/business/harness/stats"), api("/business/harness/runs?limit=10")]);
  const d = g.data;
  const graph = d.graph || {};
  const summary = d.summary || {};
  const nodes = graph.nodes || [];
  const h = (st.data && st.data.harness) || {};
  const rows = runs.rows || [];
  el.innerHTML =
    '<div class="stat-grid">' +
    '<div class="stat"><div class="stat-label">EDG 节点 / 边</div><div class="stat-num">' + (summary.nodeCount ?? 0) + " <small>/ " + (summary.edgeCount ?? 0) + '</small></div><div class="stat-sub">可绕过节点：' + esc((summary.bypassableNodes || []).join("、")) + "</div></div>" +
    '<div class="stat"><div class="stat-label">慢路径估算 Token</div><div class="stat-num">' + (summary.slow_path_estimated_tokens ?? summary.slowPathEstimatedTokens ?? 0) + '</div><div class="stat-sub">模型调用 + 报告撰写</div></div>' +
    '<div class="stat"><div class="stat-label">累计 GDR/CCS 替换</div><div class="stat-num">' + (h.fastSubs ?? 0) + '</div><div class="stat-sub">慢调用 ' + (h.slowCalls ?? 0) + " 次</div></div>" +
    '<div class="stat"><div class="stat-label">累计节省 Token</div><div class="stat-num">' + (h.savedTokens ?? 0) + '</div><div class="stat-sub">节省率 ' + (((h.savingRatio ?? 0) * 100).toFixed(1)) + "%</div></div>" +
    "</div>" +
    '<div class="card"><div class="card-head"><b>EDG 执行决策图（ruoyi-pentest-harness）</b></div><div class="card-body">' +
    dataTable(["节点 ID", "标签", "类型", "操作", "可绕过", "估算 Token"], nodes, (n) =>
      '<tr><td class="mono">' + esc(n.id) + "</td><td><b>" + esc(n.label) + "</b></td><td>" + badge(n.kind, "tier") + "</td><td>" + esc(n.operation) + "</td><td>" + (n.bypassable ? "是" : "") + "</td><td>" + (n.expected_local_cost_tokens || 0) + "</td></tr>",
    ) +
    "</div></div>" +
    '<div class="split"><div class="card"><div class="card-head"><b>FreeHand 极简运行时说明（' + ((d.freehand?.runtimePrompt || "").split(/\s+/).length) + ' 词）</b></div><div class="card-body"><div class="meta-row">' + badge("工具 " + (d.freehand?.toolNames || []).join(","), "tier") + "</div>" +
    '<pre class="code">' + esc(d.freehand?.runtimePrompt || "") + "</pre></div></div>" +
    '<div class="card"><div class="card-head"><b>GDR / CCS / BabelTele 策略</b></div><div class="card-body"><pre class="code">' + esc(JSON.stringify({ gdr: d.harnessmm?.gdr, ccs: d.harnessmm?.ccs, babeltele: d.babeltele }, null, 2)) + "</pre></div></div></div>" +
    '<div class="card"><div class="card-head"><b>运行记录</b></div><div class="card-body">' +
    dataTable(["Run", "任务", "状态", "回合", "慢调用", "替换次数", "节省 Token", "节省率", "模型", "时间", "操作"], rows, (r) =>
      "<tr><td>" + r.runId + "</td><td>" + r.taskId + "</td><td>" + statusBadge(r.status) + "</td><td>" + r.turns + "</td><td>" + r.slowModelCalls + "</td><td>" + r.fastSubstitutions + "</td><td>" + r.savedTokens + "</td><td>" + ((r.savingRatio || 0) * 100).toFixed(1) + '%</td><td class="mono">' + esc(r.model) + '</td><td class="mono">' + esc(r.createTime) + '</td><td class="ops"><button class="btn btn-sm" data-run="' + r.runId + '">证书/账本</button></td></tr>',
    ) +
    "</div></div>";
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn || !btn.dataset.run) return;
    try {
      const r = await api("/business/harness/run/" + btn.dataset.run);
      const rep = r.data.reportJson || {};
      openModal(
        "Harness Run #" + btn.dataset.run + " · 证书与账本",
        '<pre class="code">' + esc(JSON.stringify({ ledger: rep.ledger, bank_admission: rep.bank_admission, certificates: (rep.certificates || []).map((c) => ({ candidate: c.candidate_id, bypassed: c.bypassed_slow_callback_id, call: c.call_id, schema: c.schema, native_action_hash: c.native_action_hash, valid: c.valid_substitution })), final_text: rep.final_text }, null, 2)) + "</pre>",
        true,
      );
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.babel = async (el) => {
  const [st, msgs] = await Promise.all([api("/business/babel/stats"), api("/business/babel/messages?limit=30")]);
  const s = st.data || {};
  const bus = s.bus || {};
  const persisted = s.persisted || {};
  const rows = msgs.rows || [];
  const sentTotal = Math.max(bus.sent ?? 0, persisted.total ?? 0);
  const srcTokens = Math.max(bus.agentSourceTokens ?? 0, persisted.agentSourceTokens ?? 0);
  const encTokens = Math.max(bus.agentEncodedTokens ?? 0, persisted.agentEncodedTokens ?? 0);
  const saveRatio = srcTokens > 0 ? Math.max(0, 1 - encTokens / srcTokens) : (bus.tokenSavingRatio ?? 0);
  el.innerHTML =
    '<div class="stat-grid">' +
    '<div class="stat"><div class="stat-label">协议</div><div class="stat-num" style="font-size:20px">' + esc(s.contentEncoding || "babeltele/1.0") + '</div><div class="stat-sub">默认档位 ' + esc(s.defaultTier || "BT-L2") + "</div></div>" +
    '<div class="stat"><div class="stat-label">已发送消息</div><div class="stat-num">' + sentTotal + '</div><div class="stat-sub">本次进程 ' + (bus.sent ?? 0) + " · 拒收 " + (bus.rejected ?? 0) + " 条</div></div>" +
    '<div class="stat"><div class="stat-label">Agent 通道压缩节省率</div><div class="stat-num">' + ((saveRatio || 0) * 100).toFixed(1) + '%</div><div class="stat-sub">' + srcTokens + " → " + encTokens + " tokens</div></div>" +
    '<div class="stat"><div class="stat-label">持久化消息</div><div class="stat-num">' + (persisted.total ?? 0) + '</div><div class="stat-sub">Agent ' + (persisted.agentMessages ?? 0) + " · 报告 " + (persisted.reportMessages ?? 0) + " · 详情 " + (persisted.findingMessages ?? 0) + "</div></div>" +
    "</div>" +
    '<div class="split"><div class="card"><div class="card-head"><b>编译（自然语言 → BabelTele）</b></div><div class="card-body form-col">' +
    '<textarea id="b-text" rows="4">请对 http://10.0.0.1:8080/api/users?userId=7 进行未授权访问测试，目标是读取其他用户的密码，并且不要修改任何业务数据。</textarea>' +
    '<div class="toolbar"><select id="b-tier"><option>BT-L0</option><option>BT-L1</option><option selected>BT-L2</option><option>BT-L3</option></select><button class="btn btn-primary" id="b-compile">编译并审计</button><button class="btn" id="b-decode">回译</button></div>' +
    '<div id="b-result"></div></div></div>' +
    '<div class="card"><div class="card-head"><b>封缄消息（按通道强制策略）</b><span class="hint">经 Agent 总线封缄 + 三层审计 + 落库，统计与最近消息实时更新</span></div><div class="card-body form-col">' +
    '<div class="form-grid"><input id="s-from" value="planner" placeholder="from" /><input id="s-to" value="worker" placeholder="to" /></div>' +
    '<select id="s-channel"><option value="agent">agent — 强制 BabelTele 压缩（纯自然语言散文拒收）</option><option value="report">report — 报告撰写（中文自然语言豁免）</option><option value="finding_detail">finding_detail — 漏洞详情（中文自然语言豁免）</option></select>' +
    '<textarea id="s-content" rows="4">请对 http://127.0.0.1:8080/api/orders?orderId=1001 进行越权读取测试，目标是读取其他用户的订单数据，并且不要修改订单。</textarea>' +
    '<div class="toolbar"><button class="btn btn-primary" id="s-seal">封缄并审计</button></div><div id="s-result"></div></div></div></div>' +
    '<div class="card"><div class="card-head"><b>最近消息（持久化于 PostgreSQL）</b><button class="btn btn-sm" id="b-refresh">刷新</button></div><div class="card-body">' +
    dataTable(["ID", "任务", "发送方 → 接收方", "通道", "档位", "内容（解码/原文）", "时间"], rows, (m) =>
      "<tr><td>" + m.messageId + "</td><td>" + m.taskId + '</td><td class="mono">' + esc(m.sender) + " → " + esc(m.receiver) + "</td><td>" + esc(CHANNEL_LABEL[m.channel] || m.channel) + "</td><td>" + badge(m.tier, "tier") + '</td><td class="mono" style="max-width:420px;white-space:pre-wrap">' + esc(String(m.content || "").slice(0, 180)) + '</td><td class="mono">' + esc(m.createTime) + "</td></tr>",
    ) +
    "</div></div>";
  $("#b-compile").onclick = async () => {
    try {
      const r = await api("/business/babel/compile", { method: "POST", body: { text: $("#b-text").value, tier: $("#b-tier").value } });
      const x = r.data;
      const f = x.fidelity || {};
      const a = x.audit || {};
      $("#b-result").innerHTML =
        '<div class="meta-row">' + badge("档位 " + x.tier, "tier") + badge("编码 " + x.contentEncoding, "tier") + badge("保真 " + (f.passed ? "通过" : "失败"), f.passed ? "st-completed" : "st-failed") + badge("审计 " + (a.passed ? "通过" : "失败"), a.passed ? "st-completed" : "st-failed") + "</div>" +
        '<pre class="code">' + esc(x.text) + "</pre>" +
        '<pre class="code" style="margin-top:8px">' + esc(JSON.stringify({ entityRetention: f.entityRetention, compression: f.compression, tokensSrc: f.tokensSrc, tokensDst: f.tokensDst, anchors: x.anchors, audit: { tier1: a.tier1Anchor?.passed, tier2: a.tier2Structural?.passed, tier3: a.tier3Guardrail?.passed } }, null, 2)) + "</pre>";
    } catch (e) {
      $("#b-result").innerHTML = '<div class="card error-card"><div class="card-body">' + esc(e.message) + "</div></div>";
    }
  };
  $("#b-decode").onclick = async () => {
    try {
      const r = await api("/business/babel/decode", { method: "POST", body: { text: $("#b-text").value } });
      $("#b-result").innerHTML = '<pre class="code">' + esc(r.data.text) + "</pre>";
    } catch (e) {
      toast(e.message, "err");
    }
  };
  const bRefresh = $("#b-refresh");
  if (bRefresh) bRefresh.onclick = () => views.babel(el);
  $("#s-seal").onclick = async () => {
    try {
      const r = await api("/business/babel/seal", { method: "POST", body: { from: $("#s-from").value, to: $("#s-to").value, channel: $("#s-channel").value, content: $("#s-content").value } });
      const x = r.data;
      $("#s-result").innerHTML =
        '<div class="meta-row">' + badge("消息 #" + (x.messageId ?? "-"), "tier") + badge("通道 " + x.channel, "tier") + badge("档位 " + x.tier, "tier") + badge(x.naturalLanguage ? "中文自然语言豁免" : "BabelTele 压缩", "tier") + badge("审计 " + (x.audit?.passed ? "通过" : "失败"), x.audit?.passed ? "st-completed" : "st-failed") + "</div>" +
        '<pre class="code">' + esc(JSON.stringify({ decoded: x.decoded, metadata: x.envelope?.params?.message?.metadata, audit: { tier1: x.audit?.tier1Anchor?.passed, tier2: x.audit?.tier2Structural?.passed, tier3: x.audit?.tier3Guardrail?.passed } }, null, 2)) + "</pre>" +
        '<div class="hint">已封缄并落库到 biz_babel_message（统计与最近消息列表已更新）。</div>';
      toast("已封缄并落库 #" + (x.messageId ?? ""));
    } catch (e) {
      $("#s-result").innerHTML = '<div class="card error-card"><div class="card-body">' + esc(e.message) + "</div></div>";
    }
  };
};
}
