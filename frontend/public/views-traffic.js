// 引擎/流量/审批/凭据/模板/技能视图 — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
export function registerTrafficViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;
views.engine = async (el, params = {}) => {
  if (params.task) state.engineTask = Number(params.task);
  const listRes = await api("/business/task/list?pageSize=100").catch(() => ({ rows: [] }));
  const tasks = listRes.rows || [];
  if (!tasks.length) {
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>自主任务引擎（Planner → Worker → 目标闸门 → 报告）</b></div><div class="card-body">' +
      '<div class="empty">还没有任务：请先在「任务」页新建任务，再回来启动自主引擎。</div>' +
      '<div class="ops" style="margin-top:10px"><button class="btn btn-primary" id="e-goto-tasks">前往任务列表</button></div></div></div>';
    $("#e-goto-tasks").onclick = () => { location.hash = "#/tasks"; };
    return;
  }
  const wanted = state.engineTask && tasks.find((t) => String(t.taskId) === String(state.engineTask));
  const taskId = String((wanted || tasks[0]).taskId);
  state.engineTask = taskId;
  let res;
  try {
    res = await api("/business/task/" + taskId + "/engine");
  } catch (e) {
    // 选中的任务可能刚被删除：回退到列表首个任务重试一次
    const first = tasks.find((t) => String(t.taskId) !== taskId);
    if (!first) {
      el.innerHTML = '<div class="card"><div class="card-body"><div class="empty">加载引擎状态失败：' + esc(e.message) + '</div><div class="ops" style="margin-top:8px"><button class="btn btn-primary" onclick="location.hash=\'#/tasks\'">前往任务列表</button></div></div></div>';
      return;
    }
    state.engineTask = String(first.taskId);
    res = await api("/business/task/" + state.engineTask + "/engine");
  }
  const d = res.data;
  const intents = d.intents || [];
  const acts = d.activities || [];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>自主任务引擎（Planner → Worker → 目标闸门 → 报告）</b><div class="filters"><select id="e-task" style="min-width:180px">' +
    tasks.map((t) => '<option value="' + esc(String(t.taskId)) + '"' + (String(t.taskId) === taskId ? " selected" : "") + ">#" + esc(String(t.taskId)) + " · " + esc(t.taskName || "未命名任务") + "</option>").join("") +
    '</select><button class="btn btn-sm" id="e-load">切换</button></div></div><div class="card-body">' +
    '<div class="meta-row">' + statusBadge(d.taskStatus) + badge("阶段 " + d.phase, "tier") + (d.running ? badge("运行中", "st-running") : badge("空闲", "badge")) + badge("进度 " + (d.progress || 0) + "%", "tier") + badge("回合 " + (d.round ?? 0), "tier") + (d.stopReason ? badge("终止原因 " + d.stopReason, "tier") : "") + "</div>" +
    '<div class="toolbar"><button class="btn btn-primary" id="e-start">启动引擎</button><button class="btn" id="e-pause">暂停</button><button class="btn" id="e-resume">恢复</button><button class="btn btn-danger" id="e-stop">停止</button><button class="btn" id="e-rerun">重跑未完成意图</button><button class="btn" id="e-refresh">刷新</button></div></div></div>' +
    '<div class="split"><div class="card"><div class="card-head"><b>意图（' + intents.length + '）</b><span class="hint">' + esc(JSON.stringify(d.intentCounts || {})) + '</span></div><div class="card-body">' +
    dataTable(["ID", "摘要", "状态", "Worker", "Token", "操作"], intents, (i) =>
      "<tr><td>" + i.intentId + "</td><td>" + esc(i.summary) + "</td><td>" + badge(i.state, i.state === "done" ? "st-completed" : i.state === "claimed" ? "st-running" : i.state === "blocked" ? "st-failed" : "st-pending") + "</td><td>" + esc(i.worker) + "</td><td>" + (i.tokens || 0) + '</td><td class="ops">' + (i.state !== "done" ? '<button class="btn btn-sm" data-cancel="' + i.intentId + '">取消</button>' : "") + "</td></tr>",
    ) +
    '</div></div><div class="card"><div class="card-head"><b>活动流水（SSE 实时 · 初始 ' + acts.length + ' 条）</b></div><div class="card-body"><div class="timeline" id="e-act-list">' +
    (acts.length ? acts.map((a) => '<div class="tl-item" data-seq="' + a.seq + '"><span class="tl-seq">#' + a.seq + "</span>" + badge(a.kind, "tier") + " <b>" + esc(a.actor) + "</b> " + esc(a.message) + ' <span class="sub mono">' + esc(a.createTime) + "</span></div>").join("") : '<div class="empty">暂无活动</div>') +
    "</div></div></div></div>";
  const post = async (path, okMsg) => {
    try {
      const r = await api(path, { method: "POST" });
      toast((r.msg || okMsg || "操作成功"));
      await views.engine(el);
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#e-load").onclick = () => {
    state.engineTask = $("#e-task").value || taskId;
    navigate("engine");
  };
  const eTaskSel = $("#e-task");
  if (eTaskSel) eTaskSel.onchange = () => {
    state.engineTask = eTaskSel.value || taskId;
    navigate("engine");
  };
  $("#e-refresh").onclick = () => navigate("engine");
  $("#e-start").onclick = () => post("/business/task/" + taskId + "/start", "引擎已启动");
  $("#e-pause").onclick = () => post("/business/task/" + taskId + "/engine/pause", "已暂停");
  $("#e-resume").onclick = () => post("/business/task/" + taskId + "/engine/resume", "已恢复");
  $("#e-stop").onclick = () => post("/business/task/" + taskId + "/engine/stop", "停止信号已发送");
  $("#e-rerun").onclick = () => post("/business/task/" + taskId + "/intents/rerun", "已重置未完成意图");
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (btn && btn.dataset.cancel) {
      try {
        await api("/business/intent/" + btn.dataset.cancel + "/cancel", { method: "POST" });
        toast("意图已取消");
        await views.engine(el);
      } catch (e) {
        toast(e.message, "err");
      }
    }
  };
  // SSE 活动流：按 seq 去重追加
  if (state.sseAbort) {
    try {
      state.sseAbort.abort();
    } catch {}
    state.sseAbort = null;
  }
  const seen = new Set(acts.map((x) => x.seq));
  let lastSeq = acts.reduce((m, x) => Math.max(m, x.seq || 0), 0);
  const ctrl = new AbortController();
  state.sseAbort = ctrl;
  apiStream("/business/task/" + taskId + "/activity/stream?since=" + lastSeq, {
    method: "GET",
    signal: ctrl.signal,
    onEvent: (ev, data) => {
      const box = $("#e-act-list");
      if (!box) return;
      const arr = Array.isArray(data) ? data : [];
      for (const a of arr) {
        if (seen.has(a.seq)) continue;
        seen.add(a.seq);
        lastSeq = Math.max(lastSeq, a.seq || 0);
        const empty = box.querySelector(".empty");
        if (empty) empty.remove();
        const div = document.createElement("div");
        div.className = "tl-item";
        div.dataset.seq = a.seq;
        div.innerHTML = '<span class="tl-seq">#' + esc(a.seq) + "</span>" + badge(a.kind, "tier") + " <b>" + esc(a.actor) + "</b> " + esc(a.message) + ' <span class="sub mono">' + esc(a.createTime) + "</span>";
        box.appendChild(div);
        box.scrollTop = box.scrollHeight;
      }
    },
  }).catch((e) => {
    if (e && e.name !== "AbortError" && state.page === "engine") toast("活动流断开：" + e.message, "err");
  });
  if (d.running) {
    setTimeout(() => {
      if (state.page === "engine" && $("#e-task") && $("#e-task").value === taskId) views.engine(el).catch(() => {});
    }, 2500);
  }
};

// ---------------- 流量工作台（分栏查看 / 重放 / 证据角色 / 清理） ----------------

views.traffic = async (el, params = {}) => {
  if (params.task) state.trafficTask = Number(params.task);
  const tid = state.trafficTask || 1;
  state.trafficTask = tid;
  state.trafficFilter = state.trafficFilter || { taskId: tid, host: "", status: "", method: "", kw: "" };
  if (params.task) state.trafficFilter.taskId = String(tid);
  const f = state.trafficFilter;
  const load = async () => {
    const [listRes, jobsRes] = await Promise.all([
      api("/business/traffic/list?taskId=" + encodeURIComponent(f.taskId || "") + "&host=" + encodeURIComponent(f.host || "") + "&status=" + encodeURIComponent(f.status || "") + "&limit=300"),
      api("/business/cleanup/jobs").catch(() => ({ data: [] })),
    ]);
    let rows = listRes.data || [];
    if (f.method) rows = rows.filter((x) => String(x.method).toUpperCase() === f.method.toUpperCase());
    if (f.kw) {
      const kw = f.kw.toLowerCase();
      rows = rows.filter((x) => [x.trafficId, x.url, x.host, x.path, x.session, x.respBody].join(" ").toLowerCase().includes(kw));
    }
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>流量与回放</b><div class="toolbar">' +
      '<input id="tr-task" placeholder="任务 ID" value="' + esc(f.taskId) + '" style="width:90px"/>' +
      '<input id="tr-host" placeholder="主机过滤" value="' + esc(f.host) + '"/>' +
      '<input id="tr-status" placeholder="状态码" value="' + esc(f.status) + '" style="width:90px"/>' +
      '<select id="tr-method"><option value="">全部方法</option>' + ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"].map((m) => '<option' + (f.method === m ? " selected" : "") + ">" + m + "</option>").join("") + "</select>" +
      '<input id="tr-kw" placeholder="URL / 响应关键词" value="' + esc(f.kw) + '"/>' +
      '<button class="btn btn-sm btn-primary" id="tr-apply">筛选</button><button class="btn btn-sm" id="tr-export">导出 JSON</button><button class="btn btn-sm btn-danger" id="tr-clear">清空任务流量</button></div></div>' +
      '<div class="card-body split traffic-split"><div class="traffic-list" id="tr-list">' +
      dataTable(["ID", "方法", "URL", "状态", "角色", "来源", "耗时"], rows, (x) =>
        '<tr class="clickable' + (String(state.trafficSelected) === String(x.trafficId) ? " selected" : "") + '" data-trx="' + x.trafficId + '"><td>#' + x.trafficId + "</td><td>" + badge(x.method, "tier") + '</td><td class="mono">' + esc(x.url).slice(0, 90) + "</td><td>" + badge(String(x.statusCode), x.statusCode < 400 ? "st-completed" : "st-failed") + "</td><td>" + esc(x.evidenceRole || "-") + "</td><td>" + esc(x.source) + '</td><td class="mono">' + x.elapsedMs + "ms</td></tr>", "暂无流量") +
      '</div><div class="traffic-viewer" id="tr-viewer"><div class="empty">点击左侧一条流量查看请求/响应详情</div></div></div></div>' +
      '<div class="split"><div class="card"><div class="card-head"><b>流量保留清理</b></div><div class="card-body"><div class="form-row"><input id="tr-ret-days" placeholder="保留天数（0=关闭）" value="7"/><label><input type="checkbox" id="tr-ret-dry" checked/> dry-run 预览</label><button class="btn btn-sm btn-primary" id="tr-ret-run">执行清理</button></div><div id="tr-ret-out"></div></div></div>' +
      '<div class="card"><div class="card-head"><b>清理作业（' + (jobsRes.data || []).length + '）</b></div><div class="card-body">' +
      dataTable(["ID", "类型", "详情", "删除数", "dryRun", "时间", "操作"], jobsRes.data || [], (j) => "<tr><td>#" + j.cleanupId + "</td><td>" + esc(j.kind) + '</td><td class="mono">' + esc((j.detail || "").slice(0, 60)) + "</td><td>" + j.deleted + "</td><td>" + (j.dryRun ? "是" : "否") + '</td><td class="mono">' + esc(fmtTime(j.createTime)) + '</td><td class="ops"><button class="btn btn-sm" data-jobretry="' + j.cleanupId + '">重试</button></td></tr>') +
      "</div></div></div>";
    $("#tr-apply").onclick = () => {
      state.trafficFilter = { taskId: $("#tr-task").value.trim(), host: $("#tr-host").value.trim(), status: $("#tr-status").value.trim(), method: $("#tr-method").value, kw: $("#tr-kw").value.trim() };
      state.trafficTask = Number($("#tr-task").value) || 0;
      navigate("traffic");
    };
    $("#tr-export").onclick = async () => {
      try { await downloadWithAuth("/business/traffic/export?taskId=" + encodeURIComponent(f.taskId || ""), "ruoyi-traffic.json"); toast("已导出"); } catch (e) { toast(e.message, "err"); }
    };
    $("#tr-clear").onclick = async () => {
      if (!f.taskId || !confirm("确认清空任务 #" + f.taskId + " 的全部流量？")) return;
      try { await api("/business/traffic/all?taskId=" + f.taskId, { method: "DELETE" }); toast("已清空"); navigate("traffic"); } catch (e) { toast(e.message, "err"); }
    };
    $("#tr-ret-run").onclick = async () => {
      try {
        const r = await api("/business/traffic/retention/cleanup", { method: "POST", body: { days: Number($("#tr-ret-days").value) || 0, dryRun: $("#tr-ret-dry").checked } });
        $("#tr-ret-out").innerHTML = '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>";
        toast(r.msg);
      } catch (e) { toast(e.message, "err"); }
    };
    const listEl = $("#tr-list");
    if (listEl) listEl.onclick = async (ev) => {
      const tr = ev.target.closest("tr[data-trx]");
      if (!tr) return;
      state.trafficSelected = tr.dataset.trx;
      listEl.querySelectorAll("tr").forEach((x) => x.classList.toggle("selected", x === tr));
      try {
        const r = await api("/business/traffic/exchange?trafficId=" + tr.dataset.trx);
        const viewer = $("#tr-viewer");
        viewer.innerHTML = exchangeHtml(r.data.exchange, r.data.bindings);
        bindExchangeActions(viewer, r.data.exchange, r.data.bindings);
      } catch (e) { toast(e.message, "err"); }
    };
    el.querySelectorAll("[data-jobretry]").forEach((b) => (b.onclick = async () => {
      try { const r = await api("/business/cleanup/jobs/" + b.dataset.jobretry + "/retry", { method: "POST", body: {} }); toast(r.msg); navigate("traffic"); } catch (e) { toast(e.message, "err"); }
    }));
    if (state.trafficSelected) {
      try {
        const r = await api("/business/traffic/exchange?trafficId=" + state.trafficSelected);
        const viewer = $("#tr-viewer");
        viewer.innerHTML = exchangeHtml(r.data.exchange, r.data.bindings);
        bindExchangeActions(viewer, r.data.exchange, r.data.bindings);
      } catch {}
    }
  };
  await load();
};

views.approvals = async (el) => {
  const taskId = state.approvalTask || "";
  const q = taskId ? "&taskId=" + encodeURIComponent(taskId) : "";
  const [pend, hist] = await Promise.all([
    api("/business/intercept/pending?state=pending" + q),
    api("/business/intercept/history" + (taskId ? "?taskId=" + encodeURIComponent(taskId) : "")),
  ]);
  const prow = pend.data || [];
  const hrow = hist.data || [];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>拦截审批队列（规则 + 启发式安全裁判 → ask 待审批 → 批准后一次性放行）</b><div class="filters"><input id="ap-task" value="' + esc(taskId) + '" style="width:80px" placeholder="任务ID"/><button class="btn btn-sm" id="ap-load">筛选</button></div></div><div class="card-body">' +
    dataTable(["ID", "任务", "类型", "层", "动作内容", "规则/原因", "申请时间", "操作"], prow, (p) =>
      "<tr><td>" + p.pendingId + "</td><td>" + p.taskId + "</td><td>" + esc(p.kind) + "</td><td>" + badge(p.layer, "tier") + '</td><td class="mono" style="max-width:360px;white-space:pre-wrap">' + esc(p.payload) + "</td><td>" + esc(p.ruleName || "安全裁判") + '</td><td class="mono">' + esc(p.createTime) + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-approve="' + p.pendingId + '">批准</button><button class="btn btn-sm btn-danger" data-reject="' + p.pendingId + '">拒绝</button></td></tr>',
      "暂无待审批项",
    ) +
    '</div></div>' +
    '<div class="card"><div class="card-head"><b>审批历史</b></div><div class="card-body">' +
    dataTable(["ID", "任务", "层", "动作内容", "状态", "审批人", "备注", "决策时间"], hrow, (h) =>
      "<tr><td>" + h.pendingId + "</td><td>" + h.taskId + "</td><td>" + badge(h.layer, "tier") + '</td><td class="mono">' + esc(String(h.payload || "").slice(0, 120)) + "</td><td>" + badge(h.state, h.state === "approved" ? "st-completed" : h.state === "consumed" ? "st-running" : "st-failed") + "</td><td>" + esc(h.decidedBy) + "</td><td>" + esc(h.decideRemark) + '</td><td class="mono">' + esc(h.decidedAt) + "</td></tr>",
    ) +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>拦截求值测试</b></div><div class="card-body form-grid">' +
    '<input id="ap-eval-task" value="1" placeholder="任务 ID" style="width:90px"/>' +
    '<select id="ap-kind"><option value="command">command</option><option value="http">http</option><option value="asset">asset</option></select>' +
    '<input id="ap-text" placeholder="命令文本 / HTTP 请求行 / 主机"/>' +
    '<button class="btn" id="ap-eval">求值</button></div><div id="ap-eval-result" style="margin-top:10px"></div></div>';
  $("#ap-load").onclick = () => {
    state.approvalTask = $("#ap-task").value.trim();
    navigate("approvals");
  };
  $("#ap-eval").onclick = async () => {
    const kind = $("#ap-kind").value;
    const text = $("#ap-text").value;
    const body = { taskId: Number($("#ap-eval-task").value || 1), kind };
    if (kind === "http") {
      const parts = text.split(/\s+/);
      body.method = parts[0] || "GET";
      body.url = parts.slice(1).join(" ") || text;
    } else if (kind === "asset") body.value = text;
    else body.command = text;
    try {
      const r = await api("/business/intercept/evaluate", { method: "POST", body });
      $("#ap-eval-result").innerHTML = '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>";
    } catch (e) {
      toast(e.message, "err");
    }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    try {
      if (btn.dataset.approve) {
        await api("/business/intercept/pending/" + btn.dataset.approve + "/decide", { method: "POST", body: { approve: true, remark: "运营者批准" } });
        toast("已批准");
        navigate("approvals");
      } else if (btn.dataset.reject) {
        await api("/business/intercept/pending/" + btn.dataset.reject + "/decide", { method: "POST", body: { approve: false, remark: "运营者拒绝" } });
        toast("已拒绝");
        navigate("approvals");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.credentials = async (el) => {
  const taskId = state.credTask || "1";
  const [creds, cons, pp] = await Promise.all([
    api("/business/credential/list?taskId=" + encodeURIComponent(taskId)),
    api("/business/constraint/list?taskId=" + encodeURIComponent(taskId)),
    api("/business/task/" + encodeURIComponent(taskId) + "/program-profile"),
  ]);
  const crows = creds.data || [];
  const krows = cons.data || [];
  const profile = pp.data || {};
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>凭据池 / 操作约束 / Program Profile</b><div class="filters"><input id="cd-task" value="' + esc(taskId) + '" style="width:80px"/><button class="btn btn-sm" id="cd-load">切换任务</button></div></div><div class="card-body"><div class="form-grid">' +
    '<input id="cd-name" placeholder="凭据名称"/><input id="cd-user" placeholder="用户名"/><input id="cd-pass" type="password" placeholder="密码（加密存储，不回显）"/><input id="cd-url" placeholder="登录 URL（可选）"/>' +
    '<button class="btn btn-primary" id="cd-add">新增凭据</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>凭据列表（密文存储 + 登录自检）</b></div><div class="card-body">' +
    dataTable(["ID", "名称", "角色", "用户名", "密码", "登录 URL", "状态", "操作"], crows, (c) =>
      "<tr><td>" + c.credentialId + "</td><td>" + esc(c.name) + "</td><td>" + esc(c.role) + "</td><td>" + esc(c.username) + "</td><td>" + esc(c.secret) + '</td><td class="mono">' + esc(c.loginUrl) + "</td><td>" + badge(c.status, c.status === "ok" ? "st-completed" : c.status === "failed" ? "st-failed" : "st-pending") + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-check="' + c.credentialId + '">登录自检</button><button class="btn btn-sm btn-danger" data-del="' + c.credentialId + '">删除</button></td></tr>',
      "暂无凭据",
    ) +
    '</div></div>' +
    '<div class="split"><div class="card"><div class="card-head"><b>操作约束（注入 Planner 目标）</b></div><div class="card-body form-col">' +
    '<div class="toolbar"><select id="cs-kind"><option value="forbid">forbid 禁止</option><option value="require">require 必须</option><option value="note">note 备注</option></select><input id="cs-content" placeholder="如：禁止修改业务数据" style="flex:1"/><button class="btn btn-primary" id="cs-add">新增</button></div>' +
    dataTable(["ID", "类型", "内容", "启用", "操作"], krows, (c) => "<tr><td>" + c.constraintId + "</td><td>" + esc(c.kind) + "</td><td>" + esc(c.content) + "</td><td>" + (c.enabled ? "是" : "否") + '</td><td><button class="btn btn-sm btn-danger" data-delc="' + c.constraintId + '">删除</button></td></tr>') +
    '</div></div>' +
    '<div class="card"><div class="card-head"><b>Program Profile（SRC / 众测约束）</b></div><div class="card-body form-col">' +
    '<label>拒绝主机（JSON 数组，如 ["127.0.0.1"]）<input id="pp-denied" value="' + esc(JSON.stringify(profile.deniedHosts || [])) + '"/></label>' +
    '<label>允许主机（留空不限制）<input id="pp-allowed" value="' + esc(JSON.stringify(profile.allowedHosts || [])) + '"/></label>' +
    '<label style="flex-direction:row;align-items:center;gap:8px"><input type="checkbox" id="pp-dry" ' + (profile.dryRun ? "checked" : "") + ' style="width:auto"/> dry-run（仅登记不发包）</label>' +
    '<div class="toolbar"><button class="btn btn-primary" id="pp-save">保存 Program Profile</button></div></div></div></div>';
  $("#cd-load").onclick = () => {
    state.credTask = $("#cd-task").value.trim() || "1";
    navigate("credentials");
  };
  $("#cd-add").onclick = async () => {
    try {
      const r = await api("/business/credential", { method: "POST", body: { taskId: Number(taskId), name: $("#cd-name").value.trim(), username: $("#cd-user").value.trim(), secret: $("#cd-pass").value, loginUrl: $("#cd-url").value.trim() } });
      toast("凭据已加密保存 #" + r.data.credentialId);
      navigate("credentials");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#cs-add").onclick = async () => {
    try {
      await api("/business/constraint", { method: "POST", body: { taskId: Number(taskId), kind: $("#cs-kind").value, content: $("#cs-content").value.trim() } });
      toast("约束已添加");
      navigate("credentials");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#pp-save").onclick = async () => {
    try {
      const body = { programName: profile.programName || "Program Profile", deniedHosts: JSON.parse($("#pp-denied").value || "[]"), allowedHosts: JSON.parse($("#pp-allowed").value || "[]"), dryRun: $("#pp-dry").checked, maxConcurrent: profile.maxConcurrent || 2 };
      await api("/business/task/" + taskId + "/program-profile", { method: "PUT", body });
      toast("Program Profile 已保存");
      navigate("credentials");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    try {
      if (btn.dataset.check) {
        toast("登录自检中…");
        const r = await api("/business/credential/" + btn.dataset.check + "/check", { method: "POST" });
        toast("自检结果：" + r.data.status + "（HTTP " + r.data.statusCode + "，cookie " + r.data.cookiesCount + " 个）");
        navigate("credentials");
      } else if (btn.dataset.del) {
        await api("/business/credential/" + btn.dataset.del, { method: "DELETE" });
        toast("删除成功");
        navigate("credentials");
      } else if (btn.dataset.delc) {
        await api("/business/constraint/" + btn.dataset.delc, { method: "DELETE" });
        toast("删除成功");
        navigate("credentials");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.templates = async (el) => {
  const res = await api("/business/task-template/list");
  const rows = res.data || [];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>Playbook 任务模板（建任务即预置阶段意图）</b></div><div class="card-body form-grid">' +
    '<select id="tp-id">' + rows.map((t) => '<option value="' + t.templateId + '">' + esc(t.templateName) + "（" + esc(t.category) + "）</option>").join("") + "</select>" +
    '<input id="tp-name" placeholder="任务名称（可选）"/><input id="tp-target" value="http://127.0.0.1:8080" placeholder="授权目标"/>' +
    '<button class="btn btn-primary" id="tp-create">套用模板创建任务</button></div></div>' +
    '<div class="card"><div class="card-head"><b>模板列表（' + rows.length + '）</b></div><div class="card-body">' +
    dataTable(["ID", "模板名称", "分类", "说明", "BabelTele", "阶段意图"], rows, (t) =>
      "<tr><td>" + t.templateId + "</td><td><b>" + esc(t.templateName) + "</b></td><td>" + esc(t.category) + "</td><td>" + esc(t.description) + '</td><td>' + badge(t.babelTier, "tier") + "</td><td>" + (t.playbook || []).map((s) => badge(s, "badge")).join(" ") + "</td></tr>",
    ) +
    "</div></div>";
  $("#tp-create").onclick = async () => {
    try {
      const body = { templateId: Number($("#tp-id").value), target: $("#tp-target").value.trim() };
      if ($("#tp-name").value.trim()) body.taskName = $("#tp-name").value.trim();
      const r = await api("/business/task/from-template", { method: "POST", body });
      toast("任务已创建 #" + r.data.taskId + "，预置意图 " + r.data.intents + " 条");
      state.engineTask = String(r.data.taskId);
      location.hash = "#/engine";
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.skills = async (el) => {
  const [skills, mcps, presets] = await Promise.all([api("/business/skills"), api("/business/mcp/list"), api("/business/mcp/presets")]);
  const srows = skills.data || [];
  const mrows = mcps.data || [];
  const presetsRows = presets.data || [];
  const cur = state.skillName && srows.some((s) => s.name === state.skillName) ? state.skillName : srows[0] ? srows[0].name : "";
  state.skillName = cur;
  let filesData = null;
  if (cur) filesData = await api("/business/skills/" + encodeURIComponent(cur) + "/files").catch(() => null);
  const fd = (filesData && filesData.data) || {};
  const entries = fd.entries || [];
  el.innerHTML =
    '<div class="split"><div class="card"><div class="card-head"><b>技能包（' + srows.length + '）</b><span class="hint">点击「文件」查看文件树 / 上传 / 使用统计</span></div><div class="card-body">' +
    '<div class="toolbar" style="margin-bottom:8px"><input id="sk-text" placeholder="意图文本，如：微信小程序 接口越权" style="flex:1"/><button class="btn btn-primary" id="sk-match">意图路由匹配</button></div><div id="sk-result"></div>' +
    '<div class="toolbar" style="margin-bottom:8px"><input id="sk-up-name" placeholder="技能名（上传，可空）"/><input type="file" id="sk-up-file" style="max-width:190px"/><button class="btn btn-primary btn-sm" id="sk-upload">上传 .zip / .md</button><button class="btn btn-sm" id="sk-up-json">JSON 上传</button></div>' +
    dataTable(["名称", "分类", "说明", "文件", "调用", "操作"], srows, (s) => '<tr><td class="mono"><b>' + esc(s.name) + "</b></td><td>" + esc(s.category) + "</td><td>" + esc((s.description || "").slice(0, 60)) + "</td><td>" + (s.fileCount ?? 0) + "</td><td>" + ((s.usage && s.usage.calls) ?? 0) + '</td><td class="ops"><button class="btn btn-sm ' + (s.name === cur ? "btn-primary" : "") + '" data-sksel="' + esc(s.name) + '">文件</button><button class="btn btn-sm btn-danger" data-skdel="' + esc(s.name) + '">删除</button></td></tr>') +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>技能文件 · ' + esc(cur || "未选择") + "</b>" + (cur ? '<span class="hint mono">' + esc(fd.root || "") + "</span>" : "") + '</div><div class="card-body">' +
    (cur
      ? '<div class="form-grid" style="margin-bottom:8px"><input id="skf-dir" placeholder="新建目录（相对路径）"/><button class="btn btn-sm" id="skf-mkdir">新建目录</button><input id="skf-path" placeholder="文件路径（如 scripts/a.sh）"/><button class="btn btn-sm" id="skf-save">保存文件</button><button class="btn btn-sm btn-danger" id="skf-del">删除路径</button><button class="btn btn-sm" id="skf-usage">使用统计</button><button class="btn btn-sm" id="skf-meta">编辑元数据</button></div>' +
        dataTable(["路径", "类型", "大小", "操作"], entries, (e) => '<tr><td class="mono">' + esc(e.path) + "</td><td>" + (e.isDir ? "目录" : "文件") + '</td><td class="mono">' + e.size + '</td><td class="ops">' + (e.isDir ? "" : '<button class="btn btn-sm" data-skfread="' + esc(e.path) + '">编辑</button>') + '<button class="btn btn-sm btn-danger" data-skfdel="' + esc(e.path) + '">删除</button></td></tr>', "暂无文件") +
        '<textarea id="skf-content" rows="10" class="mono" style="margin-top:8px" placeholder="文件内容…"></textarea>' +
        '<div id="skf-out" style="margin-top:8px"></div>'
      : '<div class="empty">请选择左侧技能</div>') +
    "</div></div></div>" +
    '<div class="card"><div class="card-head"><b>MCP 服务（预设 ' + presetsRows.length + ' 个）</b><span class="hint">支持 HTTP MCP 工具刷新（tools/list）与真实调用（tools/call）</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="mc-name" placeholder="名称"/><select id="mc-transport"><option value="stdio">stdio</option><option value="http">http</option></select><input id="mc-cmd" placeholder="command（stdio）"/><input id="mc-url" placeholder="url（http）"/><input id="mc-headers" placeholder="headers JSON（http）"/><button class="btn btn-primary" id="mc-add">添加 MCP</button></div>' +
    dataTable(["ID", "名称", "传输", "命令/URL", "状态", "工具数", "操作"], mrows, (m) => "<tr><td>" + m.serverId + "</td><td>" + esc(m.name) + "</td><td>" + badge(m.transport, "tier") + '</td><td class="mono">' + esc(m.command || m.url) + "</td><td>" + badge(m.status, "badge") + "</td><td>" + (m.toolCount ?? (m.tools || []).length) + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-mrefresh="' + m.serverId + '">刷新</button><button class="btn btn-sm" data-mcall="' + m.serverId + '">调用</button><button class="btn btn-sm" data-mtest="' + m.serverId + '">测试</button><button class="btn btn-sm btn-danger" data-mdel="' + m.serverId + '">删除</button></td></tr>', "暂无 MCP 服务") +
    '<div style="margin-top:12px"><div class="sub" style="margin-bottom:6px">内置预设（一键参考）：</div>' + presetsRows.map((p) => badge(p.name, "tier")).join(" ") + "</div>" +
    "</div></div>";
  $("#sk-match").onclick = async () => {
    try {
      const r = await api("/business/skill/match", { method: "POST", body: { text: $("#sk-text").value } });
      $("#sk-result").innerHTML = (r.data || []).map((x) => '<div class="meta-row">' + badge(x.skill.name, "tier") + badge("score " + x.score, "badge") + "<span>" + esc(x.skill.description) + "</span></div>").join("") || '<div class="sub">未匹配到技能包</div>';
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#sk-upload").onclick = async () => {
    const f = $("#sk-up-file").files && $("#sk-up-file").files[0];
    if (!f) return toast("请选择 .zip 或 SKILL.md 文件", "err");
    try {
      const form = new FormData();
      const nm = $("#sk-up-name").value.trim();
      if (nm) form.append("name", nm);
      form.append("file", f);
      const r = await apiMultipart("/business/skills/upload", form);
      toast(r.msg || "上传成功");
      state.skillName = r.data.name;
      navigate("skills");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#sk-up-json").onclick = async () => {
    const nm = prompt("技能名");
    if (!nm) return;
    const md = prompt("SKILL.md 内容（可稍后在文件树中编辑）", "# " + nm + "\n");
    if (md === null) return;
    try {
      const r = await api("/business/skills/upload", { method: "POST", body: { name: nm.trim(), files: [{ path: "SKILL.md", content: md }] } });
      toast(r.msg || "上传成功");
      state.skillName = r.data.name;
      navigate("skills");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#skf-mkdir").onclick = async () => {
    try {
      const r = await api("/business/skills/" + encodeURIComponent(cur) + "/dirs", { method: "POST", body: { path: $("#skf-dir").value.trim() } });
      toast(r.msg || "目录已创建");
      navigate("skills");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#skf-save").onclick = async () => {
    try {
      const p = $("#skf-path").value.trim();
      if (!p) return toast("请填写文件路径", "err");
      const r = await api("/business/skills/" + encodeURIComponent(cur) + "/files/" + p.split("/").map(encodeURIComponent).join("/"), { method: "PUT", body: { content: $("#skf-content").value } });
      toast(r.msg || "文件已保存");
      navigate("skills");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#skf-del").onclick = async () => {
    const p = $("#skf-path").value.trim();
    if (!p) return toast("请填写要删除的路径", "err");
    if (!confirm("删除 " + p + "？")) return;
    try {
      const r = await api("/business/skills/" + encodeURIComponent(cur) + "/files/" + p.split("/").map(encodeURIComponent).join("/"), { method: "DELETE" });
      toast(r.msg || "已删除");
      navigate("skills");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#skf-usage").onclick = async () => {
    try {
      const r = await api("/business/skills/" + encodeURIComponent(cur) + "/usage");
      const d = r.data || {};
      $("#skf-out").innerHTML = '<div class="meta-row">' + badge("总调用 " + (d.totalCalls ?? 0), "tier") + "</div>" + dataTable(["Agent", "任务", "调用", "最近使用"], d.usage || [], (u) => "<tr><td>" + esc(u.agentKey) + "</td><td>" + u.taskId + "</td><td>" + u.calls + '</td><td class="mono">' + esc(u.lastUsed) + "</td></tr>", "暂无使用记录");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#skf-meta").onclick = async () => {
    const s = srows.find((x) => x.name === cur) || {};
    const cat = prompt("分类", s.category || "");
    if (cat === null) return;
    const desc = prompt("说明", s.description || "");
    if (desc === null) return;
    try {
      const r = await api("/business/skills/" + encodeURIComponent(cur) + "/meta", { method: "PUT", body: { category: cat.trim(), description: desc.trim(), enabled: true } });
      toast(r.msg || "已更新");
      navigate("skills");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#mc-add").onclick = async () => {
    try {
      await api("/business/mcp", { method: "POST", body: { name: $("#mc-name").value.trim(), transport: $("#mc-transport").value, command: $("#mc-cmd").value.trim(), url: $("#mc-url").value.trim(), headers: $("#mc-headers").value.trim() || "{}" } });
      toast("MCP 服务已添加");
      navigate("skills");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d = btn.dataset;
    try {
      if (d.sksel) {
        state.skillName = d.sksel;
        return navigate("skills");
      }
      if (d.skdel) {
        if (!confirm("删除技能 " + d.skdel + "（含文件目录）？")) return;
        await api("/business/skills/" + encodeURIComponent(d.skdel), { method: "DELETE" });
        toast("删除成功");
        return navigate("skills");
      }
      if (d.skfread) {
        const r = await api("/business/skills/" + encodeURIComponent(cur) + "/files/" + d.skfread.split("/").map(encodeURIComponent).join("/"));
        $("#skf-path").value = d.skfread;
        $("#skf-content").value = (r.data && r.data.content) || "";
        return;
      }
      if (d.skfdel) {
        if (!confirm("删除 " + d.skfdel + "？")) return;
        await api("/business/skills/" + encodeURIComponent(cur) + "/files/" + d.skfdel.split("/").map(encodeURIComponent).join("/"), { method: "DELETE" });
        toast("已删除");
        return navigate("skills");
      }
      if (d.mrefresh) {
        const r = await api("/business/mcp/" + d.mrefresh + "/refresh", { method: "POST" });
        const x = r.data || {};
        toast("刷新：" + (x.status || (x.ok ? "ok" : "failed")) + "（工具 " + (x.toolCount ?? 0) + "）");
        return navigate("skills");
      }
      if (d.mcall) {
        const tool = prompt("工具名");
        if (!tool) return;
        const argsTxt = prompt("arguments JSON", "{}");
        if (argsTxt === null) return;
        let args = {};
        try {
          args = JSON.parse(argsTxt || "{}");
        } catch {
          return toast("arguments 不是合法 JSON", "err");
        }
        const r = await api("/business/mcp/" + d.mcall + "/call", { method: "POST", body: { tool: tool.trim(), arguments: args } });
        openModal("MCP 调用结果 · " + tool, '<div class="meta-row">' + badge((r.data && r.data.ok) ? "成功" : "失败", (r.data && r.data.ok) ? "st-completed" : "st-failed") + badge("耗时 " + ((r.data && r.data.latencyMs) ?? 0) + "ms", "tier") + '</div><pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>", true);
        return;
      }
      if (d.mtest) {
        const r = await api("/business/mcp/" + d.mtest + "/test", { method: "POST" });
        toast("MCP 测试：" + r.data.status + "（tools " + r.data.toolsCount + "）");
        return navigate("skills");
      }
      if (d.mdel) {
        await api("/business/mcp/" + d.mdel, { method: "DELETE" });
        toast("删除成功");
        return navigate("skills");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};
}
