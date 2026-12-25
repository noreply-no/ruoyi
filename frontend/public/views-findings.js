// 漏洞/资产/范围/拦截/报告视图 — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
export function registerFindingsViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;
views.findings = async (el, params = {}) => {
  if (params.finding) {
    await openFindingDetail(params.finding);
    state.findingDetail = null;
  }
  const f = state.findingsFilter;
  const load = async () => {
    let html = "";
    const toolbar =
      '<div class="card"><div class="card-head"><div class="tabs">' +
      '<button class="tab' + (state.findingsView === "list" ? " active" : "") + '" id="fv-list">漏洞列表</button>' +
      '<button class="tab' + (state.findingsView === "groups" ? " active" : "") + '" id="fv-groups">去重分组</button>' +
      '</div><div class="toolbar">' +
      '<input id="f-task" placeholder="任务 ID" value="' + esc(f.taskId) + '" style="width:90px"/>' +
      '<select id="f-sev"><option value="">全部等级</option>' + ["critical", "high", "medium", "low", "info"].map((s) => '<option value="' + s + '"' + (f.severity === s ? " selected" : "") + ">" + SEV_LABEL[s] + "</option>").join("") + "</select>" +
      '<select id="f-status"><option value="">全部状态</option>' + ["draft", "confirmed", "retested", "false_positive"].map((s) => '<option value="' + s + '"' + (f.status === s ? " selected" : "") + ">" + s + "</option>").join("") + "</select>" +
      '<select id="f-groupby"><option value="fingerprint"' + (f.groupBy === "fingerprint" ? " selected" : "") + '>按指纹分组</option><option value="title"' + (f.groupBy === "title" ? " selected" : "") + '>按标题分组</option><option value="cwe"' + (f.groupBy === "cwe" ? " selected" : "") + ">按 CWE 分组</option></select>" +
      '<input id="f-kw" placeholder="关键词过滤" value="' + esc(state.findingKw || "") + '"/>' +
      '<button class="btn btn-sm" id="f-apply">筛选</button><button class="btn btn-sm" id="f-tree">资产树</button><button class="btn btn-sm" id="f-export">导出 Word zip</button></div></div><div class="card-body" id="f-body"><div class="loading">加载中…</div></div></div>';
    el.innerHTML = toolbar;
    if (state.findingsView === "groups") {
      const r = await api("/business/finding/groups?taskId=" + encodeURIComponent(f.taskId || "") + "&severity=" + encodeURIComponent(f.severity || "") + "&status=" + encodeURIComponent(f.status || "") + "&groupBy=" + encodeURIComponent(f.groupBy || "fingerprint"));
      const groups = (r.data && r.data.groups) || [];
      $("#f-body").innerHTML = groups.length
        ? '<div class="group-grid">' + groups.map((g) =>
            '<div class="card group-card"><div class="card-head"><b>' + sevBadge(g.severity) + " " + esc(g.title) + '</b>' + badge(g.count + " 条", "tier") + '</div><div class="card-body">' +
            '<div class="sub">任务 ' + (g.taskIds || []).map((x) => "#" + x).join(",") + " · 资产 " + (g.assetIds || []).length + " · 最近 " + esc(fmtTime(g.latestTime)) + "</div>" +
            '<div class="meta-row">' + (g.findingIds || []).map((fid) => '<button class="btn btn-sm" data-fdetail="' + fid + '">#' + fid + "</button>").join("") + "</div></div></div>").join("") + "</div>"
        : '<div class="empty">没有匹配的漏洞分组</div>';
    } else {
      const q = "?pageSize=200&taskId=" + encodeURIComponent(f.taskId || "") + "&severity=" + encodeURIComponent(f.severity || "") + "&status=" + encodeURIComponent(f.status || "");
      const res = await api("/business/finding/list" + q);
      let rows = res.rows || [];
      const kw = (state.findingKw || "").toLowerCase();
      if (kw) rows = rows.filter((x) => [x.findingId, x.title, x.summary, x.cwe, x.assetId, x.taskId].join(" ").toLowerCase().includes(kw));
      $("#f-body").innerHTML = dataTable(["ID", "漏洞标题", "等级", "证据", "状态", "CWE", "CVSS", "任务", "操作"], rows, (x) =>
        "<tr><td>#" + x.findingId + '</td><td><b class="link" data-fdetail="' + x.findingId + '">' + esc(x.title) + '</b><div class="sub">' + esc(x.summary || "").slice(0, 80) + "</div></td><td>" + sevBadge(x.severity) + "</td><td>" + badge(x.evidenceLevel, "tier") + "</td><td>" + badge(x.status, x.status === "false_positive" ? "st-failed" : "tier") + "</td><td>" + esc(x.cwe || "-") + "</td><td>" + (x.cvss ?? 0) + "</td><td>#" + x.taskId +
        '</td><td class="ops"><button class="btn btn-sm btn-primary" data-fdetail="' + x.findingId + '">详情</button><button class="btn btn-sm" data-fdeepen="' + x.findingId + '">深化</button><button class="btn btn-sm" data-fmd="' + x.findingId + '">MD</button><button class="btn btn-sm" data-fdocx="' + x.findingId + '">Word</button></td></tr>',
        "暂无漏洞",
      );
    }
    $("#fv-list").onclick = () => { state.findingsView = "list"; navigate("findings"); };
    $("#fv-groups").onclick = () => { state.findingsView = "groups"; navigate("findings"); };
    $("#f-apply").onclick = () => {
      state.findingsFilter = { taskId: $("#f-task").value.trim(), severity: $("#f-sev").value, status: $("#f-status").value, groupBy: $("#f-groupby").value };
      state.findingKw = $("#f-kw").value.trim();
      navigate("findings");
    };
    $("#f-tree").onclick = async () => {
      const tid = $("#f-task").value.trim();
      try {
        const r = await api("/business/finding/asset-tree" + (tid ? "?taskId=" + encodeURIComponent(tid) : ""));
        const hosts = (r.data && r.data.hosts) || [];
        openModal("漏洞资产树", hosts.length ? hosts.map((h) =>
          '<div class="card" style="margin-bottom:8px"><div class="card-head"><b>' + esc(h.host) + '</b>' + badge("资产 " + h.assetCount, "tier") + badge("漏洞 " + h.findingCount, h.findingCount ? "st-failed" : "tier") + '</div><div class="card-body">' +
          dataTable(["端口", "协议", "服务", "指纹"], h.assets, (a) => "<tr><td>" + a.port + "</td><td>" + esc(a.protocol) + "</td><td>" + esc(a.service || "-") + '</td><td class="sub">' + esc(a.fingerprint || "-") + "</td></tr>") +
          (h.findings.length ? '<div class="meta-row" style="margin-top:6px">' + h.findings.map((x) => '<button class="btn btn-sm" data-fdetail="' + x.findingId + '">' + sevBadge(x.severity) + " #" + x.findingId + " " + esc(x.title) + "</button>").join(" ") + "</div>" : "") +
          "</div></div>").join("") : '<div class="empty">暂无资产</div>', true);
        const modal = $("#modal-root");
        modal.onclick = (ev) => {
          const b = ev.target.closest("button[data-fdetail]");
          if (b) { closeModal(); openFindingDetail(b.dataset.fdetail); }
        };
      } catch (e) { toast(e.message, "err"); }
    };
    $("#f-export").onclick = async () => {
      try {
        const tid = $("#f-task").value.trim();
        await downloadWithAuth("/business/finding/export-zip" + (tid ? "?taskId=" + encodeURIComponent(tid) : ""), "ruoyi-findings.zip");
        toast("已导出 Word zip");
      } catch (e) { toast(e.message, "err"); }
    };
    el.onclick = async (ev) => {
      const btn = ev.target.closest("[data-fdetail], button[data-fdeepen], button[data-fmd], button[data-fdocx]");
      if (!btn) return;
      const d = btn.dataset;
      try {
        if (d.fdetail) return openFindingDetail(d.fdetail);
        if (d.fdeepen) {
          const note = prompt("补充验证要求（可选）", "");
          const r = await api("/business/finding/" + d.fdeepen + "/deepen", { method: "POST", body: { note: note || "" } });
          toast(r.msg);
          return;
        }
        if (d.fmd) { await downloadWithAuth("/business/finding/" + d.fmd + "/export", "ruoyi-finding-" + d.fmd + ".md"); toast("已导出"); return; }
        if (d.fdocx) { await downloadWithAuth("/business/finding/" + d.fdocx + "/export?format=docx", "ruoyi-finding-" + d.fdocx + ".docx"); toast("已导出 Word"); return; }
      } catch (e) { toast(e.message, "err"); }
    };
  };
  await load();
};

// ---------------- 资产管理（DSL 搜索 + 统计 + 资产树） ----------------
views.assets = async (el, params = {}) => {
  if (params.q) state.assetDsl = params.q;
  if (state.assetDsl === undefined) state.assetDsl = "";
  const [countsRes, searchRes, compRes] = await Promise.all([
    api("/business/asset/counts"),
    api("/business/asset/search?limit=200&q=" + encodeURIComponent(state.assetDsl || "")),
    api("/business/company/list").catch(() => ({ data: [] })),
  ]);
  const c = countsRes.data || {};
  const d = searchRes.data || {};
  const rows = d.rows || [];
  const companies = Array.isArray(compRes.data) ? compRes.data : [];
  const chips = ["status=active", "port>=80", "protocol=https", "fingerprint~nginx", "source~agent", "inScope=1", "domain~example"];
  el.innerHTML =
    '<div class="stat-grid">' +
    '<div class="stat"><div class="stat-label">资产总数</div><div class="stat-num">' + (c.total ?? 0) + '</div><div class="stat-sub">唯一主机 ' + (c.uniqueHosts ?? 0) + "</div></div>" +
    '<div class="stat"><div class="stat-label">活跃 / 隔离</div><div class="stat-num">' + (c.active ?? 0) + " / " + (c.quarantined ?? 0) + '</div><div class="stat-sub">在范围内 ' + (c.inScope ?? 0) + "</div></div>" +
    '<div class="stat"><div class="stat-label">按协议</div><div class="stat-num">' + (c.byProtocol || []).length + '</div><div class="stat-sub">' + (c.byProtocol || []).slice(0, 4).map((x) => esc(x.name || "-") + ":" + x.count).join(" · ") + "</div></div>" +
    '<div class="stat"><div class="stat-label">按来源</div><div class="stat-num">' + (c.bySource || []).length + '</div><div class="stat-sub">' + (c.bySource || []).slice(0, 4).map((x) => esc(x.name || "-") + ":" + x.count).join(" · ") + "</div></div>" +
    "</div>" +
    '<div class="card"><div class="card-head"><b>资产 DSL 搜索</b><span class="hint">支持 field op value（= != ~ &gt;= &lt;= &gt; &lt;）与 AND / OR；字段：domain/host/ip/port/protocol/service/fingerprint/status/source/inScope/taskId</span></div><div class="card-body">' +
    '<div class="form-row"><input id="as-dsl" class="dsl-input" placeholder="例如：domain~127 AND port>=80" value="' + esc(state.assetDsl || "") + '"/><button class="btn btn-primary btn-sm" id="as-search">搜索</button><button class="btn btn-sm" id="as-clear">清空</button><button class="btn btn-sm" id="as-add">＋ 新增资产</button><button class="btn btn-sm" id="as-tree">资产树</button><button class="btn btn-sm" id="as-export">导出 CSV</button><button class="btn btn-sm" id="as-enrich">DNS 补全</button></div>' +
    '<div class="chips">' + chips.map((x) => '<button class="chip" data-chip="' + esc(x) + '">' + esc(x) + "</button>").join("") + "</div>" +
    '<div class="meta-row">命中 <b>' + (d.total ?? 0) + "</b> 条" + ((d.clauses || []).length ? " · 解析：" + (d.clauses || []).map((x) => badge(x, "tier")).join(" ") : "") + "</div>" +
    dataTable(["ID", "任务", "主机", "IP", "端口", "协议", "服务", "指纹", "来源", "状态", "操作"], rows, (a) =>
      "<tr><td>#" + a.assetId + "</td><td>#" + a.taskId + '</td><td class="mono"><b>' + esc(a.host) + '</b></td><td class="mono">' + esc(a.ip || "") + '</td><td class="mono">' + a.port + "</td><td>" + esc(a.protocol) + "</td><td>" + esc(a.service || "-") + '</td><td class="sub">' + esc(a.fingerprint || "-") + "</td><td>" + esc(a.source) + "</td><td>" + badge(a.status, a.status === "active" ? "st-completed" : "tier") + (a.inScope ? " " + badge("inScope", "tier") : "") +
      '</td><td class="ops"><button class="btn btn-sm btn-primary" data-aopen="' + a.taskId + '">任务工作台</button><button class="btn btn-sm btn-danger" data-adel="' + a.assetId + '">删除</button></td></tr>',
      "没有匹配资产") +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>企业资产范围（' + companies.length + '）</b><span class="hint">按企业维护授权资产范围；Agent 申请的范围为 pending，需人工批准</span><button class="btn btn-sm btn-primary" id="co-add">＋ 新增企业</button></div><div class="card-body">' +
    dataTable(["ID", "企业名称", "备注", "创建时间", "操作"], companies, (co) =>
      "<tr><td>#" + co.companyId + "</td><td><b>" + esc(co.companyName) + "</b></td><td>" + esc(co.remark || "") + '</td><td class="mono">' + esc(co.createTime || "") + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-coscope="' + co.companyId + '" data-coname="' + esc(co.companyName) + '">范围</button><button class="btn btn-sm" data-coedit="' + co.companyId + '" data-coname="' + esc(co.companyName) + '" data-coremark="' + esc(co.remark || "") + '">编辑</button><button class="btn btn-sm btn-danger" data-codel="' + co.companyId + '">删除</button></td></tr>',
      "还没有企业，点击「新增企业」并填写资产范围，Agent 查询资产时会按企业范围认领",
    ) +
    "</div></div>";
  const go = () => navigate("assets?q=" + encodeURIComponent(state.assetDsl || ""));

  const openCompanyModal = (co) => {
    const isEdit = !!co;
    openModal(
      isEdit ? "编辑企业 #" + co.companyId : "新增企业",
      '<div class="form-stack"><label>企业名称<input id="co-name" value="' + esc(isEdit ? co.companyName : "") + '"/></label>' +
        '<label>备注<input id="co-remark" value="' + esc(isEdit ? co.remark || "" : "") + '"/></label>' +
        '<div class="ops"><button class="btn btn-primary" id="co-save">保存</button></div></div>',
    );
    $("#co-save").onclick = async () => {
      try {
        const body = { companyName: $("#co-name").value.trim(), remark: $("#co-remark").value.trim() };
        if (!body.companyName) return toast("企业名称不能为空", "err");
        if (isEdit) {
          body.companyId = co.companyId;
          await api("/business/company", { method: "PUT", body });
        } else {
          await api("/business/company", { method: "POST", body });
        }
        toast("已保存");
        closeModal();
        go();
      } catch (e) {
        toast(e.message, "err");
      }
    };
  };

  const openCompanyScopes = async (cid, cname) => {
    const typeLabel = { domain: "域名", host: "主机", cidr: "网段", url: "URL" };
    const stateLabel = { approved: "已批准", pending: "待审批", rejected: "已拒绝" };
    const renderScopes = async () => {
      let list = [];
      try {
        const r = await api("/business/company/" + cid + "/scope");
        list = r.data || [];
      } catch (e) {
        toast(e.message, "err");
      }
      openModal(
        "企业资产范围 · " + cname,
        '<div class="form-grid" style="margin-bottom:8px">' +
          '<select id="cs-type"><option value="domain">domain 域名</option><option value="host">host 主机/IP</option><option value="cidr">cidr 网段</option><option value="url">url 地址</option></select>' +
          '<input id="cs-target" placeholder="范围目标，如 example.com"/><input id="cs-remark" placeholder="备注"/><button class="btn btn-primary btn-sm" id="cs-add">添加范围</button></div>' +
          dataTable(["ID", "目标", "类型", "状态", "来源", "备注", "操作"], list, (x) =>
            "<tr><td>#" + x.scopeId + '</td><td class="mono"><b>' + esc(x.target) + "</b></td><td>" + badge(typeLabel[x.scopeType] || x.scopeType, "tier") + "</td><td>" +
            badge(stateLabel[x.state] || x.state, x.state === "approved" ? "st-completed" : x.state === "pending" ? "st-paused" : "st-failed") + "</td><td>" + esc(x.source || "") + "</td><td>" + esc(x.remark || "") +
            '</td><td class="ops">' + (x.state === "pending" ? '<button class="btn btn-sm btn-primary" data-csapprove="' + x.scopeId + '">批准</button><button class="btn btn-sm btn-danger" data-csreject="' + x.scopeId + '">拒绝</button>' : "") + "</td></tr>",
            "暂无范围",
          ) +
          '<div class="ops" style="margin-top:8px"><button class="btn btn-sm btn-primary" id="cs-done">完成</button></div>',
        true,
      );
      $("#cs-add").onclick = async () => {
        try {
          const target = $("#cs-target").value.trim();
          if (!target) return toast("请填写范围目标", "err");
          await api("/business/company/" + cid + "/scope", { method: "POST", body: { target, scopeType: $("#cs-type").value, remark: $("#cs-remark").value.trim(), source: "manual" } });
          toast("范围已添加");
          await renderScopes();
        } catch (e) {
          toast(e.message, "err");
        }
      };
      $("#cs-done").onclick = () => {
        closeModal();
        go();
      };
      const modal = document.querySelector("#modal-root");
      if (modal) {
        modal.querySelectorAll("[data-csapprove]").forEach((b) => (b.onclick = async () => {
          try {
            await api("/business/company-scope/" + b.dataset.csapprove + "/approve", { method: "POST" });
            toast("已批准");
            await renderScopes();
          } catch (e) { toast(e.message, "err"); }
        }));
        modal.querySelectorAll("[data-csreject]").forEach((b) => (b.onclick = async () => {
          try {
            await api("/business/company-scope/" + b.dataset.csreject + "/reject", { method: "POST" });
            toast("已拒绝");
            await renderScopes();
          } catch (e) { toast(e.message, "err"); }
        }));
      }
    };
    await renderScopes();
  };

  if ($("#co-add")) $("#co-add").onclick = () => openCompanyModal(null);
  $("#as-search").onclick = () => { state.assetDsl = $("#as-dsl").value.trim(); go(); };
  $("#as-dsl").onkeydown = (ev) => { if (ev.key === "Enter") { state.assetDsl = $("#as-dsl").value.trim(); go(); } };
  $("#as-clear").onclick = () => { state.assetDsl = ""; go(); };
  el.querySelectorAll("[data-chip]").forEach((b) => (b.onclick = () => { state.assetDsl = b.dataset.chip; go(); }));
  $("#as-add").onclick = () => {
    openModal("新增资产", '<div class="form-stack"><div class="form-row"><input id="aa-task" placeholder="任务 ID" value="1" style="width:100px"/><input id="aa-host" placeholder="host"/><input id="aa-port" placeholder="port" style="width:90px"/><input id="aa-proto" placeholder="protocol" value="http" style="width:100px"/></div><div class="form-row"><input id="aa-svc" placeholder="service"/><input id="aa-fp" placeholder="fingerprint"/></div><button class="btn btn-primary" id="aa-save">保存</button></div>');
    $("#aa-save").onclick = async () => {
      try {
        await api("/business/task/" + (Number($("#aa-task").value) || 1) + "/assets", { method: "POST", body: { host: $("#aa-host").value.trim(), port: Number($("#aa-port").value) || 0, protocol: $("#aa-proto").value.trim(), service: $("#aa-svc").value.trim(), fingerprint: $("#aa-fp").value.trim() } });
        toast("资产已新增");
        closeModal();
        go();
      } catch (e) { toast(e.message, "err"); }
    };
  };
  $("#as-tree").onclick = async () => {
    try {
      const r = await api("/business/finding/asset-tree");
      const hosts = (r.data && r.data.hosts) || [];
      openModal("资产树（主机 → 资产 → 漏洞）", hosts.length ? hosts.map((h) => '<div class="card" style="margin-bottom:8px"><div class="card-head"><b>' + esc(h.host) + "</b>" + badge("资产 " + h.assetCount, "tier") + badge("漏洞 " + h.findingCount, h.findingCount ? "st-failed" : "tier") + '</div><div class="card-body">' + dataTable(["端口", "协议", "服务", "指纹"], h.assets, (a) => "<tr><td>" + a.port + "</td><td>" + esc(a.protocol) + "</td><td>" + esc(a.service || "-") + '</td><td class="sub">' + esc(a.fingerprint || "-") + "</td></tr>") + "</div></div>").join("") : '<div class="empty">暂无资产</div>', true);
    } catch (e) { toast(e.message, "err"); }
  };
  $("#as-export").onclick = async () => {
    try { await downloadWithAuth("/business/asset/export", "ruoyi-assets.csv"); toast("已导出"); } catch (e) { toast(e.message, "err"); }
  };
  $("#as-enrich").onclick = async () => {
    try {
      toast("正在解析缺失 IP 的域名资产…");
      const r = await api("/business/asset/enrich", { method: "POST", body: { limit: 20 } });
      toast(r.msg || "补全完成");
      go();
    } catch (e) { toast(e.message, "err"); }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d2 = btn.dataset;
    try {
      if (d2.coscope) await openCompanyScopes(d2.coscope, d2.coname || "");
      else if (d2.coedit) openCompanyModal({ companyId: Number(d2.coedit), companyName: d2.coname || "", remark: d2.coremark || "" });
      else if (d2.codel) {
        if (!confirm("确认删除该企业及其范围？")) return;
        await api("/business/company/" + d2.codel, { method: "DELETE" });
        toast("已删除");
        go();
      } else if (d2.aopen) await openWorkbench(d2.aopen);
      else if (d2.adel) {
        if (!confirm("确认删除该资产？")) return;
        await api("/business/asset/" + d2.adel, { method: "DELETE" });
        toast("已删除");
        go();
      }
    } catch (e) { toast(e.message, "err"); }
  };
};

views.scopes = async (el) => {
  const taskId = state.scopeTask;
  const [list, viol] = await Promise.all([
    api("/business/scope/list?taskId=" + encodeURIComponent(taskId)),
    api("/business/scope/violations/" + encodeURIComponent(taskId)),
  ]);
  const rows = list.data || [];
  const v = viol.data || { rows: [], count24h: 0 };
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>范围管理</b><div class="filters"><input id="s-task" value="' + esc(taskId) + '" style="width:90px" placeholder="任务 ID" /><button class="btn btn-sm" id="s-load">切换任务</button></div></div>' +
    '<div class="card-body"><div class="form-grid">' +
    '<input id="s-target" placeholder="范围目标，如 api.example.com / 10.0.0.0/24 / https://x" />' +
    '<select id="s-type"><option value="domain">domain</option><option value="host">host</option><option value="cidr">cidr</option><option value="url">url</option></select>' +
    '<select id="s-source"><option value="manual">manual（运营者登记，直接批准）</option><option value="agent">agent（Agent 申请，待审批）</option></select>' +
    '<button class="btn btn-primary" id="s-add">新增范围</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>范围清单</b><span class="hint">授权谓词：state=approved 且 source≠auto；Agent 申请默认 pending</span></div><div class="card-body">' +
    dataTable(["ID", "目标", "类型", "状态", "来源", "备注", "操作"], rows, (s) =>
      "<tr><td>" + s.scopeId + '</td><td class="mono">' + esc(s.target) + "</td><td>" + esc(s.scopeType) + "</td><td>" + badge(s.state, s.state === "approved" ? "st-completed" : s.state === "rejected" ? "st-failed" : "st-pending") + "</td><td>" + esc(s.source) + "</td><td>" + esc(s.remark) + '</td><td class="ops">' + (s.state === "pending" ? '<button class="btn btn-sm btn-primary" data-approve="' + s.scopeId + '">批准</button><button class="btn btn-sm btn-danger" data-reject="' + s.scopeId + '">拒绝</button>' : "") + '<button class="btn btn-sm" data-del="' + s.scopeId + '">删除</button></td></tr>',
    ) +
    '</div></div><div class="card"><div class="card-head"><b>越界记录（24h：' + (v.count24h ?? 0) + '）</b></div><div class="card-body">' +
    dataTable(["ID", "主机", "原因", "时间"], v.rows || [], (x) => "<tr><td>" + x.violationId + '</td><td class="mono">' + esc(x.host) + "</td><td>" + esc(x.reason) + '</td><td class="mono">' + esc(x.createTime) + "</td></tr>") +
    "</div></div>";
  $("#s-load").onclick = () => {
    state.scopeTask = $("#s-task").value.trim() || "1";
    navigate("scopes");
  };
  $("#s-add").onclick = async () => {
    try {
      const r = await api("/business/scope", { method: "POST", body: { taskId: Number(taskId), target: $("#s-target").value.trim(), scopeType: $("#s-type").value, source: $("#s-source").value } });
      toast("新增成功，状态：" + r.data.state);
      navigate("scopes");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    try {
      if (btn.dataset.approve) {
        await api("/business/scope/approve/" + btn.dataset.approve, { method: "PUT" });
        toast("审批通过");
        navigate("scopes");
      } else if (btn.dataset.reject) {
        await api("/business/scope/reject/" + btn.dataset.reject, { method: "PUT" });
        toast("已拒绝");
        navigate("scopes");
      } else if (btn.dataset.del) {
        await api("/business/scope/" + btn.dataset.del, { method: "DELETE" });
        toast("删除成功");
        navigate("scopes");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.intercept = async (el) => {
  const taskId = state.interceptTask;
  const [res, air] = await Promise.all([
    api("/business/intercept/list?taskId=" + encodeURIComponent(taskId)),
    api("/business/asset-intercept/rules").catch(() => ({ data: [] })),
  ]);
  const rows = res.data || [];
  const assetRules = Array.isArray(air.data) ? air.data : [];
  const RULE_TYPES = [
    ["domain_fuzzy", "域名（模糊，如 .gov.cn）"],
    ["domain_exact", "域名（精确）"],
    ["ip", "IP（精确）"],
    ["cidr", "CIDR 网段（如 10.0.0.0/8）"],
    ["url", "URL 包含"],
    ["keyword", "关键词"],
  ];
  const rtLabel = (t) => (RULE_TYPES.find((x) => x[0] === t) || [t, t])[1];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>拦截规则</b><div class="filters"><input id="i-task" value="' + esc(taskId) + '" style="width:90px" /><button class="btn btn-sm" id="i-load">切换任务</button></div></div><div class="card-body">' +
    dataTable(["ID", "规则名称", "类型", "模式", "动作", "内置", "启用", "操作"], rows, (r) =>
      "<tr><td>" + r.ruleId + "</td><td>" + esc(r.ruleName) + "</td><td>" + esc(r.ruleKind) + '</td><td class="mono">' + esc(r.pattern) + "</td><td>" + badge(r.action, r.action === "block" ? "sev-critical" : r.action === "ask" ? "sev-medium" : "badge") + "</td><td>" + (r.builtin ? "是" : "否") + "</td><td>" + (r.enabled ? "启用" : "停用") + '</td><td class="ops"><button class="btn btn-sm" data-toggle="' + r.ruleId + '" data-enabled="' + (r.enabled ? "0" : "1") + '">' + (r.enabled ? "停用" : "启用") + "</button>" + (r.builtin ? "" : '<button class="btn btn-sm btn-danger" data-del="' + r.ruleId + '">删除</button>') + "</td></tr>",
    ) +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>规则命中测试</b></div><div class="card-body"><div class="form-grid">' +
    '<select id="ic-kind"><option value="command">command（命令）</option><option value="http">http（请求）</option><option value="asset">asset（资产）</option></select>' +
    '<input id="ic-method" value="DELETE" placeholder="HTTP 方法（仅 http）" style="width:100px" />' +
    '<input id="ic-value" placeholder="命令文本 / URL / 资产主机" />' +
    '<button class="btn btn-primary" id="ic-check">检查</button></div><div id="ic-result" style="margin-top:12px"></div></div></div>' +
    '<div class="card" id="asset-intercept-section"><div class="card-head"><b>资产拦截（全局黑名单）</b><span class="hint">命中的域名 / IP / URL / 网段，不对其执行任何 HTTP 操作，也不允许资产入库；默认内置拦截政务（.gov/.gov.cn）与教育（.edu/.edu.cn）域名</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><select id="ai-type">' + RULE_TYPES.map(([v, l]) => '<option value="' + v + '">' + esc(l) + "</option>").join("") + '</select><input id="ai-pattern" placeholder="匹配内容，如 .gov.cn / example.com / 10.0.0.0/8"/><input id="ai-remark" placeholder="备注"/><button class="btn btn-primary btn-sm" id="ai-add">新建规则</button></div>' +
    dataTable(["ID", "类型", "匹配内容", "备注", "启用", "内置", "操作"], assetRules, (r) =>
      "<tr><td>#" + r.ruleId + "</td><td>" + esc(rtLabel(r.ruleType)) + '</td><td class="mono"><b>' + esc(r.pattern) + "</b></td><td>" + esc(r.remark || "") + "</td><td>" +
      (r.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + "</td><td>" + (r.builtin ? "是" : "否") +
      '</td><td class="ops"><button class="btn btn-sm" data-aienable="' + r.ruleId + '" data-en="' + (r.enabled ? "0" : "1") + '">' + (r.enabled ? "停用" : "启用") + "</button>" + (r.builtin ? "" : '<button class="btn btn-sm btn-danger" data-aidel="' + r.ruleId + '">删除</button>') + "</td></tr>",
      "暂无资产拦截规则",
    ) +
    '<div class="form-grid" style="margin-top:10px"><input id="ai-check-value" placeholder="输入域名 / URL / IP 测试是否被资产拦截"/><button class="btn btn-sm" id="ai-check">测试命中</button></div><div id="ai-check-out" style="margin-top:8px"></div>' +
    "</div></div>";
  $("#i-load").onclick = () => {
    state.interceptTask = $("#i-task").value.trim() || "1";
    navigate("intercept");
  };
  $("#ai-add").onclick = async () => {
    try {
      const pattern = $("#ai-pattern").value.trim();
      if (!pattern) return toast("请填写匹配内容", "err");
      await api("/business/asset-intercept/rule", { method: "POST", body: { ruleType: $("#ai-type").value, pattern, remark: $("#ai-remark").value.trim(), enabled: true } });
      toast("规则已新增");
      navigate("intercept");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#ai-check").onclick = async () => {
    try {
      const r = await api("/business/asset-intercept/check", { method: "POST", body: { value: $("#ai-check-value").value.trim() } });
      const dd = r.data || {};
      $("#ai-check-out").innerHTML = '<div class="meta-row">' + badge(dd.blocked ? "已拦截" : "放行", dd.blocked ? "st-failed" : "st-completed") + (dd.host ? badge("host " + dd.host, "tier") : "") + "</div>" + (dd.reason ? '<div class="banner banner-warn">' + esc(dd.reason) + "</div>" : "");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#ic-check").onclick = async () => {
    const kind = $("#ic-kind").value;
    const value = $("#ic-value").value;
    const body = { taskId: Number(taskId), kind };
    if (kind === "command") body.command = value;
    else if (kind === "http") {
      body.method = $("#ic-method").value;
      body.url = value;
    } else body.value = value;
    try {
      const r = await api("/business/intercept/check", { method: "POST", body });
      $("#ic-result").innerHTML = '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>";
    } catch (e) {
      toast(e.message, "err");
    }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    try {
      if (btn.dataset.aienable) {
        await api("/business/asset-intercept/changeStatus", { method: "PUT", body: { ruleId: Number(btn.dataset.aienable), enabled: btn.dataset.en === "1" } });
        toast("状态已更新");
        navigate("intercept");
      } else if (btn.dataset.aidel) {
        await api("/business/asset-intercept/rule/" + btn.dataset.aidel, { method: "DELETE" });
        toast("删除成功");
        navigate("intercept");
      } else if (btn.dataset.toggle) {
        await api("/business/intercept/changeStatus", { method: "PUT", body: { ruleId: Number(btn.dataset.toggle), enabled: btn.dataset.enabled === "1" } });
        toast("状态已更新");
        navigate("intercept");
      } else if (btn.dataset.del) {
        await api("/business/intercept/" + btn.dataset.del, { method: "DELETE" });
        toast("删除成功");
        navigate("intercept");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.reports = async (el) => {
  const res = await api("/business/report/list");
  const rows = res.data || [];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>生成中文报告</b><span class="hint">报告走 BabelTele report 中文自然语言豁免通道（NATURAL-ZH）；支持在线编辑与版本留痕</span></div>' +
    '<div class="card-body form-grid"><input id="r-task" value="1" placeholder="任务 ID" /><button class="btn btn-primary" id="r-gen">生成报告</button></div></div>' +
    '<div class="card"><div class="card-head"><b>报告列表</b></div><div class="card-body">' +
    dataTable(["ID", "标题", "风险等级", "漏洞数", "状态", "版本", "撰写人", "时间", "操作"], rows, (r) =>
      "<tr><td>" + r.reportId + "</td><td><b>" + esc(r.title) + "</b></td><td>" + badge(r.riskLevel, r.riskLevel === "高危" || r.riskLevel === "严重" ? "sev-high" : "badge") + "</td><td>" + r.findingCount + "</td><td>" + esc(r.status) + '</td><td>v' + (r.version ?? 1) + '</td><td>' + esc(r.createBy) + '</td><td class="mono">' + esc(r.createTime) + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-view="' + r.reportId + '">查看</button><button class="btn btn-sm" data-edit="' + r.reportId + '">在线编辑</button><button class="btn btn-sm" data-vers="' + r.reportId + '">版本</button><button class="btn btn-sm" data-export="' + r.reportId + '">Markdown</button><button class="btn btn-sm" data-docx="' + r.reportId + '" title="导出 Word 报告（每步含 HTTP 数据包与 Burp 风格截图）">Word 报告</button><button class="btn btn-sm" data-rhtml="' + r.reportId + '">HTML</button><button class="btn btn-sm" data-rpdf="' + r.reportId + '">PDF</button></td></tr>',
    ) +
    "</div></div>";
  $("#r-gen").onclick = async () => {
    try {
      toast("正在生成中文报告…");
      const r = await api("/business/report/generate", { method: "POST", body: { taskId: Number($("#r-task").value) } });
      toast("报告已生成 #" + r.data.reportId);
      navigate("reports");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  const openEdit = (rep) => {
    openModal(
      "在线编辑报告 #" + rep.reportId,
      '<div class="form-grid"><input id="re-title" value="' + esc(rep.title) + '" placeholder="标题"/><input id="re-risk" value="' + esc(rep.riskLevel || "") + '" placeholder="风险等级"/><select id="re-status"><option value="draft"' + (rep.status === "draft" ? " selected" : "") + '>draft</option><option value="published"' + (rep.status === "published" ? " selected" : "") + '>published</option></select></div>' +
        '<textarea id="re-content" rows="18" class="mono" style="margin-top:8px">' + esc(rep.content || "") + "</textarea>" +
        '<div class="ops" style="margin-top:8px"><button class="btn btn-primary" id="re-save">保存并生成新版本</button></div>',
      true,
    );
    $("#re-save").onclick = async () => {
      try {
        const r = await api("/business/report/" + rep.reportId, { method: "PUT", body: { title: $("#re-title").value.trim(), riskLevel: $("#re-risk").value.trim(), status: $("#re-status").value, content: $("#re-content").value } });
        toast(r.msg || "报告已保存");
        closeModal();
        navigate("reports");
      } catch (e) {
        toast(e.message, "err");
      }
    };
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    try {
      if (btn.dataset.view) {
        const r = await api("/business/report/" + btn.dataset.view);
        const rep = r.data.report || r.data;
        openModal(rep.title || r.data.title, '<div class="meta-row">' + badge("风险 " + (rep.riskLevel || r.data.riskLevel), "sev-high") + badge("漏洞 " + (rep.findingCount ?? r.data.findingCount), "tier") + badge(rep.status || r.data.status, "tier") + badge("v" + (rep.version ?? 1), "tier") + '</div><pre class="code md">' + esc(rep.content || r.data.content || "") + "</pre>", true);
      } else if (btn.dataset.edit) {
        const r = await api("/business/report/" + btn.dataset.edit);
        const rep = r.data.report || r.data;
        openEdit(rep);
      } else if (btn.dataset.vers) {
        const r = await api("/business/report/" + btn.dataset.vers + "/versions");
        const list = r.data || [];
        openModal(
          "报告 #" + btn.dataset.vers + " 版本历史",
          dataTable(["版本", "标题", "风险", "漏洞数", "作者", "时间", "操作"], list, (v) => "<tr><td>v" + v.version + "</td><td>" + esc(v.title) + "</td><td>" + esc(v.riskLevel || "") + "</td><td>" + (v.findingCount ?? 0) + "</td><td>" + esc(v.createBy || "") + '</td><td class="mono">' + esc(v.createTime || "") + '</td><td class="ops"><button class="btn btn-sm" data-vview="' + v.versionId + '">内容</button><button class="btn btn-sm" data-vdiff="' + v.version + '">对比当前</button><button class="btn btn-sm" data-vrestore="' + v.versionId + '">恢复</button></td></tr>', "暂无版本") +
            '<div id="ver-view" style="margin-top:8px"></div>',
          true,
        );
        const box = $("#modal-root");
        box.onclick = (e2) => {
          const b = e2.target.closest("button[data-vview]");
          const db = e2.target.closest("button[data-vdiff]");
          if (db) {
            api("/business/report/" + btn.dataset.vers + "/versions/diff?from=" + db.dataset.vdiff + "&to=current").then((r) => {
              const dd = r.data || {};
              const st = dd.stats || {};
              $("#ver-view").innerHTML = '<div class="meta-row" style="margin-bottom:6px">' + badge("+" + (st.added ?? 0), "st-completed") + badge("-" + (st.removed ?? 0), "st-failed") + badge("未变 " + (st.unchanged ?? 0), "tier") + '</div><pre class="code">' + (dd.lines || []).map((l) => esc((l.op === " " ? "  " : l.op + " ") + l.text)).join("\n") + "</pre>";
            }).catch((err) => toast(err.message, "err"));
            return;
          }
          if (!b) return;
          const item = list.find((x) => String(x.versionId) === b.dataset.vview);
          if (item) $("#ver-view").innerHTML = '<div class="ops" style="margin-bottom:6px"><button class="btn btn-sm btn-primary" data-vrestore="' + item.versionId + '">恢复此版本为草稿</button></div><pre class="code md">' + esc(item.content || "") + "</pre>";
          const rb = e2.target.closest("button[data-vrestore]");
          if (rb) {
            const ver = list.find((x) => String(x.versionId) === rb.dataset.vrestore);
            if (!ver) return;
            api("/business/report/" + btn.dataset.vers, { method: "PUT", body: { title: ver.title, content: ver.content, riskLevel: ver.riskLevel || "", status: "draft" } })
              .then((rr) => { toast(rr.msg || "已恢复为草稿"); closeModal(); navigate("reports"); })
              .catch((err) => toast(err.message, "err"));
          }
        };
      } else if (btn.dataset.export) {
        await downloadWithAuth("/business/report/export/" + btn.dataset.export, "ruoyi-report-" + btn.dataset.export + ".md");
        toast("报告已导出");
      } else if (btn.dataset.docx) {
        await downloadWithAuth("/business/report/export/" + btn.dataset.docx + "?format=docx", "ruoyi-report-" + btn.dataset.docx + ".docx");
        toast("已导出 Word 报告（含数据包与 Burp 风格截图）");
      } else if (btn.dataset.rhtml) {
        await downloadWithAuth("/business/report/export/" + btn.dataset.rhtml + "?format=html", "ruoyi-report-" + btn.dataset.rhtml + ".html");
        toast("报告已导出 HTML");
      } else if (btn.dataset.rpdf) {
        await downloadWithAuth("/business/report/export/" + btn.dataset.rpdf + "?format=pdf", "ruoyi-report-" + btn.dataset.rpdf + ".pdf");
        toast("已尝试导出 PDF（未安装 Chromium/wkhtmltopdf 时返回提示 JSON）");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};
}
