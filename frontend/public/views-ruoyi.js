// 原版信息架构补齐：发现 / LLM 录制 / 通知推送 / 系统配置（版本更新）/ Agent 全链路。
// 仅覆盖对应视图的渲染层，后端接口全部为真实实现。
export function registerRuoyiViews(ctx) {
  const { $, api, badge, dataTable, downloadWithAuth, esc, fmtTime, navigate, openFindingDetail, openModal, sevBadge, state, toast, views } = ctx;

  const pgHead = (title, sub) => '<div class="pg-head"><h1 class="pg-title">' + esc(title) + '</h1><p class="pg-sub">' + esc(sub) + "</p></div>";
  const stat = (label, num, sub, cls) =>
    '<div class="stat"><div class="stat-label">' + esc(label) + '</div><div class="stat-num' + (cls ? " " + cls : "") + '">' + num + "</div>" + (sub ? '<div class="stat-sub">' + sub + "</div>" : "") + "</div>";
  const opt = (v, cur, label) => '<option value="' + esc(v) + '"' + (String(cur || "") === String(v) ? " selected" : "") + ">" + esc(label) + "</option>";

  // ==================== 发现（对齐原版：统计卡 + 全部/按任务/按资产 + 检索/筛选/排序/导出） ====================
  const F_STATUS = { draft: "待处理", confirmed: "已确认", retested: "已复测", false_positive: "误报" };
  const F_SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const fStatusBadge = (s) => badge(F_STATUS[s] || s || "-", s === "false_positive" ? "st-failed" : s === "confirmed" || s === "retested" ? "st-completed" : "st-paused");

  views.findings = async (el, params = {}) => {
    if (params.finding) {
      await openFindingDetail(params.finding);
      state.findingDetail = null;
    }
    const ui = state.findingsUi || (state.findingsUi = { tab: "all", kw: "", severity: "", status: "", cwe: "", taskId: "", sort: "severity", page: 1, pageSize: 20 });

    const load = async () => {
      const [statsR, listR] = await Promise.all([
        api("/business/finding/stats").catch(() => ({ data: {} })),
        api("/business/finding/list?pageNum=1&pageSize=500").catch(() => ({ rows: [] })),
      ]);
      const stats = statsR.data || {};
      const all = listR.rows || [];
      const draftCount = all.filter((x) => x.status === "draft").length;
      const cwes = Array.from(new Set(all.map((x) => x.cwe).filter(Boolean))).sort();
      const tasks = Array.from(new Set(all.map((x) => x.taskId).filter((x) => x != null))).sort((a, b) => b - a);

      let rows = all.filter((x) => {
        if (ui.severity && x.severity !== ui.severity) return false;
        if (ui.status && x.status !== ui.status) return false;
        if (ui.cwe && x.cwe !== ui.cwe) return false;
        if (ui.taskId && String(x.taskId) !== String(ui.taskId)) return false;
        if (ui.kw) {
          const hay = [x.findingId, x.title, x.summary, x.detail, x.cwe, x.assetId, x.taskId, x.createBy].join(" ").toLowerCase();
          if (!hay.includes(ui.kw.toLowerCase())) return false;
        }
        return true;
      });
      if (ui.sort === "severity") rows = rows.slice().sort((a, b) => (F_SEV_RANK[a.severity] ?? 9) - (F_SEV_RANK[b.severity] ?? 9) || b.findingId - a.findingId);
      else if (ui.sort === "time") rows = rows.slice().sort((a, b) => String(b.updateTime || b.createTime || "").localeCompare(String(a.updateTime || a.createTime || "")));
      else if (ui.sort === "cvss") rows = rows.slice().sort((a, b) => Number(b.cvss || 0) - Number(a.cvss || 0));

      const pageSize = ui.pageSize || 20;
      const pages = Math.max(1, Math.ceil(rows.length / pageSize));
      if (ui.page > pages) ui.page = pages;
      const start = (ui.page - 1) * pageSize;
      const pageRows = rows.slice(start, start + pageSize);

      const tabs =
        '<div class="tabs">' +
        [["all", "全部发现"], ["task", "按任务分组"], ["asset", "按资产"]].map(([k, label]) =>
          '<button class="tab' + (ui.tab === k ? " active" : "") + '" data-fv-tab="' + k + '">' + label + "</button>",
        ).join("") +
        "</div>";

      const toolbar =
        '<div class="toolbar" style="flex-wrap:wrap;gap:8px;margin-bottom:10px">' +
        '<input id="fv-kw" placeholder="检索漏洞内容" value="' + esc(ui.kw) + '" style="flex:1;min-width:180px"/>' +
        '<select id="fv-sev">' + opt("", ui.severity, "全部严重") + ["critical", "high", "medium", "low", "info"].map((s) => opt(s, ui.severity, ctx.SEV_LABEL[s] || s)).join("") + "</select>" +
        '<select id="fv-status">' + opt("", ui.status, "全部状态") + ["draft", "confirmed", "retested", "false_positive"].map((s) => opt(s, ui.status, F_STATUS[s])).join("") + "</select>" +
        '<select id="fv-type">' + opt("", ui.cwe, "全部类型") + cwes.map((c) => opt(c, ui.cwe, c)).join("") + "</select>" +
        '<select id="fv-task">' + opt("", ui.taskId, "全部任务") + tasks.map((t) => opt(t, ui.taskId, "任务 #" + t)).join("") + "</select>" +
        '<select id="fv-sort">' + opt("severity", ui.sort, "按严重度") + opt("time", ui.sort, "按时间") + opt("cvss", ui.sort, "按 CVSS") + "</select>" +
        '<button class="btn btn-sm" id="fv-apply">筛选</button>' +
        '<button class="btn btn-sm" id="fv-tree">资产树</button>' +
        '<button class="btn btn-sm" id="fv-export">导出</button>' +
        "</div>";

      let body = "";
      if (ui.tab === "all") {
        body =
          dataTable(["严重度", "漏洞名称", "资产", "状态", "所属任务", "时间", "操作"], pageRows, (x) =>
            "<tr><td>" + sevBadge(x.severity) + "</td>" +
            '<td><b class="link" data-fdetail="' + x.findingId + '">' + esc(x.title) + '</b><div class="sub">' + esc((x.summary || "").slice(0, 90)) + "</div>" +
            '<div class="meta-row" style="margin-top:4px">' + badge(x.evidenceLevel || "-", "tier") + badge(x.cwe || "-", "tier") + badge("CVSS " + (x.cvss ?? 0), "tier") + "</div></td>" +
            '<td class="mono">#' + (x.assetId ?? 0) + "</td><td>" + fStatusBadge(x.status) + "</td><td>#" + x.taskId + '</td><td class="mono">' + esc(fmtTime(x.updateTime || x.createTime)) + "</td>" +
            '<td class="ops"><button class="btn btn-sm" data-fretest="' + x.findingId + '">复测</button><button class="btn btn-sm btn-primary" data-fdetail="' + x.findingId + '">详情</button><button class="btn btn-sm" data-fdeepen="' + x.findingId + '">深入</button><button class="btn btn-sm" data-fmd="' + x.findingId + '">MD</button><button class="btn btn-sm" data-fdocx="' + x.findingId + '">Word</button><button class="btn btn-sm btn-danger" data-fdel="' + x.findingId + '">删除</button></td></tr>',
            "没有匹配的漏洞",
          ) +
          '<div class="ops" style="margin-top:8px;justify-content:flex-end"><button class="btn btn-sm" id="fv-prev"' + (ui.page <= 1 ? " disabled" : "") + '>上一页</button><span class="hint">' + (rows.length ? start + 1 + "–" + Math.min(start + pageSize, rows.length) : "0") + " / " + rows.length + "（第 " + ui.page + " / " + pages + " 页）</span>" +
          '<button class="btn btn-sm" id="fv-next"' + (ui.page >= pages ? " disabled" : "") + ">下一页</button></div>";
      } else {
        const keyOf = ui.tab === "task" ? (x) => x.taskId : (x) => x.assetId;
        const groups = new Map();
        rows.forEach((x) => {
          const k = keyOf(x);
          if (!groups.has(k)) groups.set(k, []);
          groups.get(k).push(x);
        });
        const keys = Array.from(groups.keys()).sort((a, b) => Number(b) - Number(a));
        body = keys.length
          ? keys.map((k) => {
              const list = groups.get(k);
              const cnt = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
              list.forEach((x) => { cnt[x.severity] = (cnt[x.severity] || 0) + 1; });
              return (
                '<div class="card" style="margin-bottom:8px"><div class="card-head"><b>' + (ui.tab === "task" ? "任务 #" + k : "资产 #" + k) + "</b>" +
                '<span class="meta-row">' + badge(list.length + " 条", "tier") +
                ["critical", "high", "medium", "low", "info"].filter((s) => cnt[s]).map((s) => sevBadge(s) + '<span class="sub"> ' + cnt[s] + "</span>").join(" ") + "</span></div><div class='card-body'>" +
                dataTable(["严重度", "漏洞标题", "状态", "CWE", "操作"], list, (x) =>
                  "<tr><td>" + sevBadge(x.severity) + '</td><td><b class="link" data-fdetail="' + x.findingId + '">' + esc(x.title) + "</b></td><td>" + fStatusBadge(x.status) + "</td><td>" + esc(x.cwe || "-") + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-fdetail="' + x.findingId + '">详情</button><button class="btn btn-sm" data-fretest="' + x.findingId + '">复测</button></td></tr>',
                ) +
                "</div></div>"
              );
            }).join("")
          : '<div class="empty">没有匹配的漏洞</div>';
      }

      el.innerHTML =
        pgHead("发现", "跨任务漏洞汇总") +
        '<div style="display:flex;justify-content:flex-end;margin-bottom:10px">' + tabs + "</div>" +
        '<div class="stat-grid" style="grid-template-columns:repeat(6,minmax(0,1fr))">' +
        stat("发现总数", Number(stats.total ?? all.length).toLocaleString("en-US"), "") +
        stat("待处理", draftCount, "", "") +
        stat("严重", Number(stats.critical ?? 0), "", "") +
        stat("高危", Number(stats.high ?? 0), "") +
        stat("中危", Number(stats.medium ?? 0), "") +
        stat("低危", Number(stats.low ?? 0), "") +
        "</div>" +
        '<div class="card"><div class="card-body">' + toolbar + body + "</div></div>";

      // 事件
      el.querySelectorAll("[data-fv-tab]").forEach((b) => {
        b.onclick = () => { ui.tab = b.dataset.fvTab; ui.page = 1; load(); };
      });
      const readFilters = () => {
        ui.kw = ($("#fv-kw") || {}).value ? $("#fv-kw").value.trim() : ui.kw;
        ui.severity = $("#fv-sev").value;
        ui.status = $("#fv-status").value;
        ui.cwe = $("#fv-type").value;
        ui.taskId = $("#fv-task").value;
        ui.sort = $("#fv-sort").value;
        ui.page = 1;
      };
      $("#fv-apply").onclick = () => { readFilters(); load(); };
      ["fv-sev", "fv-status", "fv-type", "fv-task", "fv-sort"].forEach((id) => { const n = $("#" + id); if (n) n.onchange = () => { readFilters(); load(); }; });
      $("#fv-kw").onkeydown = (ev) => { if (ev.key === "Enter") { readFilters(); load(); } };
      if ($("#fv-prev")) $("#fv-prev").onclick = () => { ui.page = Math.max(1, ui.page - 1); load(); };
      if ($("#fv-next")) $("#fv-next").onclick = () => { ui.page += 1; load(); };
      $("#fv-tree").onclick = async () => {
        const tid = ui.taskId;
        try {
          const r = await api("/business/finding/asset-tree" + (tid ? "?taskId=" + encodeURIComponent(tid) : ""));
          const hosts = (r.data && r.data.hosts) || [];
          openModal("漏洞资产树", hosts.length ? hosts.map((h) =>
            '<div class="card" style="margin-bottom:8px"><div class="card-head"><b>' + esc(h.host) + "</b>" + badge("资产 " + h.assetCount, "tier") + badge("漏洞 " + h.findingCount, h.findingCount ? "st-failed" : "tier") + '</div><div class="card-body">' +
            dataTable(["端口", "协议", "服务", "指纹"], h.assets, (a) => "<tr><td>" + a.port + "</td><td>" + esc(a.protocol) + "</td><td>" + esc(a.service || "-") + '</td><td class="sub">' + esc(a.fingerprint || "-") + "</td></tr>") +
            (h.findings.length ? '<div class="meta-row" style="margin-top:6px">' + h.findings.map((x) => '<button class="btn btn-sm" data-fdetail="' + x.findingId + '">' + sevBadge(x.severity) + " #" + x.findingId + " " + esc(x.title) + "</button>").join(" ") + "</div>" : "") +
            "</div></div>").join("") : '<div class="empty">暂无资产</div>', true);
          const modal = $("#modal-root");
          modal.onclick = (ev) => {
            const b = ev.target.closest("button[data-fdetail]");
            if (b) { ctx.closeModal(); openFindingDetail(b.dataset.fdetail); }
          };
        } catch (e) { toast(e.message, "err"); }
      };
      $("#fv-export").onclick = async () => {
        try {
          await downloadWithAuth("/business/finding/export-zip" + (ui.taskId ? "?taskId=" + encodeURIComponent(ui.taskId) : ""), "ruoyi-findings.zip");
          toast("已导出 Word zip");
        } catch (e) { toast(e.message, "err"); }
      };
      el.onclick = async (ev) => {
        const btn = ev.target.closest("[data-fdetail], button[data-fdeepen], button[data-fmd], button[data-fdocx], button[data-fdel], button[data-fretest]");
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
          if (d.fdel) {
            if (!confirm("确认删除该漏洞？删除后不可恢复")) return;
            const r = await api("/business/finding/" + d.fdel, { method: "DELETE" });
            toast(r.msg || "已删除");
            return load();
          }
          if (d.fretest) {
            const cur = all.find((x) => String(x.findingId) === String(d.fretest)) || {};
            openModal(
              "漏洞复测 · #" + d.fretest,
              '<div class="form-stack">' +
                '<label>复测状态<select id="fr-status">' + ["draft", "confirmed", "retested", "false_positive"].map((s) => opt(s, cur.status || "confirmed", F_STATUS[s])).join("") + "</select></label>" +
                '<label>证据等级<select id="fr-level">' + ["L1", "L2", "L3", "L4"].map((s) => opt(s, cur.evidenceLevel || "L2", s)).join("") + "</select></label>" +
                '<p class="hint">复测会更新漏洞状态与证据等级；如需真实重放验证请在漏洞详情中使用「自动复测」。</p>' +
                '<div class="ops"><button class="btn btn-primary" id="fr-save">保存复测结果</button></div></div>',
              true,
            );
            $("#fr-save").onclick = async () => {
              try {
                const r = await api("/business/finding/retest", { method: "PUT", body: { findingId: Number(d.fretest), status: $("#fr-status").value, evidenceLevel: $("#fr-level").value } });
                toast(r.msg || "复测结果已更新");
                ctx.closeModal();
                load();
              } catch (e) { toast(e.message, "err"); }
            };
          }
        } catch (e) { toast(e.message, "err"); }
      };
    };
    await load();
  };

  // ==================== LLM 录制（对齐原版：Session/Model 搜索、删除任务对话、分页、自动刷新） ====================
  views.llmrecords = async (el) => {
    const ui = state.llmRecUi || (state.llmRecUi = { taskId: "", kw: "", model: "", mode: "all", pageSize: 50, page: 1, auto: false });
    if (state.llmRecTimer) { clearInterval(state.llmRecTimer); state.llmRecTimer = null; }

    const load = async () => {
      if (state.llmRecTimer) { clearInterval(state.llmRecTimer); state.llmRecTimer = null; }
      if (!el.isConnected) return;
      const qs = new URLSearchParams();
      qs.set("page", String(ui.page));
      qs.set("pageSize", String(ui.pageSize));
      qs.set("raw", "1");
      if (ui.taskId) qs.set("taskId", ui.taskId);
      if (ui.kw) qs.set("keyword", ui.kw);
      if (ui.mode === "failed") qs.set("failed", "1");
      const [tasksRes, recRes] = await Promise.all([
        api("/business/task/list?pageSize=200").catch(() => ({ rows: [] })),
        api("/business/llm/records?" + qs.toString()).catch(() => ({ data: {} })),
      ]);
      const tasks = tasksRes.rows || [];
      const payload = recRes.data || {};
      let rows = Array.isArray(payload) ? payload : payload.rows || [];
      const total = Array.isArray(payload) ? rows.length : payload.total || 0;
      if (ui.model) {
        const m = ui.model.toLowerCase();
        rows = rows.filter((r) => String(r.model || "").toLowerCase().includes(m));
      }
      const pages = Math.max(1, Math.ceil(total / ui.pageSize));
      const from = total ? (ui.page - 1) * ui.pageSize + 1 : 0;
      const to = Math.min(ui.page * ui.pageSize, total);

      el.innerHTML =
        pgHead("LLM 录制", "每次模型调用的请求 / 响应录制（按任务筛选，可查看原始请求与响应）") +
        '<div class="card"><div class="card-body">' +
        '<div class="toolbar" style="flex-wrap:wrap;gap:8px;margin-bottom:10px">' +
        '<input id="lr-kw" placeholder="搜索 Session ID / Worker / 错误…" value="' + esc(ui.kw) + '" style="min-width:200px"/>' +
        '<input id="lr-model" placeholder="Model" value="' + esc(ui.model) + '" style="width:150px"/>' +
        '<select id="lr-task" style="min-width:200px"><option value="">选择任务…</option>' + tasks.map((t) => '<option value="' + t.taskId + '"' + (String(ui.taskId) === String(t.taskId) ? " selected" : "") + ">#" + t.taskId + " " + esc((t.taskName || "").slice(0, 26)) + "</option>").join("") + "</select>" +
        '<button class="btn btn-sm btn-danger" id="lr-delchat"' + (ui.taskId ? "" : " disabled title=\"先选择任务\"") + ">删除任务对话</button>" +
        '<select id="lr-size">' + [20, 50, 100].map((n) => opt(n, ui.pageSize, n + " / 页")).join("") + "</select>" +
        '<label class="sub" style="display:inline-flex;align-items:center;gap:6px"><input type="checkbox" id="lr-auto"' + (ui.auto ? " checked" : "") + "/> 自动刷新</label>" +
        '<select id="lr-mode">' + opt("all", ui.mode, "全部") + opt("failed", ui.mode, "仅失败") + "</select>" +
        '<button class="btn btn-sm btn-primary" id="lr-refresh">刷新</button>' +
        '<span class="sub" style="margin-left:auto">共 ' + total + " 条</span></div>" +
        '<div class="toolbar" style="justify-content:flex-end;margin-bottom:6px"><span class="sub">' + from + "–" + to + " / " + total + "</span>" +
        '<button class="btn btn-sm" id="lr-prev"' + (ui.page <= 1 ? " disabled" : "") + '>‹</button><span class="sub">' + ui.page + " / " + pages + '</span><button class="btn btn-sm" id="lr-next"' + (ui.page >= pages ? " disabled" : "") + ">›</button></div>" +
        dataTable(["时间", "任务", "Worker", "Profile", "Model", "延迟", "Tokens", "状态", "操作"], rows, (r) =>
          '<tr><td class="mono">' + esc(fmtTime(r.createTime)) + "</td><td>" + (r.taskId ? "#" + r.taskId : "-") + "</td><td>" + esc(r.agent || "-") + "</td><td>" + esc(r.profileName || "-") + '</td><td class="mono">' + esc(r.model || "-") + "</td><td>" + (r.latencyMs ?? 0) + "ms</td><td>" + (r.totalTokens ?? 0) + "</td><td>" + badge(r.status || "-", r.status === "success" ? "st-completed" : "st-failed") +
          '</td><td class="ops"><button class="btn btn-sm" data-lrview="' + r.callId + '">查看</button></td></tr>', "暂无 LLM 调用记录") +
        "</div></div>";

      const byId = new Map(rows.map((r) => [String(r.callId), r]));
      const applyInputs = () => {
        ui.kw = $("#lr-kw").value.trim();
        ui.model = $("#lr-model").value.trim();
        ui.taskId = $("#lr-task").value;
        ui.mode = $("#lr-mode").value;
        ui.pageSize = Number($("#lr-size").value) || 50;
        ui.auto = $("#lr-auto").checked;
        ui.page = 1;
      };
      $("#lr-refresh").onclick = () => { applyInputs(); load(); };
      $("#lr-task").onchange = () => { applyInputs(); load(); };
      $("#lr-mode").onchange = () => { applyInputs(); load(); };
      $("#lr-size").onchange = () => { applyInputs(); load(); };
      $("#lr-kw").onkeydown = (ev) => { if (ev.key === "Enter") { applyInputs(); load(); } };
      $("#lr-model").onkeydown = (ev) => { if (ev.key === "Enter") { applyInputs(); load(); } };
      $("#lr-auto").onchange = () => {
        ui.auto = $("#lr-auto").checked;
        ui.kw = $("#lr-kw").value.trim();
        ui.model = $("#lr-model").value.trim();
        if (ui.auto) state.llmRecTimer = setInterval(() => { if (el.isConnected) load(); else { clearInterval(state.llmRecTimer); state.llmRecTimer = null; } }, 5000);
        else if (state.llmRecTimer) { clearInterval(state.llmRecTimer); state.llmRecTimer = null; }
      };
      $("#lr-prev").onclick = () => { applyInputs(); ui.page = Math.max(1, ui.page - 1); load(); };
      $("#lr-next").onclick = () => { applyInputs(); ui.page = Math.min(pages, ui.page + 1); load(); };
      $("#lr-delchat").onclick = async () => {
        if (!ui.taskId) return toast("先选择任务", "err");
        if (!confirm("确认删除任务 #" + ui.taskId + " 的全部对话（会话与消息）？该操作不可恢复")) return;
        try {
          const r = await api("/business/llm/records/delete-task-chat", { method: "POST", body: { taskId: Number(ui.taskId) } });
          toast(r.msg || "已删除任务对话");
          load();
        } catch (e) { toast(e.message, "err"); }
      };
      el.onclick = (ev) => {
        const b = ev.target.closest("button[data-lrview]");
        if (!b) return;
        const r = byId.get(String(b.dataset.lrview)) || {};
        const pretty = (s) => { try { return JSON.stringify(typeof s === "string" ? JSON.parse(s) : s, null, 2); } catch { return String(s || ""); } };
        openModal("LLM 录制 · #" + r.callId + " · " + (r.agent || ""),
          '<div class="meta-row">' + badge("任务 #" + (r.taskId ?? 0), "tier") + badge(r.profileName || "-", "tier") + badge(r.model || "-", "tier") + badge(r.status || "-", r.status === "success" ? "st-completed" : "st-failed") + badge("延迟 " + (r.latencyMs ?? 0) + "ms", "tier") + badge("Tokens " + (r.totalTokens ?? 0), "tier") + "</div>" +
          (r.error ? '<div class="banner banner-warn">' + esc(r.error) + "</div>" : "") +
          '<h4>请求（request）</h4><pre class="code" style="max-height:30vh;overflow:auto">' + esc(pretty(r.requestJson) || "(未录制)") + "</pre>" +
          '<h4>响应（response）</h4><pre class="code" style="max-height:30vh;overflow:auto">' + esc(pretty(r.responseJson) || "(未录制)") + "</pre>", true);
      };
      if (ui.auto) state.llmRecTimer = setInterval(() => { if (el.isConnected) load(); else { clearInterval(state.llmRecTimer); state.llmRecTimer = null; } }, 5000);
    };
    await load();
  };

  // ==================== 通知推送（对齐原版：总开关 + 5 统计卡 + 渠道/投递记录 Tab + 添加渠道卡片） ====================
  views.notify = async (el) => {
    const ui = state.notifyUi || (state.notifyUi = { tab: "channels" });
    const load = async () => {
      const [metaR, setR, chR, delR] = await Promise.all([
        api("/business/notify/meta").catch(() => ({ data: {} })),
        api("/business/notify/settings").catch(() => ({ data: {} })),
        api("/business/notify/channel/list").catch(() => ({ data: [] })),
        api("/business/notify/delivery/list?limit=200").catch(() => ({ data: [] })),
      ]);
      const meta = metaR.data || {};
      const st = setR.data || {};
      const kinds = meta.kinds || [];
      const chs = chR.data || [];
      const dels = Array.isArray(delR.data) ? delR.data : [];
      const stats = meta.stats || {};
      const d = new Date();
      const ymd = d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
      const pendingStates = ["pending", "queued", "retry", "waiting"];
      const failedStates = (s) => String(s || "").toLowerCase().includes("fail");
      const todayDelivered = dels.filter((x) => String(x.createTime || "").startsWith(ymd) && !failedStates(x.status) && !pendingStates.includes(String(x.status || "").toLowerCase())).length;
      const pending = dels.filter((x) => pendingStates.includes(String(x.status || "").toLowerCase()));
      const failed = dels.filter((x) => failedStates(x.status)).length;
      const oldest = pending.map((x) => String(x.createTime || "")).filter(Boolean).sort()[0] || "—";
      const enabled = st.enabled !== false;

      const kindFields = (k) => {
        const found = kinds.find((x) => x.kind === k) || {};
        return found.fields || [];
      };
      const chCards = chs.map((c) => {
        const cfg = c.config && typeof c.config === "object" ? c.config : {};
        return (
          '<div class="card" style="margin:0"><div class="card-head"><b>' + esc(c.name) + "</b>" + badge(c.kind, "tier") + (c.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + "</div>" +
          '<div class="card-body"><div class="sub mono">' + esc(JSON.stringify(cfg).slice(0, 120)) + '</div><div class="meta-row" style="margin-top:6px">' + badge("最小间隔 " + (c.minIntervalS ?? 0) + "s", "tier") + badge(esc(c.createTime || ""), "tier") + "</div>" +
          '<div class="ops" style="margin-top:8px"><button class="btn btn-sm" data-nttest="' + c.channelId + '">测试</button><button class="btn btn-sm btn-danger" data-ntdel="' + c.channelId + '">删除</button></div></div></div>'
        );
      }).join("");

      el.innerHTML =
        '<div style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px">' +
        pgHead("通知推送", "发现漏洞时推送到钉钉 / 飞书 / 企业微信等渠道 · 每个渠道可独立设推送时机与过滤规则") +
        '<label style="display:inline-flex;align-items:center;gap:8px;white-space:nowrap;margin-top:6px"><span class="sub">总开关</span><input type="checkbox" id="nt-global"' + (enabled ? " checked" : "") + ' style="width:38px;height:20px"/></label>' +
        "</div>" +
        '<div class="stat-grid" style="grid-template-columns:repeat(5,minmax(0,1fr))">' +
        stat("渠道", (stats.enabled ?? chs.filter((c) => c.enabled).length) + " / " + (stats.channels ?? chs.length), "启用 / 总数") +
        stat("今日送达", todayDelivered, "") +
        stat("待发送", pending.length, "") +
        stat("失败", stats.failed ?? failed, "") +
        stat("最久积压", esc(oldest), "") +
        "</div>" +
        '<div class="card"><div class="card-head"><b>全局设置</b><span class="hint">回链地址与汇总周期；关闭总开关后不再派发新通知</span></div><div class="card-body">' +
        '<div class="form-grid">' +
        '<label>回链地址<input id="nt-base" value="' + esc(st.publicBaseUrl || "") + '" placeholder="https://ruoyi.example.com"/></label>' +
        '<label>汇总周期（分钟）<input id="nt-digest" value="' + esc(String(st.digestIntervalMin ?? 30)) + '"/></label>' +
        '<div style="align-self:end"><button class="btn btn-primary btn-sm" id="nt-save">保存全局设置</button></div></div>' +
        '<p class="hint">消息里「查看详情」按钮指向的地址。留空则不带按钮。仅对「汇总」模式的渠道生效。</p></div></div>' +
        '<div class="tabs" style="margin:6px 0 10px"><button class="tab' + (ui.tab === "channels" ? " active" : "") + '" data-nt-tab="channels">渠道</button><button class="tab' + (ui.tab === "deliveries" ? " active" : "") + '" data-nt-tab="deliveries">投递记录</button></div>' +
        (ui.tab === "channels"
          ? '<div class="hu-grid">' +
            chCards +
            '<button type="button" class="hu-card" id="nt-add-card" style="border-style:dashed;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:120px;cursor:pointer"><div style="font-size:22px;line-height:1">＋</div><div class="hu-card-note">添加渠道</div></button>' +
            "</div>"
          : '<div class="card"><div class="card-head"><b>投递记录（最近 ' + dels.length + ' 条）</b></div><div class="card-body">' +
            dataTable(["ID", "渠道", "任务", "标题", "状态", "错误", "时间", "操作"], dels, (x) =>
              "<tr><td>#" + x.deliveryId + "</td><td>#" + x.channelId + "</td><td>#" + (x.taskId ?? 0) + "</td><td>" + esc((x.title || "").slice(0, 40)) + "</td><td>" + badge(x.status || "", failedStates(x.status) ? "st-failed" : "st-completed") + '</td><td class="sub">' + esc((x.error || "").slice(0, 60)) + '</td><td class="mono">' + esc(x.createTime || "") + '</td><td class="ops"><button class="btn btn-sm" data-ntretry="' + x.deliveryId + '">重试</button></td></tr>', "暂无投递记录") +
            "</div></div>") +
        '<div class="hint" style="margin-top:8px">' + esc(meta.rateLimitNote || "") + "</div>";

      const saveSettings = async (patch) => {
        try {
          await api("/business/notify/settings", {
            method: "PUT",
            body: { enabled: $("#nt-global") ? $("#nt-global").checked : enabled, publicBaseUrl: $("#nt-base") ? $("#nt-base").value.trim() : st.publicBaseUrl || "", digestIntervalMin: $("#nt-digest") ? Number($("#nt-digest").value) || 30 : st.digestIntervalMin ?? 30, ...patch },
          });
          toast("通知推送设置已保存");
          load();
        } catch (e) { toast(e.message, "err"); }
      };
      $("#nt-save").onclick = () => saveSettings({});
      $("#nt-global").onchange = () => saveSettings({});
      el.querySelectorAll("[data-nt-tab]").forEach((b) => {
        b.onclick = () => { ui.tab = b.dataset.ntTab; load(); };
      });
      const addBtn = $("#nt-add-card");
      if (addBtn) addBtn.onclick = () => {
        openModal(
          "添加通知渠道",
          '<div class="form-stack">' +
            '<label>渠道名称<input id="nt-name" placeholder="如 安全告警群"/></label>' +
            '<label>渠道类型<select id="nt-kind">' + kinds.map((k) => '<option value="' + esc(k.kind) + '">' + esc((k.label || k.kind) + "（" + (k.fields || []).join(", ") + "）") + "</option>").join("") + "</select></label>" +
            '<label>配置 JSON<textarea id="nt-cfg" rows="4" class="mono" placeholder=\'{"url":"https://..."}\'></textarea></label>' +
            '<label>最小发送间隔（秒）<input id="nt-interval" value="0"/></label>' +
            '<p class="hint" id="nt-kind-hint"></p>' +
            '<div class="ops"><button class="btn btn-primary" id="nt-add">保存渠道</button></div></div>',
          true,
        );
        const hint = () => {
          const k = $("#nt-kind").value;
          const fields = kindFields(k);
          const sample = {};
          fields.forEach((f) => { sample[f] = f === "smtpPort" ? 465 : "https://example.com/hook"; });
          $("#nt-kind-hint").textContent = "字段：" + (fields.join(", ") || "-") + "；示例：" + JSON.stringify(sample);
        };
        $("#nt-kind").onchange = hint;
        hint();
        $("#nt-add").onclick = async () => {
          try {
            let cfg = {};
            try { cfg = JSON.parse($("#nt-cfg").value.trim() || "{}"); } catch { return toast("配置 JSON 格式错误", "err"); }
            if (!Object.keys(cfg).length) return toast("请填写配置 JSON", "err");
            await api("/business/notify/channel", { method: "POST", body: { name: $("#nt-name").value.trim() || $("#nt-kind").value, kind: $("#nt-kind").value, config: cfg, minIntervalS: Number($("#nt-interval").value) || 0 } });
            toast("渠道已添加");
            ctx.closeModal();
            load();
          } catch (e) { toast(e.message, "err"); }
        };
      };
      el.onclick = async (ev) => {
        const b = ev.target.closest("button");
        if (!b) return;
        try {
          if (b.dataset.ntdel) { if (!confirm("确认删除该渠道？")) return; await api("/business/notify/channel/" + b.dataset.ntdel, { method: "DELETE" }); toast("删除成功"); return load(); }
          if (b.dataset.nttest) { const r = await api("/business/notify/channel/" + b.dataset.nttest + "/test", { method: "POST", body: {} }); toast("测试结果：" + (r.data && (r.data.status || r.msg) || "已发送")); return; }
          if (b.dataset.ntretry) { await api("/business/notify/delivery/" + b.dataset.ntretry + "/retry", { method: "POST", body: {} }); toast("已重试"); return load(); }
        } catch (e) { toast(e.message, "err"); }
      };
    };
    await load();
  };

  // ==================== 系统配置：补齐原版「版本更新」卡片 ====================
  if (views.settings) {
    const origSettings = views.settings;
    views.settings = async (el, params) => {
      await origSettings(el, params);
      try {
        const full = await api("/business/settings/full").catch(() => ({ data: {} }));
        const items = (full.data && full.data.items) || [];
        const val = (k) => { const it = items.find((x) => x.key === k); return it ? it.value || "" : ""; };
        const grid = el.querySelector(".settings-grid") || el;
        const card = document.createElement("div");
        card.className = "card";
        card.id = "set-version-card";
        card.style.gridColumn = "1 / -1";
        card.innerHTML =
          '<div class="card-head"><b>版本与更新</b><span class="hint">从 GitHub 检查并安装新版本。更新会重启程序，正在运行的任务会被中断。</span></div>' +
          '<div class="card-body form-stack">' +
          '<label>更新专用代理<input id="upd-proxy" value="' + esc(val("biz.update.proxy")) + '" placeholder="http://127.0.0.1:7890 或 socks5://host:1080（留空=跟随回退链）"/></label>' +
          '<div class="ops"><button class="btn btn-sm" id="upd-proxy-test">测试</button><button class="btn btn-sm" id="upd-proxy-save">保存</button></div>' +
          '<label>下载镜像候选<input id="upd-mirror" value="' + esc(val("biz.update.mirror")) + '" placeholder="https://gh-proxy.com,https://ghproxy.net（逗号分隔，可留空）"/></label>' +
          '<div class="ops"><button class="btn btn-sm" id="upd-mirror-save">保存</button></div>' +
          '<div class="meta-row" id="upd-cur">' + badge("当前版本 " + (ctx.state.version || "dev"), "tier") + "</div>" +
          '<div class="ops"><button class="btn btn-sm" id="upd-check">检查更新</button><button class="btn btn-sm btn-primary" id="upd-apply" disabled>立即更新</button></div>' +
          '<div id="upd-out"></div>' +
          "</div>";
        grid.insertBefore(card, grid.firstChild);
        let last = null;
        const saveKey = async (key, v) => {
          try {
            const r = await api("/business/settings", { method: "PUT", body: { items: { [key]: v } } });
            toast(r.msg || "已保存");
          } catch (e) { toast(e.message, "err"); }
        };
        $("#upd-proxy-save").onclick = () => saveKey("biz.update.proxy", $("#upd-proxy").value.trim());
        $("#upd-mirror-save").onclick = () => saveKey("biz.update.mirror", $("#upd-mirror").value.trim());
        $("#upd-proxy-test").onclick = async () => {
          const proxyUrl = $("#upd-proxy").value.trim();
          if (!proxyUrl) return toast("请先填写代理地址", "err");
          try {
            const r = await api("/business/update/proxy-test", { method: "POST", body: { proxyUrl } });
            const d = r.data || {};
            $("#upd-out").innerHTML = '<div class="banner ' + (d.ok ? "banner-ok" : "banner-warn") + '">' + esc(d.ok ? "代理可达，延迟 " + d.latencyMs + "ms" : "代理不可达：" + (d.detail || "")) + "</div>";
          } catch (e) { toast(e.message, "err"); }
        };
        $("#upd-check").onclick = async () => {
          try {
            $("#upd-out").innerHTML = '<div class="loading">检查中…</div>';
            const r = await api("/business/update/check");
            last = r.data || {};
            $("#upd-cur").innerHTML = badge("当前版本 " + (last.currentVersion || "-"), "tier") + badge("最新版本 " + (last.latestVersion || "-"), "tier") + badge(last.updateAvailable ? "有可用更新" : "已是最新", last.updateAvailable ? "st-completed" : "tier");
            $("#upd-out").innerHTML = last.updateAvailable
              ? '<div class="banner banner-ok">发现新版本 ' + esc(last.latestVersion || "") + "，点击「立即更新」下载并安装</div>"
              : '<div class="banner banner-warn">' + esc(last.configured === false ? (last.note || "未配置更新源 RUOYI_UPDATE_URL") : "当前已是最新版本") + "</div>";
            $("#upd-apply").disabled = !last.updateAvailable;
          } catch (e) {
            $("#upd-out").innerHTML = '<div class="banner banner-warn">' + esc("检查更新失败：" + e.message) + "</div>";
          }
        };
        $("#upd-apply").onclick = async () => {
          if (!last || !last.downloadUrl) return toast("请先检查更新", "err");
          if (!confirm("确认下载并安装版本 " + (last.latestVersion || "") + "？")) return;
          try {
            const r = await api("/business/update/apply", { method: "POST", body: { url: last.downloadUrl, version: last.latestVersion || "" } });
            const d = r.data || {};
            $("#upd-out").innerHTML = '<div class="banner banner-ok">' + esc((r.msg || "更新包已处理") + "：" + (d.detail || "")) + "</div>";
            toast(r.msg || "更新包已处理");
          } catch (e) { toast(e.message, "err"); }
        };
      } catch {}
    };
  }

  // ==================== Agent：补齐原版「全链路」按钮 ====================
  if (views.agents) {
    const origAgents = views.agents;
    views.agents = async (el, params) => {
      await origAgents(el, params);
      const head = el.querySelector(".card-head");
      if (!head) return;
      const btn = document.createElement("button");
      btn.className = "btn btn-sm";
      btn.id = "ag-chain";
      btn.textContent = "全链路";
      const createBtn = head.querySelector("#ag-create");
      if (createBtn) head.insertBefore(btn, createBtn);
      else head.appendChild(btn);
      btn.onclick = async () => {
        try {
          const r = await api("/business/agents");
          const list = r.data || [];
          const html = list.map((a) =>
            '<div class="card" style="margin-bottom:8px"><div class="card-head"><b>' + esc(a.agentName || a.agentKey) + '</b><span class="meta-row">' + badge(a.role || "-", "tier") + badge(a.babelTier || "-", "tier") + (a.enabled === false ? badge("已停用", "st-failed") : "") + '</span></div><div class="card-body"><div class="sub">' + esc(a.description || "") + "</div>" +
            '<div class="meta-row" style="margin-top:6px">' + badge("工具 " + ((a.tools || []).length), "tier") + badge("技能 " + ((a.enabledSkills || a.skills || []).length), "tier") + badge("模型 " + (a.model || "-"), "tier") + badge("档位 " + (a.babelTier || "-"), "tier") + "</div>" +
            ((a.tools || []).length ? '<div class="chips" style="margin-top:6px">' + a.tools.map((t) => '<span class="chip">' + esc(t) + "</span>").join("") + "</div>" : "") +
            "</div></div>",
          ).join("");
          openModal("Agent 全链路（" + list.length + "）", html || '<div class="empty">暂无 Agent</div>', true);
        } catch (e) { toast(e.message, "err"); }
      };
    };
  }
}
