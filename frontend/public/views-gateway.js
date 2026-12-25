// 模型网关（OFM 能力移植）— 渠道 / 组合降级链 / 用量看板 / 请求账本 / 省 Token / 接入配方。
// 纯原生 ES Module，全部数据来自真实后端接口。
export function registerGatewayViews(ctx) {
  const { $, api, esc, toast, badge, dataTable, openModal, closeModal, navigate, state } = ctx;

  const pgHead = (title, sub) =>
    '<div class="pg-head"><h1 class="pg-title">' + esc(title) + '</h1><p class="pg-sub">' + esc(sub) + "</p></div>";
  const stat = (label, num, sub) =>
    '<div class="stat"><div class="stat-label">' + esc(label) + '</div><div class="stat-num">' + esc(String(num)) + "</div>" + (sub ? '<div class="stat-sub">' + esc(sub) + "</div>" : "") + "</div>";
  const opt = (v, cur, label) => '<option value="' + esc(v) + '"' + (String(cur ?? "") === String(v) ? " selected" : "") + ">" + esc(label) + "</option>";
  const fmtBytes = (n) => {
    const v = Number(n || 0);
    if (v >= 1048576) return (v / 1048576).toFixed(1) + " MB";
    if (v >= 1024) return (v / 1024).toFixed(1) + " KB";
    return v + " B";
  };
  const fmtNum = (n) => {
    const v = Number(n || 0);
    if (v >= 1e9) return (v / 1e9).toFixed(2) + "B";
    if (v >= 1e6) return (v / 1e6).toFixed(2) + "M";
    if (v >= 1e3) return (v / 1e3).toFixed(1) + "K";
    return String(v);
  };
  const CAT_LABEL = { all: "全部", apikey: "API Key", "free-tier": "免费额度", free: "免费车道", local: "本地", oauth: "OAuth", custom: "自定义" };
  const CAT_TONE = { free: "ok", "free-tier": "ok", apikey: "info", local: "info", oauth: "warn", custom: "muted" };
  const FMT_LABEL = { "openai-chat": "OpenAI Chat", "anthropic-messages": "Anthropic Messages", "openai-responses": "OpenAI Responses" };
  const STRATEGY_LABEL = { fallback: "fallback（固定链首）", "round-robin": "round-robin（轮换起点）", smart: "smart（健康+额度）", usage: "usage（最少使用）", pace: "pace（周剩余比例）" };
  const LOCAL_LABEL = { quota: "额度探测", prefix: "Shell 命令前缀", title: "会话标题", suggestion: "建议模式", filepath: "文件路径提取" };

  const copyText = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      toast("已复制");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      toast("已复制");
    }
  };

  // ==================== 渠道配置弹窗 ====================
  function openProviderModal(p, onSaved) {
    const modelsText = (p.models || []).map((m) => (typeof m === "string" ? m : m.id)).filter(Boolean).join("\n");
    const keyPh = p.hasKey ? "已保存 " + (p.apiKeyHint || "") + "（留空保持不变）" : "填写 API Key（本地/免费车道可留空）";
    openModal(
      "配置渠道 · " + (p.name || p.id) + "（" + p.id + "）",
      '<div class="form-stack">' +
        (p.notes ? '<div class="banner banner-info">' + esc(p.notes) + "</div>" : "") +
        '<div class="form-row"><label>启用<select id="gw-p-enabled">' + opt("true", p.enabled ? "true" : "false", "启用") + opt("false", p.enabled ? "true" : "false", "停用") + "</select></label>" +
        '<label>协议<select id="gw-p-format">' + ["openai-chat", "anthropic-messages", "openai-responses"].map((f) => opt(f, p.format, FMT_LABEL[f] || f)).join("") + "</select></label></div>" +
        '<label>Base URL<input id="gw-p-base" class="mono" value="' + esc(p.baseUrl || "") + '" placeholder="' + esc(p.defaultBaseUrl || "https://api.example.com/v1") + '"/></label>' +
        '<label>API Key<input id="gw-p-key" type="password" autocomplete="new-password" placeholder="' + esc(keyPh) + '"/>' +
        (p.hasKey ? '<span class="sub"><label style="display:inline-flex;gap:6px;align-items:center;margin-top:6px"><input type="checkbox" id="gw-p-clear"/> 清除已保存的 Key</label></span>' : "") +
        "</label>" +
        '<label>模型清单（每行一个 model id；留空使用注册表默认清单）<textarea id="gw-p-models" rows="6" class="mono">' + esc(modelsText) + "</textarea></label>" +
        '<label>备注<input id="gw-p-remark" value="' + esc(p.remark || "") + '"/></label>' +
        '<div class="ops"><button class="btn btn-primary" id="gw-p-save">保存</button><button class="btn" id="gw-p-test">列表探测</button><button class="btn" id="gw-p-discover">发现模型</button><span id="gw-p-msg" class="sub"></span></div>' +
        "</div>",
      true,
    );
    const payload = () => {
      const body = {
        id: p.id,
        name: p.name,
        category: p.category,
        enabled: $("#gw-p-enabled").value === "true",
        format: $("#gw-p-format").value,
        baseUrl: $("#gw-p-base").value.trim(),
        remark: $("#gw-p-remark").value.trim(),
      };
      const clear = $("#gw-p-clear");
      const key = $("#gw-p-key").value.trim();
      if (clear && clear.checked) body.apiKey = "";
      else if (key) body.apiKey = key;
      const lines = $("#gw-p-models").value.split("\n").map((s) => s.trim()).filter(Boolean);
      body.models = lines.map((id) => ({ id, name: id }));
      return body;
    };
    $("#gw-p-save").onclick = async () => {
      try {
        await api("/business/gateway/provider", { method: "PUT", body: payload() });
        toast("渠道已保存");
        closeModal();
        onSaved();
      } catch (e) {
        toast(e.message, "err");
      }
    };
    $("#gw-p-test").onclick = async () => {
      const msg = $("#gw-p-msg");
      if (msg) msg.textContent = "探测中…";
      try {
        const r = await api("/business/gateway/provider/test", { method: "POST", body: { id: p.id } });
        const d = r.data || {};
        if (msg) msg.textContent = d.message || (d.ok ? "探测成功" : "探测失败");
        toast(d.message || (d.ok ? "探测成功" : "探测失败"), d.ok ? "" : "err");
      } catch (e) {
        if (msg) msg.textContent = e.message;
        toast(e.message, "err");
      }
    };
    $("#gw-p-discover").onclick = async () => {
      const msg = $("#gw-p-msg");
      if (msg) msg.textContent = "发现模型中…";
      try {
        await api("/business/gateway/provider", { method: "PUT", body: payload() });
        const r = await api("/business/gateway/provider/discover", { method: "POST", body: { id: p.id } });
        const d = r.data || {};
        if (msg) msg.textContent = "已发现 " + (d.count || 0) + " 个模型";
        toast("已发现 " + (d.count || 0) + " 个模型");
        closeModal();
        onSaved();
      } catch (e) {
        if (msg) msg.textContent = e.message;
        toast(e.message, "err");
      }
    };
  }

  // ==================== 渠道页 ====================
  async function renderProviders(el, ui) {
    const qs = "?category=" + encodeURIComponent(ui.cat || "all") + (ui.q ? "&q=" + encodeURIComponent(ui.q) : "");
    const r = await api("/business/gateway/providers" + qs);
    const d = r.data || {};
    const list = d.providers || [];
    const cats = d.categories || [];
    el.innerHTML =
      pgHead("模型网关 · 渠道", "122 家聚合渠道（自带 Key）+ Kilo / OpenCode 两条免密免费车道；模型以 provider/model 进入统一清单，可经 /api/v1 网关调用") +
      '<div class="stat-grid">' +
      stat("渠道总数", d.total ?? 0, "已就绪 " + (d.readyCount ?? 0) + " 个") +
      stat("免费车道", list.filter((p) => p.isFreeLane).length, "Kilo / OpenCode 免 Key") +
      stat("已配置 Key", list.filter((p) => p.hasKey).length, "Key 加密保存、仅回显指纹") +
      stat("可用模型", list.reduce((a, p) => a + (p.modelsCount || 0), 0), "来自各渠道模型清单") +
      "</div>" +
      '<div class="toolbar" style="flex-wrap:wrap;gap:8px;margin:10px 0">' +
      '<button class="btn btn-sm ' + ((ui.cat || "all") === "all" ? "btn-primary" : "") + '" data-gw-cat="all">全部</button>' +
      cats.map((c) => '<button class="btn btn-sm ' + ((ui.cat || "all") === c.id ? "btn-primary" : "") + '" data-gw-cat="' + esc(c.id) + '">' + esc(CAT_LABEL[c.id] || c.id) + " (" + c.count + ")</button>").join("") +
      '<input id="gw-q" placeholder="搜索渠道 / 模型…" value="' + esc(ui.q || "") + '" style="min-width:180px;flex:1"/>' +
      '<button class="btn btn-sm btn-primary" id="gw-search">搜索</button>' +
      '<button class="btn btn-sm" id="gw-free-refresh">刷新免费车道模型</button>' +
      "</div>" +
      '<div class="card"><div class="card-body">' +
      dataTable(
        ["渠道", "分类", "协议", "模型", "状态", "操作"],
        list,
        (p) =>
          "<tr>" +
          '<td><b>' + esc(p.name) + '</b><div class="sub mono">' + esc(p.id) + (p.local ? " · 本地" : "") + "</div></td>" +
          "<td>" + badge(CAT_LABEL[p.category] || p.category, "tier") + "</td>" +
          '<td class="mono">' + esc(FMT_LABEL[p.format] || p.format) + "</td>" +
          "<td>" + (p.modelsCount || 0) + (p.modelsOverride ? ' <span class="sub">(覆盖)</span>' : "") + "</td>" +
          "<td>" + (p.ready ? badge("已就绪", "st-completed") : p.authKind === "oauth" ? badge("OAuth 不可驱动", "st-paused") : !p.enabled ? badge("未启用", "tier") : !p.hasKey && p.authKind !== "none" && !p.local ? badge("未配置 Key", "st-paused") : badge("未就绪", "st-failed")) +
          (p.lastError ? '<div class="sub" title="' + esc(p.lastError) + '">' + esc(p.lastError.slice(0, 42)) + "</div>" : "") +
          "</td>" +
          '<td class="ops"><button class="btn btn-sm" data-gw-cfg="' + esc(p.id) + '">配置</button>' +
          '<button class="btn btn-sm" data-gw-test="' + esc(p.id) + '">测试</button>' +
          '<button class="btn btn-sm" data-gw-discover="' + esc(p.id) + '">发现模型</button></td>' +
          "</tr>",
        "没有匹配的渠道",
      ) +
      "</div></div>";
    el.querySelectorAll("[data-gw-cat]").forEach((b) => {
      b.onclick = () => {
        ui.cat = b.dataset.gwCat;
        renderProviders(el, ui);
      };
    });
    $("#gw-search").onclick = () => {
      ui.q = $("#gw-q").value.trim();
      renderProviders(el, ui);
    };
    $("#gw-q").onkeydown = (ev) => {
      if (ev.key === "Enter") {
        ui.q = $("#gw-q").value.trim();
        renderProviders(el, ui);
      }
    };
    $("#gw-free-refresh").onclick = async () => {
      toast("正在刷新免费车道模型清单…");
      try {
        const rr = await api("/business/gateway/free/refresh", { method: "POST", body: {} });
        const res = (rr.data && rr.data.results) || [];
        toast(res.map((x) => (x.id + (x.ok ? " ✓ " + x.count + " 个模型" : " ✗ " + (x.error || "失败")))).join("；"));
        renderProviders(el, ui);
      } catch (e) {
        toast(e.message, "err");
      }
    };
    el.querySelectorAll("button[data-gw-cfg]").forEach((b) => {
      b.onclick = () => {
        const p = list.find((x) => x.id === b.dataset.gwCfg);
        if (p) openProviderModal(p, () => renderProviders(el, ui));
      };
    });
    el.querySelectorAll("button[data-gw-test]").forEach((b) => {
      b.onclick = async () => {
        b.disabled = true;
        try {
          const rr = await api("/business/gateway/provider/test", { method: "POST", body: { id: b.dataset.gwTest } });
          toast((rr.data && rr.data.message) || "已探测", rr.data && rr.data.ok ? "" : "err");
          renderProviders(el, ui);
        } catch (e) {
          toast(e.message, "err");
        }
      };
    });
    el.querySelectorAll("button[data-gw-discover]").forEach((b) => {
      b.onclick = async () => {
        b.disabled = true;
        try {
          const rr = await api("/business/gateway/provider/discover", { method: "POST", body: { id: b.dataset.gwDiscover } });
          toast("已发现 " + ((rr.data && rr.data.count) || 0) + " 个模型");
          renderProviders(el, ui);
        } catch (e) {
          toast(e.message, "err");
        }
      };
    });
  }

  // ==================== 路由（combo）页 ====================
  function openComboModal(c, onSaved) {
    const isEdit = !!c;
    const cur = c || { name: "", members: [], strategy: "fallback", stickyRounds: 3, enabled: true, remark: "" };
    const membersText = (cur.members || []).join("\n");
    openModal(
      isEdit ? "编辑组合 · " + cur.name : "新建组合降级链",
      '<div class="form-stack">' +
        '<div class="banner banner-info">组合以 <b>combo:名称</b> 作为虚拟模型出现在 /v1/models 与网关调用中；正文输出前的失败会静默切换到下一环。</div>' +
        '<div class="form-row"><label>名称<input id="gw-c-name" value="' + esc(cur.name || "") + '" placeholder="如 fast-chain"' + (isEdit ? " disabled" : "") + '/></label>' +
        '<label>策略<select id="gw-c-strategy">' + Object.keys(STRATEGY_LABEL).map((k) => opt(k, cur.strategy, STRATEGY_LABEL[k])).join("") + "</select></label></div>" +
        '<div class="form-row"><label>粘性轮数（round-robin/smart）<input id="gw-c-sticky" type="number" min="1" max="20" value="' + esc(String(cur.stickyRounds || 3)) + '"/></label>' +
        '<label>启用<select id="gw-c-enabled">' + opt("true", cur.enabled !== false ? "true" : "false", "启用") + opt("false", cur.enabled !== false ? "true" : "false", "停用") + "</select></label></div>" +
        '<label>成员模型（每行一个，按顺序尝试，如 kilo_free/kilo-auto/free）<textarea id="gw-c-members" rows="6" class="mono">' + esc(membersText) + "</textarea></label>" +
        '<label>备注<input id="gw-c-remark" value="' + esc(cur.remark || "") + '"/></label>' +
        '<div class="ops"><button class="btn btn-primary" id="gw-c-save">保存</button></div>' +
        "</div>",
      true,
    );
    $("#gw-c-save").onclick = async () => {
      try {
        const name = $("#gw-c-name").value.trim();
        const members = $("#gw-c-members").value.split("\n").map((s) => s.trim()).filter(Boolean);
        if (!name) return toast("名称不能为空", "err");
        if (!members.length) return toast("至少填写一个成员模型", "err");
        const body = {
          name,
          members,
          strategy: $("#gw-c-strategy").value,
          stickyRounds: Number($("#gw-c-sticky").value || 3),
          enabled: $("#gw-c-enabled").value === "true",
          remark: $("#gw-c-remark").value.trim(),
        };
        if (isEdit) body.comboId = cur.comboId;
        await api("/business/gateway/combo", { method: "POST", body });
        toast("组合已保存");
        closeModal();
        onSaved();
      } catch (e) {
        toast(e.message, "err");
      }
    };
  }

  async function renderCombos(el) {
    const [cr, pr] = await Promise.all([
      api("/business/gateway/combos").catch(() => ({ data: { rows: [] } })),
      api("/business/gateway/providers?ready=1").catch(() => ({ data: { providers: [] } })),
    ]);
    const rows = (cr.data && cr.data.rows) || [];
    const readyModels = [];
    for (const p of (pr.data && pr.data.providers) || []) {
      for (const m of (p.models || []).slice(0, 6)) readyModels.push(p.id + "/" + (typeof m === "string" ? m : m.id));
      if (readyModels.length > 24) break;
    }
    el.innerHTML =
      pgHead("模型网关 · 路由（降级链）", "把任意渠道的模型串成命名链，以 combo:<name> 作为虚拟模型；fallback / round-robin / smart / usage / pace 五种策略") +
      '<div class="toolbar" style="margin-bottom:10px;gap:8px;flex-wrap:wrap"><button class="btn btn-sm btn-primary" id="gw-c-add">＋ 新建组合</button>' +
      '<span class="sub">可用成员示例：' + esc(readyModels.slice(0, 8).join("、") || "（先在渠道页配置可用渠道）") + "</span></div>" +
      '<div class="card"><div class="card-body">' +
      dataTable(
        ["ID", "名称 / 虚拟模型", "成员（按顺序）", "策略", "粘性", "状态", "操作"],
        rows,
        (c) =>
          "<tr><td>#" + c.comboId + '</td><td><b>' + esc(c.name) + '</b><div class="sub mono">combo:' + esc(c.name) + "</div></td>" +
          '<td class="mono">' + (Array.isArray(c.members) ? c.members : []).map((m, i) => (i ? " → " : "") + esc(m)).join("") + "</td>" +
          "<td>" + badge(c.strategy || "fallback", "tier") + "</td><td>" + (c.stickyRounds ?? 3) + "</td>" +
          "<td>" + (c.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + "</td>" +
          '<td class="ops"><button class="btn btn-sm" data-gw-cedit="' + c.comboId + '">编辑</button><button class="btn btn-sm btn-danger" data-gw-cdel="' + c.comboId + '">删除</button></td></tr>',
        "暂无组合，点击「新建组合」",
      ) +
      "</div></div>";
    $("#gw-c-add").onclick = () => openComboModal(null, () => renderCombos(el));
    el.querySelectorAll("button[data-gw-cedit]").forEach((b) => {
      b.onclick = () => {
        const c = rows.find((x) => String(x.comboId) === b.dataset.gwCedit);
        if (c) openComboModal(c, () => renderCombos(el));
      };
    });
    el.querySelectorAll("button[data-gw-cdel]").forEach((b) => {
      b.onclick = async () => {
        if (!confirm("确认删除该组合？")) return;
        try {
          await api("/business/gateway/combo/" + b.dataset.gwCdel, { method: "DELETE" });
          toast("已删除");
          renderCombos(el);
        } catch (e) {
          toast(e.message, "err");
        }
      };
    });
  }

  // ==================== 看板页 ====================
  async function renderDashboard(el, ui) {
    const days = ui.days || 7;
    const [ov, hm, se, sm] = await Promise.all([
      api("/business/gateway/stats/overview?days=" + days).catch(() => ({ data: {} })),
      api("/business/gateway/stats/heatmap?weeks=17").catch(() => ({ data: {} })),
      api("/business/gateway/stats/series?days=" + days + "&metric=" + encodeURIComponent(ui.metric || "tokens")).catch(() => ({ data: {} })),
      api("/business/gateway/stats/models?days=" + days).catch(() => ({ data: {} })),
    ]);
    const o = ov.data || {};
    const cells = (hm.data && hm.data.cells) || [];
    const maxTok = Math.max(1, (hm.data && hm.data.max) || 1);
    const points = (se.data && se.data.points) || [];
    const maxV = Math.max(1, ...points.map((p) => Number(p.value || 0)));
    const models = (sm.data && sm.data.rows) || [];
    el.innerHTML =
      pgHead("模型网关 · 数据看板", "Token 热力图、总量曲线、输出速度与首字延迟、按模型汇总（数据来自网关请求账本）") +
      '<div class="toolbar" style="margin-bottom:10px;gap:6px">' +
      [1, 7, 14, 30].map((d) => '<button class="btn btn-sm ' + (days === d ? "btn-primary" : "") + '" data-gw-days="' + d + '">近 ' + d + " 天</button>").join("") +
      '<span style="flex:1"></span>' +
      '<button class="btn btn-sm ' + ((ui.metric || "tokens") === "tokens" ? "btn-primary" : "") + '" data-gw-metric="tokens">Token</button>' +
      '<button class="btn btn-sm ' + (ui.metric === "requests" ? "btn-primary" : "") + '" data-gw-metric="requests">请求数</button>' +
      '<button class="btn btn-sm ' + (ui.metric === "speed" ? "btn-primary" : "") + '" data-gw-metric="speed">输出速度</button>' +
      "</div>" +
      '<div class="stat-grid">' +
      stat("请求数", o.requests ?? 0, "成功率 " + (o.successRate ?? 0) + "% · 失败 " + (o.failed ?? 0)) +
      stat("Token 总量", fmtNum(o.totalTokens), "输入 " + fmtNum(o.promptTokens) + " / 输出 " + fmtNum(o.completionTokens)) +
      stat("今日 Token", fmtNum(o.todayTokens), "今日请求 " + (o.todayRequests ?? 0)) +
      stat("平均输出速度", (o.avgSpeed ?? 0) + " tok/s", "平均首字 " + (o.avgTtft ?? 0) + " ms") +
      stat("省 Token 节省", fmtBytes(o.savedBytes), "压缩 " + (o.compressedBlocks ?? 0) + " 块 · " + (o.savedPct ?? 0) + "%") +
      stat("本地应答", o.localAnswers ?? 0, "未消耗上游请求") +
      "</div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>Token 热力图（近 17 周）</b><span class="hint">颜色越深表示当日 Token 越多</span></div><div class="card-body">' +
      '<div style="display:grid;grid-auto-flow:column;grid-template-rows:repeat(7,12px);gap:3px;overflow-x:auto;padding-bottom:4px">' +
      cells.map((c) => {
        const ratio = Number(c.tokens || 0) / maxTok;
        const alpha = c.tokens ? Math.max(0.12, Math.min(1, ratio)) : 0;
        const bg = c.tokens ? "rgba(64,158,255," + alpha.toFixed(2) + ")" : "rgba(128,128,128,0.12)";
        return '<div title="' + esc(c.date + " · " + c.tokens + " tokens · " + c.requests + " 次请求") + '" style="width:12px;height:12px;border-radius:3px;background:' + bg + '"></div>';
      }).join("") +
      "</div></div></div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>' + (ui.metric === "requests" ? "每日请求数" : ui.metric === "speed" ? "每日平均输出速度 (tok/s)" : "每日 Token 总量") + "（近 " + days + " 天）</b></div><div class=\"card-body\">" +
      '<div style="display:flex;align-items:flex-end;gap:6px;height:140px;padding:6px 0">' +
      points.map((p) => {
        const h = Math.max(2, Math.round((Number(p.value || 0) / maxV) * 120));
        return '<div style="flex:1;display:flex;flex-direction:column;align-items:center;gap:4px" title="' + esc(p.date + ": " + p.value) + '">' +
          '<div style="width:100%;max-width:36px;height:' + h + 'px;background:rgba(64,158,255,0.55);border-radius:3px 3px 0 0"></div>' +
          '<span class="sub" style="font-size:11px">' + esc(p.date) + "</span></div>";
      }).join("") +
      "</div></div></div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>按模型汇总（近 ' + days + ' 天）</b></div><div class="card-body">' +
      dataTable(
        ["模型", "渠道", "请求", "成功率", "输入 Token", "输出 Token", "总 Token", "平均耗时", "首字", "速度"],
        models,
        (m) =>
          '<tr><td class="mono"><b>' + esc(m.model) + "</b></td><td>" + esc(m.provider || "") + "</td><td>" + (m.requests ?? 0) + "</td>" +
          "<td>" + (m.requests ? Math.round(((m.success || 0) / m.requests) * 1000) / 10 : 0) + "%</td>" +
          "<td>" + fmtNum(m.promptTokens) + "</td><td>" + fmtNum(m.completionTokens) + "</td><td><b>" + fmtNum(m.totalTokens) + "</b></td>" +
          "<td>" + Math.round(m.avgLatency || 0) + " ms</td><td>" + Math.round(m.avgTtft || 0) + " ms</td><td>" + (Math.round((m.avgSpeed || 0) * 10) / 10) + " tok/s</td></tr>",
        "暂无调用数据",
      ) +
      "</div></div>";
    el.querySelectorAll("[data-gw-days]").forEach((b) => {
      b.onclick = () => {
        ui.days = Number(b.dataset.gwDays);
        renderDashboard(el, ui);
      };
    });
    el.querySelectorAll("[data-gw-metric]").forEach((b) => {
      b.onclick = () => {
        ui.metric = b.dataset.gwMetric;
        renderDashboard(el, ui);
      };
    });
  }

  // ==================== 请求日志页 ====================
  async function renderRequests(el, ui) {
    const qs = "?limit=200" + (ui.status ? "&status=" + encodeURIComponent(ui.status) : "") + (ui.model ? "&model=" + encodeURIComponent(ui.model) : "") + (ui.rq ? "&q=" + encodeURIComponent(ui.rq) : "");
    const r = await api("/business/gateway/requests" + qs);
    const rows = (r.data && r.data.rows) || [];
    el.innerHTML =
      pgHead("模型网关 · 请求日志", "逐请求明细：结果、耗时、首字、速度、Token 细分、压缩节省与降级尝试次数") +
      '<div class="toolbar" style="margin-bottom:10px;gap:8px;flex-wrap:wrap">' +
      '<select id="gw-r-status">' + opt("", ui.status || "", "全部结果") + opt("success", ui.status || "", "成功") + opt("error", ui.status || "", "失败") + "</select>" +
      '<input id="gw-r-model" placeholder="按模型 / 渠道 / 组合筛选" value="' + esc(ui.model || "") + '" style="min-width:200px"/>' +
      '<input id="gw-r-q" placeholder="搜索错误 / 端点" value="' + esc(ui.rq || "") + '" style="min-width:160px"/>' +
      '<button class="btn btn-sm btn-primary" id="gw-r-apply">筛选</button><button class="btn btn-sm" id="gw-r-refresh">刷新</button>' +
      '<span class="sub">共 ' + rows.length + " 条</span></div>" +
      '<div class="card"><div class="card-body">' +
      dataTable(
        ["时间", "模型", "渠道 / 组合", "端点", "结果", "Token（入/出/总）", "耗时 / 首字 / 速度", "压缩", "说明"],
        rows,
        (x) =>
          "<tr>" +
          '<td class="mono" style="white-space:nowrap">' + esc((x.createTime || "").replace("T", " ").slice(0, 19)) + "</td>" +
          '<td class="mono"><b>' + esc(x.model) + "</b>" + (x.localAnswer ? " " + badge("本地应答", "st-completed") : "") + "</td>" +
          "<td>" + esc(x.provider || "-") + (x.combo ? ' <span class="sub">combo:' + esc(x.combo) + "</span>" : "") + "</td>" +
          '<td class="mono">' + esc(x.endpoint) + (x.stream ? " · stream" : "") + "</td>" +
          "<td>" + (x.status === "success" ? badge("成功", "st-completed") : badge("失败", "st-failed")) + (x.errorCategory ? '<div class="sub">' + esc(x.errorCategory) + "</div>" : "") + "</td>" +
          '<td class="mono">' + (x.promptTokens ?? 0) + " / " + (x.completionTokens ?? 0) + " / " + (x.totalTokens ?? 0) + "</td>" +
          '<td class="mono">' + (x.latencyMs ?? 0) + "ms / " + (x.ttftMs ?? 0) + "ms / " + (Math.round((x.speedTps || 0) * 10) / 10) + "</td>" +
          "<td>" + (x.compressedBlocks ? x.compressedBlocks + " 块 · 省 " + fmtBytes((x.bytesBefore || 0) - (x.bytesAfter || 0)) : "-") + "</td>" +
          '<td class="sub">' + (x.error ? esc(String(x.error).slice(0, 80)) : x.attempts > 1 ? "降级尝试 " + x.attempts + " 次" : "") + "</td>" +
          "</tr>",
        "暂无请求记录",
      ) +
      "</div></div>";
    const apply = () => {
      ui.status = $("#gw-r-status").value;
      ui.model = $("#gw-r-model").value.trim();
      ui.rq = $("#gw-r-q").value.trim();
      renderRequests(el, ui);
    };
    $("#gw-r-apply").onclick = apply;
    $("#gw-r-refresh").onclick = () => renderRequests(el, ui);
  }

  // ==================== 省 Token 页 ====================
  async function renderSaver(el) {
    const [sr, ov] = await Promise.all([
      api("/business/gateway/settings"),
      api("/business/gateway/stats/overview?days=30").catch(() => ({ data: {} })),
    ]);
    const s = sr.data || {};
    const o = ov.data || {};
    const local = s.localAnswers || {};
    el.innerHTML =
      pgHead("模型网关 · 省 Token", "工具输出压缩（RTK 风格过滤器）、提示词瘦身（caveman / ponytail）与五个本地应答；全部在请求发出前就地改写，失败开放") +
      '<div class="stat-grid">' +
      stat("累计节省", fmtBytes(o.savedBytes), "压缩前 → 后节省字节") +
      stat("节省比例", (o.savedPct ?? 0) + "%", "近 30 天请求") +
      stat("压缩块数", o.compressedBlocks ?? 0, "命中的工具输出块") +
      stat("本地应答", o.localAnswers ?? 0, "未发往上游的请求") +
      "</div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>工具输出压缩（RTK）</b><span class="hint">只改写 tool / tool_result / function_call_output；报错结果与过小内容不触碰，幂等且替换永不大于原文</span></div><div class="card-body">' +
      '<label style="display:inline-flex;gap:8px;align-items:center"><input type="checkbox" id="gw-s-saver"' + (s.tokenSaver ? " checked" : "") + "/> 启用工具输出压缩（git diff/status/log、grep、tree、编号转储、构建日志、重复日志、长输出头尾截断）</label>" +
      "</div></div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>提示词瘦身</b><span class="hint">改变助手说话方式，默认关闭；幂等注入、可随时撤销</span></div><div class="card-body">' +
      '<label>档位<select id="gw-s-style">' +
      [["off", "关闭"], ["caveman-lite", "caveman-lite（电报体·轻）"], ["caveman-full", "caveman-full（电报体）"], ["caveman-ultra", "caveman-ultra（极简电报体）"], ["ponytail-lite", "ponytail-lite（YAGNI·轻）"], ["ponytail-full", "ponytail-full（YAGNI 最小实现）"], ["ponytail-ultra", "ponytail-ultra（极致 YAGNI）"]]
        .map(([v, l]) => opt(v, s.promptStyle || "off", l)).join("") +
      "</select></label></div></div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>五个本地应答</b><span class="hint">按请求形状精确识别，不匹配则原样发往上游</span></div><div class="card-body">' +
      Object.keys(LOCAL_LABEL).map((k) => '<label style="display:flex;gap:8px;align-items:center;margin-bottom:6px"><input type="checkbox" data-gw-local="' + k + '"' + (local[k] !== false ? " checked" : "") + "/> <b>" + esc(LOCAL_LABEL[k]) + '</b> <span class="sub">' + esc({ quota: "max_tokens=1 且提到 quota → Quota check passed.", prefix: "<policy_spec> + Command: → 提取命令前缀（检测到命令注入时拒绝）", title: "会话标题生成 → Conversation", suggestion: "[SUGGESTION MODE: → 空字符串", filepath: "Command: + Output: 提取文件路径 → <filepaths> 块" }[k]) + "</span></label>").join("") +
      "</div></div>" +
      '<div style="margin:10px 0"><button class="btn btn-primary" id="gw-s-save">保存省 Token 设置</button></div>';
    $("#gw-s-save").onclick = async () => {
      try {
        const localAnswers = {};
        el.querySelectorAll("input[data-gw-local]").forEach((c) => {
          localAnswers[c.dataset.gwLocal] = c.checked;
        });
        await api("/business/gateway/settings", {
          method: "PUT",
          body: { tokenSaver: $("#gw-s-saver").checked, promptStyle: $("#gw-s-style").value, localAnswers },
        });
        toast("省 Token 设置已保存");
      } catch (e) {
        toast(e.message, "err");
      }
    };
  }

  // ==================== 设置与接入页 ====================
  async function renderAccess(el) {
    const [sr, kr, rc, pr, cr, lr] = await Promise.all([
      api("/business/gateway/settings"),
      api("/business/gateway/keys").catch(() => ({ data: { rows: [] } })),
      api("/business/gateway/recipes").catch(() => ({ data: {} })),
      api("/business/gateway/providers?ready=1").catch(() => ({ data: { providers: [] } })),
      api("/business/gateway/combos").catch(() => ({ data: { rows: [] } })),
      api("/business/llm/profile/list").catch(() => ({ data: [] })),
    ]);
    const s = sr.data || {};
    const keys = (kr.data && kr.data.rows) || [];
    const rec = rc.data || {};
    const sn = rec.snippets || {};
    const modelOpts = [];
    for (const c of (cr.data && cr.data.rows) || []) {
      if (c.enabled) modelOpts.push({ v: "combo:" + c.name, label: "组合 combo:" + c.name + "（" + (c.strategy || "fallback") + "）" });
    }
    for (const p of (pr.data && pr.data.providers) || []) {
      const ms = p.models || [];
      const take = p.isFreeLane ? 30 : 4;
      for (const m of ms.slice(0, take)) {
        const id = typeof m === "string" ? m : m.id;
        if (id) modelOpts.push({ v: p.id + "/" + id, label: (p.isFreeLane ? "免费车道 · " : "") + p.id + "/" + id });
      }
      if (modelOpts.length > 120) break;
    }
    const hasProfiles = Array.isArray(lr.data) && lr.data.length > 0;
    el.innerHTML =
      pgHead("模型网关 · 设置与接入", "网关开关、外部调用密钥与各客户端接入配方（Claude Code / Codex / OpenAI SDK / Anthropic SDK / curl）") +
      '<div class="card"><div class="card-head"><b>网关设置</b></div><div class="card-body">' +
      '<label style="display:inline-flex;gap:8px;align-items:center"><input type="checkbox" id="gw-set-enabled"' + (s.enabled ? " checked" : "") + "/> 启用模型网关（关闭后 /v1/* 全部返回 503）</label>" +
      '<div class="sub" style="margin-top:6px">已配置渠道就绪 ' + (s.providerReady ?? 0) + " / " + (s.providerTotal ?? 0) + " · 组合 " + (s.comboCount ?? 0) + " 个 · 密钥 " + (s.keyCount ?? 0) + " 把</div>" +
      '<div style="margin-top:8px"><button class="btn btn-sm btn-primary" id="gw-set-save">保存网关开关</button></div></div></div>' +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>生成任务用 LLM 配置</b><span class="hint">一键把网关模型 / 组合接入「LLM 模型配置」，随后新建任务的 LLM 配置链即可选择</span></div><div class="card-body">' +
      (modelOpts.length
        ? '<div class="form-row"><label>模型 / 组合<select id="gw-llm-model">' + modelOpts.map((o) => opt(o.v, "", o.label)).join("") + '</select></label>' +
          '<label>配置名称（可选）<input id="gw-llm-name" placeholder="留空自动生成，如 模型网关 · kilo-auto/free"/></label></div>' +
          '<label style="display:inline-flex;gap:8px;align-items:center"><input type="checkbox" id="gw-llm-activate"' + (hasProfiles ? "" : " checked") + "/> 创建后设为激活配置（现有任务下一轮生效）</label>" +
          '<div class="ops" style="margin-top:8px"><button class="btn btn-sm btn-primary" id="gw-llm-create">一键创建 LLM 配置</button><span class="sub">自动生成一把网关密钥并加密写入配置（Base URL = 当前站点 /api/v1）</span></div>' +
          '<div id="gw-llm-out"></div>'
        : '<div class="banner banner-warn">暂无就绪模型：请先在「渠道」页启用/配置渠道，或刷新免费车道模型。 <button class="btn btn-sm" id="gw-llm-refresh" style="margin-left:8px">刷新免费车道模型</button></div>') +
      "</div></div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>网关密钥（' + keys.length + '）</b><span class="hint">调用方通过 Authorization: Bearer &lt;key&gt; 或 x-api-key 访问 /api/v1/*</span><button class="btn btn-sm btn-primary" id="gw-key-add">＋ 新建密钥</button></div><div class="card-body">' +
      '<div id="gw-key-new"></div>' +
      dataTable(
        ["ID", "名称", "指纹", "状态", "最近使用", "创建时间", "操作"],
        keys,
        (k) =>
          "<tr><td>#" + k.keyId + "</td><td><b>" + esc(k.name) + '</b></td><td class="mono">' + esc(k.keyHint) + "</td>" +
          "<td>" + (k.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + "</td>" +
          '<td class="mono">' + esc((k.lastUsed || "-").replace("T", " ").slice(0, 19)) + '</td><td class="mono">' + esc((k.createTime || "").replace("T", " ").slice(0, 19)) + "</td>" +
          '<td class="ops"><button class="btn btn-sm" data-gw-keytoggle="' + k.keyId + '" data-gw-en="' + (k.enabled ? "0" : "1") + '">' + (k.enabled ? "停用" : "启用") + '</button><button class="btn btn-sm btn-danger" data-gw-keydel="' + k.keyId + '">删除</button></td></tr>',
        "暂无密钥，点击「新建密钥」",
      ) +
      "</div></div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>接入客户端</b><span class="hint">按当前实际地址生成；把 &lt;YOUR_GATEWAY_KEY&gt; 替换为刚创建的网关密钥</span></div><div class="card-body">' +
      '<div class="banner banner-info">OpenAI 兼容 Base URL：<b class="mono">' + esc(rec.baseUrl || "") + "</b> · Anthropic / Claude Code Base URL：<b class=\"mono\">" + esc(rec.rootApi || "") + "</b> · 模型清单：<b class=\"mono\">" + esc(rec.modelsUrl || "") + "</b></div>" +
      '<div class="sub" style="margin:8px 0">可用模型示例：' + esc((rec.models || []).slice(0, 8).join("、") || "（暂无就绪渠道模型，先在渠道页配置）") + "</div>" +
      [
        ["claudeCode", "Claude Code（环境变量）"],
        ["codex", "Codex（config.toml）"],
        ["openaiSdk", "OpenAI SDK（Python）"],
        ["anthropicSdk", "Anthropic SDK（Python）"],
        ["curl", "curl · Chat Completions"],
        ["curlMessages", "curl · Anthropic Messages"],
      ].map(([k, label]) =>
        '<div style="margin-top:10px"><div style="display:flex;align-items:center;gap:8px"><b>' + esc(label) + '</b><button class="btn btn-sm" data-gw-copy="' + k + '">复制</button></div>' +
        '<pre class="code" id="gw-snip-' + k + '" style="white-space:pre-wrap;word-break:break-all">' + esc(sn[k] || "") + "</pre></div>",
      ).join("") +
      "</div></div>";
    $("#gw-set-save").onclick = async () => {
      try {
        await api("/business/gateway/settings", { method: "PUT", body: { enabled: $("#gw-set-enabled").checked } });
        toast("网关开关已保存");
      } catch (e) {
        toast(e.message, "err");
      }
    };
    const llmRefresh = $("#gw-llm-refresh");
    if (llmRefresh) llmRefresh.onclick = async () => {
      llmRefresh.disabled = true;
      try {
        const rr = await api("/business/gateway/free/refresh", { method: "POST", body: {} });
        const res = (rr.data && rr.data.results) || [];
        toast(res.map((x) => (x.id + (x.ok ? " ✓ " + x.count + " 个模型" : " ✗ " + (x.error || "失败")))).join("；"));
        renderAccess(el);
      } catch (e) {
        toast(e.message, "err");
        llmRefresh.disabled = false;
      }
    };
    const llmCreate = $("#gw-llm-create");
    if (llmCreate) llmCreate.onclick = async () => {
      const model = $("#gw-llm-model").value;
      if (!model) return toast("请选择模型或组合", "err");
      llmCreate.disabled = true;
      try {
        const rr = await api("/business/gateway/llm-profile", {
          method: "POST",
          body: {
            model,
            name: $("#gw-llm-name").value.trim(),
            baseUrl: ((window.RUOYI_API_BASE && window.RUOYI_API_BASE !== "/api") ? window.RUOYI_API_BASE : location.origin + "/api") + "/v1",
            activate: $("#gw-llm-activate").checked,
          },
        });
        const d = rr.data || {};
        toast("已创建 LLM 配置：" + (d.profileName || model));
        const out = $("#gw-llm-out");
        if (out) {
          out.innerHTML = '<div class="banner banner-ok" style="margin-top:8px">已创建 LLM 配置 <b>' + esc(d.profileName || "") + "</b>（模型 <span class=\"mono\">" + esc(d.model || model) + '</span>，Base URL <span class="mono">' + esc(d.baseUrl || "") + '</span>，Key 指纹 <span class="mono">' + esc(d.keyHint || "") + '</span>' + (d.isDefault ? "，已设为激活配置" : "") + '）。<a href="#/llm">去 LLM 页面查看</a>；新建任务时在「LLM 配置链」中搜索选择。</div>';
        }
      } catch (e) {
        toast(e.message, "err");
      }
      llmCreate.disabled = false;
    };
    $("#gw-key-add").onclick = async () => {
      const name = prompt("密钥名称（如 claude-code / codex）", "默认密钥");
      if (name === null) return;
      try {
        const rr = await api("/business/gateway/key", { method: "POST", body: { name: name.trim() || "默认密钥" } });
        const d = rr.data || {};
        const box = $("#gw-key-new");
        if (box) {
          box.innerHTML = '<div class="banner banner-warn">新密钥明文（仅本次显示，请立即保存）：<b class="mono" id="gw-new-key">' + esc(d.key || "") + '</b> <button class="btn btn-sm" id="gw-copy-new">复制</button></div>';
          const cb = $("#gw-copy-new");
          if (cb) cb.onclick = () => copyText(d.key || "");
        }
        toast("密钥已创建");
      } catch (e) {
        toast(e.message, "err");
      }
    };
    el.querySelectorAll("button[data-gw-copy]").forEach((b) => {
      b.onclick = () => {
        const pre = $("#gw-snip-" + b.dataset.gwCopy);
        if (pre) copyText(pre.textContent || "");
      };
    });
    el.querySelectorAll("button[data-gw-keytoggle]").forEach((b) => {
      b.onclick = async () => {
        try {
          await api("/business/gateway/key/" + b.dataset.gwKeytoggle, { method: "PUT", body: { enabled: b.dataset.gwEn === "1" } });
          toast("已更新");
          renderAccess(el);
        } catch (e) {
          toast(e.message, "err");
        }
      };
    });
    el.querySelectorAll("button[data-gw-keydel]").forEach((b) => {
      b.onclick = async () => {
        if (!confirm("确认删除该网关密钥？使用它的客户端将立即失效。")) return;
        try {
          await api("/business/gateway/key/" + b.dataset.gwKeydel, { method: "DELETE" });
          toast("已删除");
          renderAccess(el);
        } catch (e) {
          toast(e.message, "err");
        }
      };
    });
  }

  // ==================== 入口视图 ====================
  ctx.views.gateway = async (el) => {
    const ui = state.gwUi || (state.gwUi = { tab: "providers", cat: "all", q: "", days: 7, metric: "tokens", status: "", model: "", rq: "" });
    const tabs = [
      ["providers", "渠道"],
      ["combos", "路由（组合链）"],
      ["dashboard", "数据看板"],
      ["requests", "请求日志"],
      ["saver", "省 Token"],
      ["access", "设置与接入"],
    ];
    const tabBar =
      '<div class="tabs" style="margin-bottom:10px">' +
      tabs.map(([k, label]) => '<button class="tab' + (ui.tab === k ? " active" : "") + '" data-gw-tab="' + k + '">' + label + "</button>").join("") +
      "</div>";
    const body = document.createElement("div");
    el.innerHTML = tabBar;
    el.appendChild(body);
    const renderTab = async () => {
      el.querySelectorAll("[data-gw-tab]").forEach((b) => {
        b.classList.toggle("active", b.dataset.gwTab === ui.tab);
      });
      body.innerHTML = '<div class="loading">加载中…</div>';
      try {
        if (ui.tab === "providers") await renderProviders(body, ui);
        else if (ui.tab === "combos") await renderCombos(body);
        else if (ui.tab === "dashboard") await renderDashboard(body, ui);
        else if (ui.tab === "requests") await renderRequests(body, ui);
        else if (ui.tab === "saver") await renderSaver(body);
        else await renderAccess(body);
      } catch (e) {
        body.innerHTML = '<div class="banner banner-warn">加载失败：' + esc(e.message || String(e)) + "</div>";
      }
    };
    el.querySelectorAll("[data-gw-tab]").forEach((b) => {
      b.onclick = () => {
        ui.tab = b.dataset.gwTab;
        renderTab();
      };
    });
    await renderTab();
  };
}
