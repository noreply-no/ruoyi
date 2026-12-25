// 情报知识库视图 — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
// 注：views.llm 已迁移至 llm-workbench.js（卡片网格 + 三步向导，对齐原版），此处不再提供。
export function registerIntelViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;
views.intel = async (el) => {
  const ui = { page: 1, status: "", layer: "", product: "", vulnClass: "", quality: "", q: "" };
  const LAYER_LABEL = { evidence: "证据", weakness: "弱点", general: "通用", infra: "基础设施" };
  const STATUS_LABEL = { approved: "已采纳", draft: "草稿", deprecated: "已弃用" };
  const SRC_LABEL = {
    nvd: "NVD(CVE 全量/增量)",
    kev: "CISA KEV(在野利用)",
    ghsa: "GitHub Advisory(版本区间补充)",
    nvd_fastlane: "NVD 快速通道(近期高危)",
    epss: "EPSS",
    builtin: "内置样例",
  };
  const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");
  const pct1 = (v) => (Number(v || 0) * 100).toFixed(1) + "%";
  const layerBadge = (l) => badge(LAYER_LABEL[l] || l || "-", "tier");
  const kbStatusBadge = (st) =>
    badge(STATUS_LABEL[st] || st || "-", st === "approved" ? "st-completed" : st === "deprecated" ? "st-failed" : "st-paused");
  const shortUrl = (u) => {
    const s = String(u || "");
    return s.length > 48 ? s.slice(0, 45) + "…" : s;
  };
  const stat = (label, num, sub) =>
    '<div class="stat"><div class="stat-label">' + esc(label) + '</div><div class="stat-num">' + num + "</div>" +
    (sub ? '<div class="stat-sub">' + sub + "</div>" : "") + "</div>";
  const selOpt = (v, cur, label) =>
    '<option value="' + esc(v) + '"' + (String(cur || "") === v ? " selected" : "") + ">" + esc(label) + "</option>";
  const arrJoin = (v) => (Array.isArray(v) ? v.join(",") : String(v || ""));
  let cache = { kbRows: [], intelRows: [] };

  const buildQs = () => {
    const qs = new URLSearchParams();
    qs.set("page", String(ui.page));
    qs.set("pageSize", "20");
    if (ui.status) qs.set("status", ui.status);
    if (ui.layer) qs.set("layer", ui.layer);
    if (ui.product) qs.set("product", ui.product);
    if (ui.vulnClass) qs.set("vulnClass", ui.vulnClass);
    if (ui.quality) qs.set("minQuality", ui.quality);
    if (ui.q) qs.set("keyword", ui.q);
    return qs.toString();
  };

  const openKbModal = (k) => {
    const isEdit = !!k;
    const curLayer = (k && k.layer) || "general";
    const curStatus = (k && k.status) || "draft";
    openModal(
      isEdit ? "编辑知识 #" + k.knowledgeId : "新建知识",
      '<div class="form-stack">' +
        '<label>标题<input id="kf-title" value="' + esc(k ? k.title : "") + '"/></label>' +
        '<label>描述<input id="kf-desc" value="' + esc(k ? k.description || "" : "") + '"/></label>' +
        '<div class="form-row">' +
          '<label>分层<select id="kf-layer">' + selOpt("evidence", curLayer, "证据") + selOpt("weakness", curLayer, "弱点") + selOpt("general", curLayer, "通用") + selOpt("infra", curLayer, "基础设施") + "</select></label>" +
          '<label>状态<select id="kf-status">' + selOpt("approved", curStatus, "已采纳") + selOpt("draft", curStatus, "草稿") + selOpt("deprecated", curStatus, "已弃用") + "</select></label>" +
          '<label>质量分(0-100)<input id="kf-quality" value="' + esc(k ? Math.round((k.qualityScore || 0) * 100) : 0) + '"/></label>' +
        "</div>" +
        '<div class="form-row">' +
          '<label>产品（逗号分隔）<input id="kf-products" value="' + esc(arrJoin(k ? k.products : "")) + '"/></label>' +
          '<label>漏洞类（逗号分隔）<input id="kf-classes" value="' + esc(arrJoin(k ? k.vulnClasses : "")) + '"/></label>' +
          '<label>平台（逗号分隔）<input id="kf-platforms" value="' + esc(arrJoin(k ? k.platforms : "")) + '"/></label>' +
        "</div>" +
        '<div class="form-row">' +
          '<label>标签（逗号分隔）<input id="kf-tags" value="' + esc(k ? k.tags || "" : "") + '"/></label>' +
          '<label>来源 URL<input id="kf-source" value="' + esc(k ? k.source || "" : "") + '"/></label>' +
        "</div>" +
        '<label>命令（每行一条）<textarea id="kf-commands" rows="3">' + esc(Array.isArray(k && k.commands) ? k.commands.join("\n") : "") + "</textarea></label>" +
        '<label>内容<textarea id="kf-content" rows="6">' + esc(k ? k.content || "" : "") + "</textarea></label>" +
        '<div class="ops"><button class="btn btn-primary" id="kf-save">保存</button></div></div>',
      true,
    );
    $("#kf-save").onclick = async () => {
      try {
        const body = {
          title: $("#kf-title").value.trim(),
          description: $("#kf-desc").value.trim(),
          content: $("#kf-content").value,
          layer: $("#kf-layer").value,
          status: $("#kf-status").value,
          qualityScore: (Number($("#kf-quality").value) || 0) / 100,
          products: $("#kf-products").value.trim(),
          vulnClasses: $("#kf-classes").value.trim(),
          platforms: $("#kf-platforms").value.trim(),
          tags: $("#kf-tags").value.trim(),
          source: $("#kf-source").value.trim(),
          commands: $("#kf-commands").value.split("\n").map((s) => s.trim()).filter(Boolean),
        };
        if (isEdit) {
          body.knowledgeId = k.knowledgeId;
          await api("/business/knowledge", { method: "PUT", body });
        } else {
          await api("/business/knowledge", { method: "POST", body });
        }
        toast("知识已保存");
        closeModal();
        await render();
      } catch (e) {
        toast(e.message, "err");
      }
    };
  };

  async function render() {
    const [st, intel, kb, kbs, kbf] = await Promise.all([
      api("/business/vulnintel/status"),
      api("/business/vulnintel/list?pageSize=30"),
      api("/business/knowledge/list?" + buildQs()),
      api("/business/knowledge/stats"),
      api("/business/knowledge/facets"),
    ]);
    const s = st.data || {};
    const cfg = s.config || {};
    const cnt = s.counts || {};
    const cov = (s.coverage && s.coverage.epss) || {};
    // 只渲染最近 30 条（后端按 pageSize=30 分页；这里再兜底截断，防止旧版后端返回全量）。
    const irows = (Array.isArray(intel.data) ? intel.data : []).slice(0, 30);
    const kbData = kb.data || {};
    const krows = kbData.rows || [];
    const ktotal = kbData.total != null ? kbData.total : krows.length;
    const ks = kbs.data || {};
    const kc = ks.counts || {};
    const rs = ks.retrievalStats || {};
    const kbfd = kbf.data || {};
    const products = kbfd.products || [];
    const classes = kbfd.vulnClasses || [];
    const sources = s.sources || [];
    const nuclei = s.nuclei || {};
    const pages = Math.max(1, Math.ceil(ktotal / 20));
    const start = ktotal ? (ui.page - 1) * 20 + 1 : 0;
    const end = Math.min(ktotal, ui.page * 20);
    cache = { kbRows: krows, intelRows: irows };

    const kbFilters =
      '<select id="kb-f-status">' + selOpt("", ui.status, "全部状态") + selOpt("approved", ui.status, "已采纳") + selOpt("draft", ui.status, "草稿") + selOpt("deprecated", ui.status, "已弃用") + "</select>" +
      '<select id="kb-f-layer">' + selOpt("", ui.layer, "全部分层") + selOpt("evidence", ui.layer, "证据") + selOpt("weakness", ui.layer, "弱点") + selOpt("general", ui.layer, "通用") + selOpt("infra", ui.layer, "基础设施") + "</select>" +
      '<select id="kb-f-product">' + selOpt("", ui.product, "全部产品") + products.map((p) => selOpt(p.value, ui.product, p.value + " (" + p.count + ")")).join("") + "</select>" +
      '<select id="kb-f-class">' + selOpt("", ui.vulnClass, "全部漏洞类") + classes.map((c) => selOpt(c.value, ui.vulnClass, c.value + " (" + c.count + ")")).join("") + "</select>" +
      '<select id="kb-f-quality">' + selOpt("", ui.quality, "质量不限") + selOpt("0.4", ui.quality, "质量 ≥ 40") + selOpt("0.5", ui.quality, "质量 ≥ 50") + selOpt("0.6", ui.quality, "质量 ≥ 60") + "</select>" +
      '<input id="kb-q" value="' + esc(ui.q) + '" placeholder="搜索标题 / 描述 / 内容 / 标签"/>' +
      '<button class="btn btn-sm btn-primary" id="kb-search">检索</button>';

    el.innerHTML =
      '<div class="stat-grid">' +
      stat("CVE 记录", fmtNum(cnt.cves), "") +
      stat("KEV 在野利用", fmtNum(cnt.kev), "") +
      stat("PoC 仓库", fmtNum(cnt.pocs), "") +
      stat("EPSS 已评分", fmtNum(cnt.epssScored), "") +
      stat("覆盖率", pct1((cov.pct || 0) / 100), "分母 " + fmtNum(cov.total || cnt.cves || 0)) +
      "</div>" +
      '<div class="card" id="vi-section"><div class="card-head"><b>漏洞情报</b><span class="hint">NVD / KEV / GHSA + EPSS / PoC / nuclei 模板</span>' +
      '<span class="ops">' +
      '<button class="btn btn-sm" id="vi-toggle">' + (cfg.enabled ? "同步开启" : "同步关闭") + "</button>" +
      '<button class="btn btn-sm" id="vi-probe">测试连通性</button>' +
      '<button class="btn btn-sm btn-primary" id="vi-sync">立即同步</button>' +
      '<button class="btn btn-sm" id="vi-refresh">刷新</button>' +
      "</span></div><div class=\"card-body\">" +
      '<div class="meta-row">' +
      (s.sync_running ? badge("同步中 · " + (s.sync_phase || "…"), "st-running") : badge("空闲", "tier")) +
      (s.cancelling ? badge("取消信号已置位", "st-failed") : "") +
      '<span class="hint">' + esc(s.nextTickHint || "定时同步每 6 小时一轮（启动后约 90 秒跑第一轮）") + "</span>" +
      "</div>" +
      '<div class="form-row" style="margin:10px 0">' +
      '<label>开启定时同步<select id="vi-en">' + selOpt("true", cfg.enabled ? "true" : "false", "开启") + selOpt("false", cfg.enabled ? "true" : "false", "关闭") + "</select></label>" +
      '<label>NVD API Key<input id="vi-nvd" placeholder="' + (cfg.nvd_api_key_set ? "已配置（留空保持）" : "未配置") + '"/></label>' +
      '<label>GitHub Token<input id="vi-gh" placeholder="' + (cfg.github_token_set ? "已配置（留空保持）" : "未配置") + '"/></label>' +
      '<label>同步专用代理<input id="vi-proxy" value="' + esc(cfg.proxy || "") + '" placeholder="http://127.0.0.1:7890"/></label>' +
      "</div>" +
      '<div class="form-row" style="margin:8px 0">' +
      '<label>首次回填天数（0 = 全量）<input id="vi-backfill" value="' + esc(cfg.backfill_days ?? 0) + '"/></label>' +
      '<label>单轮上限（分钟）<input id="vi-maxmin" value="' + esc(cfg.max_runtime_minutes ?? 30) + '"/></label>' +
      '<label>聚合 GitHub PoC 仓库<select id="vi-poc">' + selOpt("false", cfg.poc_enabled ? "true" : "false", "关闭") + selOpt("true", cfg.poc_enabled ? "true" : "false", "开启") + "</select></label>" +
      '<label>同步 EPSS 每日评分<select id="vi-epss-en">' + selOpt("false", cfg.epss_enabled ? "true" : "false", "关闭") + selOpt("true", cfg.epss_enabled ? "true" : "false", "开启") + "</select></label>" +
      "</div>" +
      '<div class="ops"><button class="btn btn-primary btn-sm" id="vi-cfg-save">保存配置</button><button class="btn btn-sm" id="vi-cancel">取消同步</button></div>' +
      '<div id="vi-probe-out"></div>' +
      '<h4 style="margin:14px 0 6px">同步状态</h4>' +
      dataTable(
        ["数据源", "最近同步", "本轮处理", "状态"],
        sources,
        (x) =>
          "<tr><td><b>" + esc(SRC_LABEL[x.source] || x.source) + '</b></td><td class="mono">' + esc(x.lastSync || "—") +
          '</td><td class="mono">' + fmtNum(x.totalSynced != null ? x.totalSynced : x.lastCount) +
          "</td><td>" + (x.ok ? badge("正常", "st-completed") : badge(x.lastError ? "异常" : "待同步", x.lastError ? "st-failed" : "st-paused")) +
          (x.lastError ? '<div class="sub">' + esc(x.lastError) + "</div>" : "") + "</td></tr>",
        "暂无同步记录",
      ) +
      '<h4 style="margin:14px 0 6px">nuclei 模板库</h4>' +
      '<div class="meta-row">' +
      badge("模板 " + fmtNum(nuclei.templates || nuclei.count || 0) + " 个", "tier") +
      badge(nuclei.is_git ? "git 仓库" : (nuclei.exists ? "本地目录" : "未安装"), nuclei.exists ? "st-completed" : "st-paused") +
      (nuclei.updated_at ? '<span class="hint">最近更新 ' + esc(nuclei.updated_at) + "</span>" : "") +
      "</div>" +
      '<div class="sub" style="word-break:break-all">目录：' + esc(nuclei.dir || "") + "</div>" +
      '<div class="hint" style="margin:4px 0 8px">' + esc(nuclei.hint || "") + "</div>" +
      '<div class="form-grid" style="margin-top:6px"><input id="vi-nuclei" placeholder="nuclei 模板目录（可空=data/nuclei-templates）"/><button class="btn btn-sm" id="vi-nuclei-go">同步 nuclei 模板</button></div>' +
      '<div class="form-grid" style="margin-top:6px"><input id="vi-epss" placeholder="EPSS URL（CSV/JSON）或直接粘贴 JSON entries"/><button class="btn btn-sm" id="vi-epss-go">导入 EPSS</button></div>' +
      '<div class="form-grid" style="margin-top:6px"><input id="vi-pocs" placeholder="PoC 情报 URL 或 JSON entries"/><button class="btn btn-sm" id="vi-pocs-go">导入 PoC</button></div>' +
      "</div></div>" +
      '<div class="card"><div class="card-head"><b>漏洞情报（' + irows.length + '）</b><span class="hint">展示最近 30 条</span></div><div class="card-body">' +
      dataTable(
        ["CVE", "标题", "等级", "来源", "EPSS", "GHSA", "PoC"],
        irows,
        (i) =>
          '<tr><td class="mono">' + esc(i.cve) + "</td><td>" + esc(i.title) + "</td><td>" + sevBadge(i.severity) + "</td><td>" + esc(i.source) +
          "</td><td>" + ((i.epss ?? 0) > 0 ? Number(i.epss).toFixed(3) : "-") + '</td><td class="mono">' + esc(i.ghsa || "") + "</td><td>" +
          (i.pocAvailable ? badge("有", "st-completed") : badge("无", "tier")) + "</td></tr>",
      ) +
      "</div></div>" +
      '<div class="card" id="kb-section"><div class="card-head"><b>知识库</b><span class="hint">' + fmtNum(ktotal) + ' 条 · 分层 · 状态 · 质量 · 采纳</span><button class="btn btn-sm btn-primary" id="kb-new">新建</button></div><div class="card-body">' +
      '<div class="stat-grid">' +
      stat("知识库", fmtNum(ks.total ?? ktotal), "") +
      stat("已采纳", fmtNum(kc.approved ?? 0), "") +
      stat("草稿", fmtNum(kc.draft ?? 0), "") +
      stat("已弃用", fmtNum(kc.deprecated ?? 0), "") +
      stat("近 7 天检索", fmtNum(rs.total ?? 0), "") +
      stat("无结果率", pct1(rs.zeroResultRate ?? 0), "") +
      stat("P95 延迟", fmtNum(rs.p95LatencyMs ?? 0) + " ms", "") +
      stat("Actor+Task 归因率", pct1(rs.attributedRate ?? 0), "") +
      "</div>" +
      '<div class="form-grid" style="margin-bottom:8px">' + kbFilters + "</div>" +
      '<div id="kb-search-out"></div>' +
      dataTable(
        ["标题", "分层", "状态", "来源", "产品 / 漏洞类", "质量", "采纳", "更新", "操作"],
        krows,
        (k) => {
          const prods = (Array.isArray(k.products) ? k.products : []).join(",");
          const clss = (Array.isArray(k.vulnClasses) ? k.vulnClasses : []).join(",");
          const src = k.origin === "seed" ? "内置/知识包" : (k.origin || k.source || "");
          return (
            "<tr><td><b>" + esc(k.title) + "</b>" + (k.description ? '<div class="sub">' + esc(k.description) + "</div>" : "") +
            "</td><td>" + layerBadge(k.layer) + "</td><td>" + kbStatusBadge(k.status) + "</td><td>" + esc(src) +
            (k.source && k.origin === "seed" ? '<div class="sub mono">' + esc(shortUrl(k.source)) + "</div>" : "") +
            "</td><td>" + (esc(prods) || "-") + (clss ? '<div class="sub">' + esc(clss) + "</div>" : "") +
            '</td><td class="mono">' + Math.round((k.qualityScore || 0) * 100) + '</td><td class="mono">' + (k.uses ?? 0) +
            '</td><td class="mono">' + esc((k.updateTime || "").slice(0, 16)) +
            '</td><td class="ops"><button class="btn btn-sm" data-kbedit="' + k.knowledgeId + '">编辑</button><button class="btn btn-sm btn-danger" data-kbdel="' + k.knowledgeId + '">删除</button></td></tr>'
          );
        },
        "暂无知识",
      ) +
      '<div class="ops" style="margin-top:8px"><button class="btn btn-sm" id="kb-prev"' + (ui.page <= 1 ? " disabled" : "") + '>上一页</button><span class="hint">' + start + "–" + end + " / " + fmtNum(ktotal) + "（" + ui.page + "/" + pages + "）</span>" +
      '<button class="btn btn-sm" id="kb-next"' + (ui.page >= pages ? " disabled" : "") + ">下一页</button></div>" +
      "</div></div>";

    // ---------- 事件绑定 ----------
    const viSync = async () => {
      try {
        const r = await api("/business/vulnintel/sync", { method: "POST", body: {} });
        toast(r.msg || "同步已启动");
        await render();
      } catch (e) {
        toast(e.message, "err");
      }
    };
    if ($("#vi-sync")) $("#vi-sync").onclick = viSync;
    if ($("#vi-toggle")) {
      $("#vi-toggle").onclick = async () => {
        try {
          await api("/business/vulnintel/config", { method: "PUT", body: { items: { enabled: cfg.enabled ? "false" : "true" } } });
          toast(cfg.enabled ? "已关闭定时同步" : "已开启定时同步");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#vi-refresh")) $("#vi-refresh").onclick = () => render();
    if ($("#vi-probe")) {
      $("#vi-probe").onclick = async () => {
        try {
          $("#vi-probe-out").innerHTML = '<div class="loading">探测中…</div>';
          const r = await api("/business/vulnintel/probe", { method: "POST", body: { source: "nvd" } });
          const d = r.data || {};
          $("#vi-probe-out").innerHTML =
            '<div class="meta-row">' + badge(d.ok ? "可达" : "不可达", d.ok ? "st-completed" : "st-failed") +
            badge("HTTP " + (d.statusCode ?? "-"), "tier") + badge("耗时 " + (d.latencyMs ?? 0) + "ms", "tier") + "</div>" +
            (d.error ? '<pre class="code">' + esc(d.error) + "</pre>" : "");
        } catch (e) {
          $("#vi-probe-out").innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>";
        }
      };
    }
    if ($("#vi-cfg-save")) {
      $("#vi-cfg-save").onclick = async () => {
        try {
          const items = {
            enabled: $("#vi-en").value,
            poc_enabled: $("#vi-poc").value,
            epss_enabled: $("#vi-epss-en").value,
            backfill_days: Number($("#vi-backfill").value) || 0,
            max_runtime_minutes: Number($("#vi-maxmin").value) || 30,
            proxy: $("#vi-proxy").value.trim(),
          };
          if ($("#vi-nvd").value.trim()) items.nvd_api_key = $("#vi-nvd").value.trim();
          if ($("#vi-gh").value.trim()) items.github_token = $("#vi-gh").value.trim();
          const r = await api("/business/vulnintel/config", { method: "PUT", body: { items } });
          toast(r.msg || "情报配置已保存");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#vi-cancel")) {
      $("#vi-cancel").onclick = async () => {
        try {
          const r = await api("/business/vulnintel/sync/cancel", { method: "POST" });
          toast(r.msg || "已发送取消信号");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    const importJsonOrUrl = async (inputId, path) => {
      const raw = $("#" + inputId).value.trim();
      if (!raw) return toast("请输入 URL 或 JSON 数组", "err");
      let body;
      if (raw.startsWith("[") || raw.startsWith("{")) {
        try {
          const parsed = JSON.parse(raw);
          body = { entries: Array.isArray(parsed) ? parsed : parsed.entries || [] };
        } catch {
          return toast("JSON 解析失败", "err");
        }
      } else {
        body = { url: raw };
      }
      try {
        const r = await api(path, { method: "POST", body });
        toast(r.msg || "导入完成");
        await render();
      } catch (e) { toast(e.message, "err"); }
    };
    if ($("#vi-epss-go")) $("#vi-epss-go").onclick = () => importJsonOrUrl("vi-epss", "/business/vulnintel/epss/import");
    if ($("#vi-pocs-go")) $("#vi-pocs-go").onclick = () => importJsonOrUrl("vi-pocs", "/business/vulnintel/pocs/import");
    if ($("#vi-nuclei-go")) {
      $("#vi-nuclei-go").onclick = async () => {
        try {
          toast("同步 nuclei 模板中（首次会自动克隆官方库，可能耗时较长）…");
          const r = await api("/business/vulnintel/nuclei/sync", { method: "POST", body: { dir: $("#vi-nuclei").value.trim() } });
          if (r.data && r.data.configured === false) {
            toast(r.data.error || "目录不存在", "err");
          } else {
            toast(r.msg || "同步完成");
          }
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }

    // 知识库筛选
    const bindFilter = (id, key) => {
      const node = $("#" + id);
      if (!node) return;
      node.onchange = () => {
        ui[key] = node.value;
        ui.page = 1;
        render();
      };
    };
    bindFilter("kb-f-status", "status");
    bindFilter("kb-f-layer", "layer");
    bindFilter("kb-f-product", "product");
    bindFilter("kb-f-class", "vulnClass");
    bindFilter("kb-f-quality", "quality");
    const applySearch = () => {
      ui.q = $("#kb-q").value.trim();
      ui.page = 1;
      render();
    };
    if ($("#kb-search")) $("#kb-search").onclick = applySearch;
    if ($("#kb-q")) {
      $("#kb-q").onkeydown = (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          applySearch();
        }
      };
    }
    if ($("#kb-new")) $("#kb-new").onclick = () => openKbModal(null);
    if ($("#kb-prev")) {
      $("#kb-prev").onclick = () => {
        if (ui.page > 1) {
          ui.page -= 1;
          render();
        }
      };
    }
    if ($("#kb-next")) {
      $("#kb-next").onclick = () => {
        if (ui.page < pages) {
          ui.page += 1;
          render();
        }
      };
    }

    el.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d = btn.dataset;
      if (!d || (!d.kbedit && !d.kbdel)) return;
      try {
        if (d.kbedit) {
          const k = cache.kbRows.find((x) => String(x.knowledgeId) === d.kbedit);
          if (k) openKbModal(k);
        } else if (d.kbdel) {
          if (!confirm("确认删除该知识条目？")) return;
          await api("/business/knowledge/" + d.kbdel, { method: "DELETE" });
          toast("已删除");
          await render();
        }
      } catch (e) { toast(e.message, "err"); }
    };
  }

  await render();
};

  // 独立知识库页（对齐原版 /system/knowledge）：统计 + 检索质量 + 筛选 + 增删改。
  views.knowledge = async (el) => {
    const ui = { page: 1, status: "", layer: "", product: "", vulnClass: "", quality: "", q: "" };
    const LAYER_LABEL = { evidence: "证据", weakness: "弱点", general: "通用", infra: "基础设施" };
    const STATUS_LABEL = { approved: "已采纳", draft: "草稿", deprecated: "已弃用" };
    const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");
    const pct1 = (v) => (Number(v || 0) * 100).toFixed(1) + "%";
    const layerBadge = (l) => badge(LAYER_LABEL[l] || l || "-", "tier");
    const kbStatusBadge = (st) => badge(STATUS_LABEL[st] || st || "-", st === "approved" ? "st-completed" : st === "deprecated" ? "st-failed" : "st-paused");
    const stat = (label, num, sub) =>
      '<div class="stat"><div class="stat-label">' + esc(label) + '</div><div class="stat-num">' + num + "</div>" + (sub ? '<div class="stat-sub">' + sub + "</div>" : "") + "</div>";
    const selOpt = (v, cur, label) => '<option value="' + esc(v) + '"' + (String(cur || "") === v ? " selected" : "") + ">" + esc(label) + "</option>";
    const arrJoin = (v) => (Array.isArray(v) ? v.join(",") : String(v || ""));
    const shortUrl = (u) => {
      const s = String(u || "");
      return s.length > 48 ? s.slice(0, 45) + "…" : s;
    };
    const cache = { kbRows: [] };
    const buildQs = () => {
      const qs = new URLSearchParams();
      qs.set("page", String(ui.page));
      qs.set("pageSize", "20");
      if (ui.status) qs.set("status", ui.status);
      if (ui.layer) qs.set("layer", ui.layer);
      if (ui.product) qs.set("product", ui.product);
      if (ui.vulnClass) qs.set("vulnClass", ui.vulnClass);
      if (ui.quality) qs.set("minQuality", ui.quality);
      if (ui.q) qs.set("keyword", ui.q);
      return qs.toString();
    };
    const openKbModal = (k) => {
      const isEdit = !!k;
      const curLayer = (k && k.layer) || "general";
      const curStatus = (k && k.status) || "draft";
      openModal(
        isEdit ? "编辑知识 #" + k.knowledgeId : "新建知识",
        '<div class="form-stack">' +
          '<label>标题<input id="kf-title" value="' + esc(k ? k.title : "") + '"/></label>' +
          '<label>描述<input id="kf-desc" value="' + esc(k ? k.description || "" : "") + '"/></label>' +
          '<div class="form-row">' +
          '<label>分层<select id="kf-layer">' + selOpt("evidence", curLayer, "证据") + selOpt("weakness", curLayer, "弱点") + selOpt("general", curLayer, "通用") + selOpt("infra", curLayer, "基础设施") + "</select></label>" +
          '<label>状态<select id="kf-status">' + selOpt("approved", curStatus, "已采纳") + selOpt("draft", curStatus, "草稿") + selOpt("deprecated", curStatus, "已弃用") + "</select></label>" +
          '<label>质量分(0-100)<input id="kf-quality" value="' + esc(k ? Math.round((k.qualityScore || 0) * 100) : 0) + '"/></label>' +
          "</div>" +
          '<div class="form-row">' +
          '<label>产品（逗号分隔）<input id="kf-products" value="' + esc(arrJoin(k ? k.products : "")) + '"/></label>' +
          '<label>漏洞类（逗号分隔）<input id="kf-classes" value="' + esc(arrJoin(k ? k.vulnClasses : "")) + '"/></label>' +
          '<label>平台（逗号分隔）<input id="kf-platforms" value="' + esc(arrJoin(k ? k.platforms : "")) + '"/></label>' +
          "</div>" +
          '<div class="form-row">' +
          '<label>标签（逗号分隔）<input id="kf-tags" value="' + esc(k ? k.tags || "" : "") + '"/></label>' +
          '<label>来源 URL<input id="kf-source" value="' + esc(k ? k.source || "" : "") + '"/></label>' +
          "</div>" +
          '<label>命令（每行一条）<textarea id="kf-commands" rows="3">' + esc(Array.isArray(k && k.commands) ? k.commands.join("\n") : "") + "</textarea></label>" +
          '<label>内容<textarea id="kf-content" rows="6">' + esc(k ? k.content || "" : "") + "</textarea></label>" +
          '<div class="ops"><button class="btn btn-primary" id="kf-save">保存</button></div></div>',
        true,
      );
      $("#kf-save").onclick = async () => {
        try {
          const body = {
            title: $("#kf-title").value.trim(),
            description: $("#kf-desc").value.trim(),
            content: $("#kf-content").value,
            layer: $("#kf-layer").value,
            status: $("#kf-status").value,
            qualityScore: (Number($("#kf-quality").value) || 0) / 100,
            products: $("#kf-products").value.trim(),
            vulnClasses: $("#kf-classes").value.trim(),
            platforms: $("#kf-platforms").value.trim(),
            tags: $("#kf-tags").value.trim(),
            source: $("#kf-source").value.trim(),
            commands: $("#kf-commands").value
              .split("\n")
              .map((s) => s.trim())
              .filter(Boolean),
          };
          if (isEdit) {
            body.knowledgeId = k.knowledgeId;
            await api("/business/knowledge", { method: "PUT", body });
          } else {
            await api("/business/knowledge", { method: "POST", body });
          }
          toast("知识已保存");
          closeModal();
          await render();
        } catch (e) {
          toast(e.message, "err");
        }
      };
    };

    async function render() {
      const [kb, kbs, kbf] = await Promise.all([
        api("/business/knowledge/list?" + buildQs()),
        api("/business/knowledge/stats"),
        api("/business/knowledge/facets"),
      ]);
      const kbData = kb.data || {};
      const krows = kbData.rows || [];
      const ktotal = kbData.total != null ? kbData.total : krows.length;
      const ks = kbs.data || {};
      const kc = ks.counts || {};
      const rs = ks.retrievalStats || {};
      const kbfd = kbf.data || {};
      const products = kbfd.products || [];
      const classes = kbfd.vulnClasses || [];
      const pages = Math.max(1, Math.ceil(ktotal / 20));
      const start = ktotal ? (ui.page - 1) * 20 + 1 : 0;
      const end = Math.min(ktotal, ui.page * 20);
      cache.kbRows = krows;

      const filters =
        '<select id="kbp-f-status">' + selOpt("", ui.status, "全部状态") + selOpt("approved", ui.status, "已采纳") + selOpt("draft", ui.status, "草稿") + selOpt("deprecated", ui.status, "已弃用") + "</select>" +
        '<select id="kbp-f-layer">' + selOpt("", ui.layer, "全部分层") + selOpt("evidence", ui.layer, "证据") + selOpt("weakness", ui.layer, "弱点") + selOpt("general", ui.layer, "通用") + selOpt("infra", ui.layer, "基础设施") + "</select>" +
        '<select id="kbp-f-product">' + selOpt("", ui.product, "全部产品") + products.map((p) => selOpt(p.value, ui.product, p.value + " (" + p.count + ")")).join("") + "</select>" +
        '<select id="kbp-f-class">' + selOpt("", ui.vulnClass, "全部漏洞类") + classes.map((c) => selOpt(c.value, ui.vulnClass, c.value + " (" + c.count + ")")).join("") + "</select>" +
        '<select id="kbp-f-quality">' + selOpt("", ui.quality, "质量不限") + selOpt("0.4", ui.quality, "质量 ≥ 40") + selOpt("0.5", ui.quality, "质量 ≥ 50") + selOpt("0.6", ui.quality, "质量 ≥ 60") + "</select>" +
        '<input id="kbp-q" value="' + esc(ui.q) + '" placeholder="搜索标题 / 描述 / 内容 / 标签"/>' +
        '<button class="btn btn-sm btn-primary" id="kbp-search">检索</button>';

      el.innerHTML =
        '<div class="card"><div class="card-head"><b>知识库</b><span class="hint">沉淀方法论与任务经验，供 planner / worker 检索引用；草稿需采纳后才进入默认检索</span>' +
        '<button class="btn btn-sm btn-primary" id="kbp-new">＋ 新建知识</button></div><div class="card-body">' +
        '<div class="stat-grid">' +
        stat("知识库", fmtNum(ks.total ?? ktotal), "") +
        stat("已采纳", fmtNum(kc.approved ?? 0), "") +
        stat("草稿", fmtNum(kc.draft ?? 0), "") +
        stat("已弃用", fmtNum(kc.deprecated ?? 0), "") +
        stat("近 7 天检索", fmtNum(rs.total ?? 0), "") +
        stat("无结果率", pct1(rs.zeroResultRate ?? 0), "") +
        stat("P95 延迟", fmtNum(rs.p95LatencyMs ?? 0) + " ms", "") +
        stat("Actor+Task 归因率", pct1(rs.attributedRate ?? 0), "") +
        "</div>" +
        '<div class="form-grid" style="margin-bottom:8px">' + filters + "</div>" +
        dataTable(
          ["标题", "分层", "状态", "来源", "产品 / 漏洞类", "质量", "采纳", "更新", "操作"],
          krows,
          (k) => {
            const prods = (Array.isArray(k.products) ? k.products : []).join(",");
            const clss = (Array.isArray(k.vulnClasses) ? k.vulnClasses : []).join(",");
            const src = k.origin === "seed" ? "内置/知识包" : k.origin || k.source || "";
            return (
              "<tr><td><b>" + esc(k.title) + "</b>" + (k.description ? '<div class="sub">' + esc(k.description) + "</div>" : "") +
              "</td><td>" + layerBadge(k.layer) + "</td><td>" + kbStatusBadge(k.status) + "</td><td>" + esc(src) +
              (k.source && k.origin === "seed" ? '<div class="sub mono">' + esc(shortUrl(k.source)) + "</div>" : "") +
              "</td><td>" + (esc(prods) || "-") + (clss ? '<div class="sub">' + esc(clss) + "</div>" : "") +
              '</td><td class="mono">' + Math.round((k.qualityScore || 0) * 100) + '</td><td class="mono">' + (k.uses ?? 0) +
              '</td><td class="mono">' + esc((k.updateTime || "").slice(0, 16)) +
              '</td><td class="ops"><button class="btn btn-sm" data-kbedit="' + k.knowledgeId + '">编辑</button><button class="btn btn-sm btn-danger" data-kbdel="' + k.knowledgeId + '">删除</button></td></tr>'
            );
          },
          "暂无知识",
        ) +
        '<div class="ops" style="margin-top:8px"><button class="btn btn-sm" id="kbp-prev"' + (ui.page <= 1 ? " disabled" : "") + '>上一页</button><span class="hint">' + start + "–" + end + " / " + fmtNum(ktotal) + "（" + ui.page + "/" + pages + "）</span>" +
        '<button class="btn btn-sm" id="kbp-next"' + (ui.page >= pages ? " disabled" : "") + ">下一页</button></div>" +
        "</div></div>";

      const bindFilter = (id, key) => {
        const node = $("#" + id);
        if (!node) return;
        node.onchange = () => {
          ui[key] = node.value;
          ui.page = 1;
          render();
        };
      };
      bindFilter("kbp-f-status", "status");
      bindFilter("kbp-f-layer", "layer");
      bindFilter("kbp-f-product", "product");
      bindFilter("kbp-f-class", "vulnClass");
      bindFilter("kbp-f-quality", "quality");
      const applySearch = () => {
        ui.q = $("#kbp-q").value.trim();
        ui.page = 1;
        render();
      };
      if ($("#kbp-search")) $("#kbp-search").onclick = applySearch;
      if ($("#kbp-q")) {
        $("#kbp-q").onkeydown = (ev) => {
          if (ev.key === "Enter") {
            ev.preventDefault();
            applySearch();
          }
        };
      }
      if ($("#kbp-new")) $("#kbp-new").onclick = () => openKbModal(null);
      if ($("#kbp-prev")) {
        $("#kbp-prev").onclick = () => {
          if (ui.page > 1) {
            ui.page -= 1;
            render();
          }
        };
      }
      if ($("#kbp-next")) {
        $("#kbp-next").onclick = () => {
          if (ui.page < pages) {
            ui.page += 1;
            render();
          }
        };
      }
      el.onclick = async (ev) => {
        const btn = ev.target.closest("button");
        if (!btn) return;
        const d = btn.dataset;
        if (!d || (!d.kbedit && !d.kbdel)) return;
        try {
          if (d.kbedit) {
            const k = cache.kbRows.find((x) => String(x.knowledgeId) === d.kbedit);
            if (k) openKbModal(k);
          } else if (d.kbdel) {
            if (!confirm("确认删除该知识条目？")) return;
            await api("/business/knowledge/" + d.kbdel, { method: "DELETE" });
            toast("已删除");
            await render();
          }
        } catch (e) {
          toast(e.message, "err");
        }
      };
    }
    await render();
  };
}
