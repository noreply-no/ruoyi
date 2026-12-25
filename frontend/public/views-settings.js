// 系统设置视图 — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
export function registerSettingsViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;
views.settings = async (el) => {
  const [full, jobs, sched, resr, nmeta, nch, ndel, tokr, auditr, auditAll, logsAll, sbxr] = await Promise.all([
    api("/business/settings/full"),
    api("/business/cleanup/jobs").catch(() => ({ data: [] })),
    api("/business/scheduler/status").catch(() => ({ data: {} })),
    api("/business/resource").catch(() => ({ data: {} })),
    api("/business/notify/meta").catch(() => ({ data: {} })),
    api("/business/notify/channel/list").catch(() => ({ data: [] })),
    api("/business/notify/delivery/list?limit=30").catch(() => ({ data: [] })),
    api("/business/api-token/list").catch(() => ({ data: { tokens: [] } })),
    api("/business/config/audit?limit=20").catch(() => ({ data: [] })),
    api("/monitor/audit/list?limit=20").catch(() => ({ data: [] })),
    api("/monitor/logs/list?limit=30").catch(() => ({ data: { rows: [] } })),
    api("/business/sandbox/status").catch(() => ({ data: {} })),
  ]);
  const d = full.data || {};
  const sbx = sbxr.data || {};
  const items = d.items || [];
  const val = (k) => {
    const it = items.find((x) => x.key === k);
    return it ? it.value || "" : "";
  };
  const rt = d.runtime || {};
  const hd = d.hostd || {};
  const caps = d.capabilities || [];
  const pv = (sched.data && sched.data.peakValley) || { enabled: false, peakStart: "09:00", peakEnd: "18:00" };
  const res = resr.data || {};
  const nm = nmeta.data || {};
  const nchRows = nch.data || [];
  const ndelRows = Array.isArray(ndel.data) ? ndel.data : [];
  let pvParsed = pv;
  if (typeof val("biz.scheduler.peak_valley") === "string" && val("biz.scheduler.peak_valley").trim()) {
    try {
      const x = JSON.parse(val("biz.scheduler.peak_valley"));
      if (x && typeof x === "object") pvParsed = x;
    } catch {}
  }
  const secretPlaceholder = (k) => (val(k) ? "已配置（留空保持不变，输入新值覆盖）" : "未配置");
  el.innerHTML =
    '<div class="settings-grid">' +
    '<div class="card"><div class="card-head"><b>' + t("settings.sec.title", "安全加固") + '</b><span class="hint">' + t("settings.sec.hint", "Host 白名单即时生效；路径前缀需重启后端") + '</span></div><div class="card-body form-stack">' +
    '<label>' + t("settings.sec.hostAllow", "管理面 Host 白名单（逗号分隔，支持 * 与 *.suffix）") + '<input id="set-host-allow" value="' + esc(val("sys.admin.hostAllow") || rt.hostAllow || "") + '" placeholder="留空不限制，如 admin.example.com,*.example.com"/></label>' +
    '<label>' + t("settings.sec.pathPrefix", "管理面路径前缀（如 /ruoyi-admin，留空不启用）") + '<input id="set-path-prefix" value="' + esc(val("sys.admin.pathPrefix") || rt.pathPrefix || "") + '" placeholder="/ruoyi-admin"/></label>' +
    '<label>' + t("settings.sec.captcha", "登录验证码") + '<select id="set-captcha"><option value="true"' + (String(val("sys.account.captchaEnabled") || "true") === "true" ? " selected" : "") + '>' + t("settings.sec.on", "开启") + '</option><option value="false"' + (String(val("sys.account.captchaEnabled") || "true") === "false" ? " selected" : "") + '>' + t("settings.sec.offDebug", "关闭（仅调试）") + '</option></select></label>' +
    '<div class="meta-row">' + badge("" + t('settings.sec.publicUrl', '公开地址') + " " + (rt.publicBaseUrl || "未配置"), "tier") + badge("CORS " + (rt.corsOrigins || "*"), "tier") + badge("BabelTele " + (rt.babelteleTier || ""), "tier") + "</div>" +
    '<div class="ops"><button class="btn btn-primary btn-sm" id="set-sec-save">' + t("settings.sec.save", "保存安全设置") + '</button><button class="btn btn-sm" id="set-pwd">' + t("settings.sec.changePwd", "修改我的密码") + '</button><button class="btn btn-sm" id="set-mfa">' + t("settings.sec.mfa", "MFA 与恢复码") + '</button><button class="btn btn-sm" id="set-revoke">' + t("settings.sec.revoke", "吊销会话") + '</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.scope.title", "范围自动审批") + '</b><span class="hint">' + t("settings.scope.hint", "Agent 申请扩范围策略") + '</span></div><div class="card-body form-stack">' +
    '<select id="set-scope"><option value="off"' + (val("biz.scope.auto_approve") === "off" ? " selected" : "") + '>off（人工逐条审批，默认）</option><option value="covered"' + (val("biz.scope.auto_approve") === "covered" ? " selected" : "") + '>covered（仅已覆盖自动批准）</option><option value="all"' + (val("biz.scope.auto_approve") === "all" ? " selected" : "") + '>all（申请即批准）</option></select>' +
    '<p class="hint">防失控：公共后缀、过宽网段、任务目标拼写变体一律拒绝；Agent 只能撤回自己添加的范围。</p>' +
    '<button class="btn btn-primary btn-sm" id="set-scope-save">' + t("settings.scope.save", "保存范围策略") + '</button></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.search.title", "联网搜索（环境探测自动启用）") + '</b></div><div class="card-body form-stack">' +
    '<div class="form-row"><label>' + t("settings.search.provider", "后端") + '<select id="set-search-provider"><option value=""' + (!val("biz.search.provider") ? " selected" : "") + '>' + t("settings.search.auto", "自动探测") + '</option>' + ["deepseek", "tavily", "serper", "brave", "generic"].map((p) => '<option value="' + p + '"' + (val("biz.search.provider") === p ? " selected" : "") + ">" + p + "</option>").join("") + "</select></label>" +
    '<label>' + t("settings.search.base", "网关地址") + '<input id="set-search-base" value="' + esc(val("biz.search.base_url")) + '" placeholder="generic 网关 / 自定义 base"/></label></div>' +
    '<label>' + t("settings.search.apiKey", "通用 API Key") + '<input id="set-search-key" value="' + esc(val("biz.search.api_key")) + '" placeholder="' + secretPlaceholder("biz.search.api_key") + '"/></label>' +
    '<div class="form-row"><label>DeepSeek Key<input id="set-search-ds" value="' + esc(val("biz.search.deepseek_key")) + '" placeholder="' + secretPlaceholder("biz.search.deepseek_key") + '"/></label><label>Tavily Key<input id="set-search-tv" value="' + esc(val("biz.search.tavily_key")) + '" placeholder="' + secretPlaceholder("biz.search.tavily_key") + '"/></label></div>' +
    '<div class="form-row"><label>Serper Key<input id="set-search-sp" value="' + esc(val("biz.search.serper_key")) + '" placeholder="' + secretPlaceholder("biz.search.serper_key") + '"/></label><label>Brave Key<input id="set-search-br" value="' + esc(val("biz.search.brave_key")) + '" placeholder="' + secretPlaceholder("biz.search.brave_key") + '"/></label></div>' +
    '<div class="form-row"><input id="set-search-test-q" placeholder="测试搜索关键词" value="ruoyi penetration testing"/><button class="btn btn-sm" id="set-search-test">' + t("settings.search.test", "测试搜索") + '</button><button class="btn btn-primary btn-sm" id="set-search-save">' + t("settings.search.save", "保存搜索设置") + '</button></div>' +
    '<div id="set-search-out"></div></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.vision.title", "视觉分析（视觉模型探测）") + '</b></div><div class="card-body form-stack">' +
    '<div class="form-row"><label>' + t("settings.vision.base", "网关地址") + '<input id="set-vis-base" value="' + esc(val("biz.vision.base_url")) + '" placeholder="https://api.openai.com/v1"/></label><label>' + t("settings.vision.model", "模型") + '<input id="set-vis-model" value="' + esc(val("biz.vision.model")) + '" placeholder="gpt-4o / qwen-vl 等"/></label></div>' +
    '<div class="form-row"><label>API Key<input id="set-vis-key" value="' + esc(val("biz.vision.api_key")) + '" placeholder="' + secretPlaceholder("biz.vision.api_key") + '"/></label><label>LLM 通道 ID<input id="set-vis-pid" value="' + esc(val("biz.llm.vision.profile_id")) + '" placeholder="可选：role=vision 的通道 ID"/></label></div>' +
    '<p class="hint">也可在「LLM 通道池」把某通道角色设为 vision，或在模型名中使用 gpt-4o/claude-3/gemini/qwen-vl 等视觉模型名。</p>' +
    '<button class="btn btn-primary btn-sm" id="set-vis-save">' + t("settings.vision.save", "保存视觉设置") + '</button></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.ret.title", "流量保留与清理") + '</b></div><div class="card-body form-stack">' +
    '<div class="form-row"><label>' + t("settings.ret.days", "保留天数（0=关闭）") + '<input id="set-ret-days" value="' + esc(val("biz.traffic.retention_days") || "0") + '"/></label><button class="btn btn-primary btn-sm" id="set-ret-save">保存</button><button class="btn btn-sm" id="set-ret-clean">' + t("settings.ret.dryRun", "dry-run 预览") + '</button></div>' +
    '<div id="set-ret-out"></div>' +
    dataTable(["ID", "类型", "详情", "删除数", "dryRun", "时间", "操作"], (jobs.data || []).slice(0, 20), (j) => "<tr><td>#" + j.cleanupId + "</td><td>" + esc(j.kind) + '</td><td class="mono">' + esc((j.detail || "").slice(0, 50)) + "</td><td>" + j.deleted + "</td><td>" + (j.dryRun ? "是" : "否") + '</td><td class="mono">' + esc(fmtTime(j.createTime)) + '</td><td class="ops"><button class="btn btn-sm" data-retry="' + j.cleanupId + '">重试</button></td></tr>') +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>' + t("settings.pv.title", "峰谷调度") + '</b></div><div class="card-body form-stack">' +
    '<div class="form-row"><label>' + t("settings.pv.enable", "启用") + '<select id="set-pv-en"><option value="false"' + (pvParsed.enabled ? "" : " selected") + '>' + t("settings.pv.off", "关闭") + '</option><option value="true"' + (pvParsed.enabled ? " selected" : "") + '>' + t("settings.pv.on", "开启") + '</option></select></label><label>' + t("settings.pv.start", "峰值开始") + '<input id="set-pv-start" value="' + esc(pvParsed.peakStart || "09:00") + '"/></label><label>' + t("settings.pv.end", "峰值结束") + '<input id="set-pv-end" value="' + esc(pvParsed.peakEnd || "18:00") + '"/></label><button class="btn btn-primary btn-sm" id="set-pv-save">' + t("settings.pv.save", "保存峰谷配置") + '</button></div>' +
    '<p class="hint">峰值时段内引擎自动暂停等待谷时恢复；当前时间 ' + esc((sched.data && sched.data.currentTime) || "") + "，运行中任务 " + ((sched.data && sched.data.runningTasks) || []).length + " 个。</p></div></div>" +
    '<div class="card"><div class="card-head"><b>' + t("settings.llm.title", "LLM 通道与定价") + '</b><span class="hint">' + t("settings.llm.hint", "通道角色路由 + 成本统计") + '</span></div><div class="card-body">' +
    dataTable(["ID", "通道", "模型", "角色", "未配置", "默认", "操作"], d.llmProfiles || [], (p) =>
      "<tr><td>#" + p.profileId + "</td><td><b>" + esc(p.profileName) + '</b></td><td class="mono">' + esc(p.model) + '</td><td><select data-role-sel="' + p.profileId + '">' + ["", "planner", "worker", "mainagent", "judge", "reporter", "vision"].map((r) => '<option value="' + r + '"' + ((p.role || "") === r ? " selected" : "") + ">" + (r || "" + t('settings.llm.general', '通用') + "") + "</option>").join("") + "</select></td><td>" + (p.mock ? "是（无 Base URL）" : "否") + "</td><td>" + (p.isDefault ? "是" : "否") + '</td><td class="ops"><button class="btn btn-sm" data-role-save="' + p.profileId + '">' + t("settings.llm.saveRole", "保存角色") + '</button></td></tr>') +
    '<div class="form-row" style="margin-top:10px"><input id="set-price-model" placeholder="' + esc(t("settings.llm.modelName", "模型名")) + '"/><input id="set-price-in" placeholder="' + esc(t("settings.llm.inputPrice", "输入 $/1M")) + '"/><input id="set-price-out" placeholder="' + esc(t("settings.llm.outputPrice", "输出 $/1M")) + '"/><button class="btn btn-sm btn-primary" id="set-price-save">' + t("settings.llm.savePrice", "保存模型定价") + '</button></div>' +
    dataTable(["模型", "输入 $/1M", "输出 $/1M", "缓存读 $/1M"], d.pricing || [], (p) => '<tr><td class="mono">' + esc(p.model) + "</td><td>" + p.inputPerM + "</td><td>" + p.outputPerM + "</td><td>" + (p.cacheReadPerM ?? 0) + "</td></tr>") +
    '<div class="meta-row" style="margin-top:8px"><button class="btn btn-sm" onclick="location.hash=\'#/llm\'">' + t("settings.llm.open", "打开 LLM 通道池页面") + '</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.caps.title", "环境能力与宿主助手") + '</b></div><div class="card-body">' +
    '<div class="banner ' + (hd.running ? "banner-ok" : "banner-warn") + '">' + esc(hd.banner || "") + "</div>" +
    '<div class="meta-row" style="margin-bottom:8px">' + badge("沙箱 " + (sbx.enabled ? "已启用" : "未启用"), sbx.enabled ? "st-completed" : "tier") + badge("Docker " + (sbx.dockerAvailable ? "可用" : "不可用"), sbx.dockerAvailable ? "st-completed" : "st-failed") + badge("镜像 " + (sbx.image || "-"), "tier") + badge("隔离网络 " + (sbx.network || "-"), "tier") + badge("运行容器 " + (sbx.runningCount ?? 0), (sbx.runningCount ?? 0) > 0 ? "st-completed" : "tier") + badge("工作目录 " + (sbx.workdir || "-"), "tier") + "</div>" +
    '<p class="hint">沙箱通过 Docker 一次性容器执行所有工具调用（--network 隔离 + 只挂载任务工作目录）；未启用时回退到宿主直连执行。可在任务结束后自动清理，也可按任务 ID 手动销毁：<button class="btn btn-sm" id="set-sbx-reset">销毁任务沙箱</button></p>' +
    caps.map((c) => '<div class="cap-row">' + badge(c.available ? "" + t('settings.caps.available', '可用') + "" : "未配置", c.available ? "st-completed" : "tier") + " <b>" + esc(c.name) + "</b> <span class=\"sub\">" + esc(c.detail || "") + "</span></div>").join("") +
    '<div class="meta-row" style="margin-top:8px"><button class="btn btn-sm" onclick="location.hash=\'#/tools\'">' + t("settings.caps.hostDetail", "宿主环境详情") + '</button><button class="btn btn-sm" onclick="location.hash=\'#/ops\'">' + t("settings.caps.tls", "TLS / 自更新") + '</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.pref.title", "界面偏好") + '</b><span class="hint">' + t("settings.pref.hint", "发送快捷键仅保存在本地浏览器，跨标签页 / 跨页面实时同步；中文输入法组合输入期间不会误发送") + '</span></div><div class="card-body form-row">' +
    '<label>' + t("settings.pref.sendMode", "对话发送方式") + '<select id="set-chat-send-mode">' + CHAT_SEND_MODE_OPTIONS.map((o) => '<option value="' + o.value + '"' + (getChatSendMode() === o.value ? " selected" : "") + ">" + esc(o.label) + "</option>").join("") + '</select></label></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.art.title", "附件配额与文档预览") + '</b><span class="hint">' + t("settings.art.hint", "默认不限制数量与容量；留空或 0 表示不限制，仅填写正数才启用配额") + '</span></div><div class="card-body form-stack">' +
    '<div class="form-row"><label>' + t("settings.art.count", "每任务附件数量上限") + '<input id="set-art-count" value="' + esc(val("biz.artifact.max_count") || "0") + '" placeholder="0 = 不限制（默认）"/></label>' +
    '<label>' + t("settings.art.mb", "每任务容量上限（MB）") + '<input id="set-art-mb" value="' + esc(val("biz.artifact.max_bytes") ? Math.round((Number(val("biz.artifact.max_bytes")) / 1048576) * 10) / 10 : 0) + '" placeholder="0 = 不限制（默认）"/></label>' +
    '<label>' + t("settings.art.pages", "文档预览最大页数") + '<input id="set-doc-pages" value="' + esc(val("biz.docpreview.max_pages") || "3") + '" placeholder="1-10，默认 3"/></label></div>' +
    '<div class="ops"><button class="btn btn-primary btn-sm" id="set-art-save">' + t("settings.art.save", "保存附件配额与预览设置") + '</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.defense.title", "安全防线与自动化") + '</b><span class="hint">' + t("settings.defense.hint", "蜜罐防线 / OPSEC 统一 UA / LLM 拒答守卫 / 资产补全 / 自动 GC / 情报定时刷新") + '</span></div><div class="card-body form-stack">' +
    '<div class="form-row"><label>蜜罐防线<select id="set-hg-en"><option value="true"' + (val("biz.honeyguard.enabled") !== "false" ? " selected" : "") + '>开启</option><option value="false"' + (val("biz.honeyguard.enabled") === "false" ? " selected" : "") + '>关闭</option></select></label><label>蜜罐动作<select id="set-hg-mode">' + ["audit", "ask", "block"].map((m) => '<option value="' + m + '"' + ((val("biz.honeyguard.mode") || "audit") === m ? " selected" : "") + ">" + m + "</option>").join("") + '</select></label></div>' +
    '<div class="form-row"><label>OPSEC 统一 UA<select id="set-op-en"><option value="true"' + (val("biz.opsec.identity_enabled") !== "false" ? " selected" : "") + '>开启</option><option value="false"' + (val("biz.opsec.identity_enabled") === "false" ? " selected" : "") + '>关闭</option></select></label><label>自定义 UA<input id="set-op-ua" value="' + esc(val("biz.opsec.user_agent")) + '" placeholder="留空使用内置浏览器 UA"/></label></div>' +
    '<div class="form-row"><label>低可见横向守卫<select id="set-lo-en"><option value="true"' + (val("biz.opsec.lateral_enabled") !== "false" ? " selected" : "") + '>开启</option><option value="false"' + (val("biz.opsec.lateral_enabled") === "false" ? " selected" : "") + '>关闭</option></select></label><label>最小间隔（秒）<input id="set-lo-interval" value="' + esc(val("biz.opsec.lateral_min_interval_sec") || "90") + '" placeholder="默认 90"/></label><label>抖动 ±%<input id="set-lo-jitter" value="' + esc(val("biz.opsec.lateral_jitter_pct") || "30") + '" placeholder="默认 30"/></label><label>单资产每日上限<input id="set-lo-max" value="' + esc(val("biz.opsec.lateral_max_per_host_day") || "3") + '" placeholder="默认 3"/></label><label>高噪声手法<select id="set-lo-mode"><option value="block"' + ((val("biz.opsec.lateral_high_noise_mode") || "block") === "block" ? " selected" : "") + '>拦截（推荐）</option><option value="allow"' + (val("biz.opsec.lateral_high_noise_mode") === "allow" ? " selected" : "") + '>放行</option></select></label></div>' +
    '<div class="form-row"><label>RoE 强制已批准范围<select id="set-roe-scope"><option value="true"' + (val("biz.roe.require_scope") !== "false" ? " selected" : "") + '>开启（fail-closed）</option><option value="false"' + (val("biz.roe.require_scope") === "false" ? " selected" : "") + '>关闭</option></select></label><label>授权窗口开始<input id="set-roe-ws" value="' + esc(val("biz.roe.window_start")) + '" placeholder="YYYY-MM-DD HH:MM:SS，留空不限"/></label><label>授权窗口结束<input id="set-roe-we" value="' + esc(val("biz.roe.window_end")) + '" placeholder="YYYY-MM-DD HH:MM:SS，留空不限"/></label><label>全局最大 RPS<input id="set-roe-rps" value="' + esc(val("biz.roe.max_rps") || "0") + '" placeholder="0=不限制"/></label></div>' +
    '<div class="form-row"><label>LLM 拒答守卫<select id="set-lg-en"><option value="true"' + (val("biz.llmguard.enabled") !== "false" ? " selected" : "") + '>开启</option><option value="false"' + (val("biz.llmguard.enabled") === "false" ? " selected" : "") + '>关闭</option></select></label><label>资产 DNS 补全<select id="set-en-en"><option value="true"' + (val("biz.enrich.enabled") !== "false" ? " selected" : "") + '>开启</option><option value="false"' + (val("biz.enrich.enabled") === "false" ? " selected" : "") + '>关闭</option></select></label></div>' +
    '<div class="form-row"><label>自动 GC<select id="set-gc-en"><option value="true"' + (val("biz.auto_gc.enabled") === "true" ? " selected" : "") + '>开启</option><option value="false"' + (val("biz.auto_gc.enabled") !== "true" ? " selected" : "") + '>关闭</option></select></label><label>GC 保留天数<input id="set-gc-days-auto" value="' + esc(val("biz.auto_gc.days") || "30") + '"/></label><label>情报自动同步(分)<input id="set-vi-auto" value="' + esc(val("biz.vulnintel.auto_sync_minutes") || "0") + '"/></label><label>LLM 每日预算 $<input id="set-llm-budget" value="' + esc(val("biz.llm.daily_budget_usd") || "0") + '" placeholder="0=不限制"/></label><label>队列告警阈值<input id="set-alert-queue" value="' + esc(val("biz.alert.queue_threshold") || "0") + '" placeholder="0=关闭"/></label></div>' +
    '<div class="ops"><button class="btn btn-primary btn-sm" id="set-defense-save">' + t("settings.defense.save", "保存防线与自动化配置") + '</button></div></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.res.title", "资源与 GC") + '</b><span class="hint">' + t("settings.res.hint", "运行期配置（sys_config biz.resource.*）；GC 清理过期活动 / LLM 调用记录 / 清理日志") + '</span></div><div class="card-body form-stack">' +
    '<div class="meta-row">' + badge("CPU " + (res.cpus ?? "-"), "tier") + badge("推荐 workers " + (res.recommendedWorkers ?? "-"), "tier") + badge("运行中引擎 " + (res.engineRunning ?? 0), "tier") + badge("数据目录 " + (((res.dataDirBytes ?? 0) / 1048576).toFixed(1)) + " MB", "tier") + badge("已运行 " + (res.uptimeSeconds ?? 0) + "s", "tier") + "</div>" +
    '<div class="form-row"><label>workers<input id="set-res-workers" value="' + esc(res.workers ?? 3) + '"/></label><label>并发上限<input id="set-res-conc" value="' + esc(res.concurrencyLimit ?? 5) + '"/></label><label>并发限制<select id="set-res-en"><option value="false"' + (res.concurrencyEnabled ? "" : " selected") + '>关闭</option><option value="true"' + (res.concurrencyEnabled ? " selected" : "") + '>开启</option></select></label></div>' +
    '<div class="ops"><button class="btn btn-primary btn-sm" id="set-res-save">' + t("settings.res.save", "保存资源") + '</button><button class="btn btn-sm" id="set-res-retune">' + t("settings.res.retune", "按 CPU 自动调优") + '</button></div>' +
    '<div class="form-row"><label>' + t("settings.res.gcDays", "GC 保留天数") + '<input id="set-gc-days" value="30"/></label><button class="btn btn-sm" id="set-gc-dry">' + t("settings.res.gcDry", "GC 预览（dry-run）") + '</button><button class="btn btn-danger btn-sm" id="set-gc-run">' + t("settings.res.gcRun", "执行 GC") + '</button></div>' +
    '<div id="set-gc-out"></div></div></div>' +
    '<div class="card"><div class="card-head"><b>' + t("settings.notify.title", "通知渠道（Telegram / 限流）") + '</b><span class="hint">渠道可设置最小发送间隔（秒），未到间隔的投递入队等待</span></div><div class="card-body">' +
    '<div class="meta-row">' + badge("渠道 " + ((nm.stats && nm.stats.channels) ?? 0), "tier") + badge("启用 " + ((nm.stats && nm.stats.enabled) ?? 0), "tier") + badge("投递 " + ((nm.stats && nm.stats.deliveries) ?? 0), "tier") + badge("失败 " + ((nm.stats && nm.stats.failed) ?? 0), ((nm.stats && nm.stats.failed) ?? 0) > 0 ? "st-failed" : "tier") + "</div>" +
    '<div class="meta-row" style="margin:6px 0">' + ((nm.kinds || []).map((k) => badge(k.label || k.kind, "tier")).join(" ")) + "</div>" +
    '<p class="hint">' + esc(nm.rateLimitNote || "") + "</p>" +
    '<div class="form-grid" style="margin:8px 0"><input id="set-tg-name" placeholder="渠道名称"/><input id="set-tg-token" placeholder="Bot Token"/><input id="set-tg-chat" placeholder="Chat ID"/><input id="set-tg-interval" value="0" placeholder="最小间隔(秒)" style="width:120px"/><button class="btn btn-primary btn-sm" id="set-tg-add">' + t("settings.notify.addTg", "添加 Telegram 渠道") + '</button></div>' +
    '<div class="form-row" style="margin:8px 0;flex-wrap:wrap"><select id="set-nc-kind"><option value="webhook">webhook</option><option value="dingtalk">dingtalk 钉钉</option><option value="wecom">wecom 企业微信</option><option value="feishu">feishu 飞书</option><option value="email">email</option><option value="telegram">telegram</option></select><input id="set-nc-name" placeholder="渠道名称"/><input id="set-nc-cfg" placeholder="配置 JSON，如 {&quot;url&quot;:&quot;https://...&quot;} 或 {&quot;webhook&quot;:&quot;...&quot;}" style="flex:1;min-width:220px"/><input id="set-nc-interval" value="0" placeholder="最小间隔(秒)" style="width:110px"/><button class="btn btn-primary btn-sm" id="set-nc-add">添加通用渠道</button></div>' +
    dataTable(["ID", "名称", "类型", "最小间隔(s)", "启用", "时间", "操作"], nchRows, (c) => "<tr><td>" + c.channelId + "</td><td><b>" + esc(c.name) + "</b></td><td>" + badge(c.kind, "tier") + '</td><td class="mono">' + (c.minIntervalS ?? 0) + "</td><td>" + (c.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + '</td><td class="mono">' + esc(c.createTime) + '</td><td class="ops"><button class="btn btn-sm btn-danger" data-nchdel="' + c.channelId + '">删除</button></td></tr>', "暂无通知渠道") +
    '<div class="sub" style="margin:10px 0 6px">投递记录（最近 ' + ndelRows.length + ' 条）</div>' +
    dataTable(["ID", "渠道", "任务", "标题", "状态", "错误", "时间", "操作"], ndelRows, (x) => "<tr><td>#" + x.deliveryId + "</td><td>#" + x.channelId + "</td><td>#" + (x.taskId ?? 0) + "</td><td>" + esc((x.title || "").slice(0, 40)) + "</td><td>" + badge(x.status || "", (x.status || "").indexOf("fail") >= 0 ? "st-failed" : "st-completed") + '</td><td class="sub">' + esc((x.error || "").slice(0, 60)) + '</td><td class="mono">' + esc(x.createTime || "") + '</td><td class="ops"><button class="btn btn-sm" data-ndretry="' + x.deliveryId + '">重试</button></td></tr>', "暂无投递记录") +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>' + t("settings.tokens.title", "API Token（CI / 脚本调用）") + '</b><button class="btn btn-sm btn-primary" id="set-tok-add">' + t("settings.tokens.gen", "＋ 生成 Token") + '</button></div><div class="card-body">' +
    dataTable(["ID", "名称", "前缀", "状态", "过期", "最近使用", "操作"], ((tokr.data && tokr.data.tokens) || []), (t) =>
      "<tr><td>" + t.tokenId + "</td><td>" + esc(t.name) + '</td><td class="mono">' + esc(t.tokenPrefix) + "…</td><td>" + (t.active ? badge("有效", "st-completed") : badge("失效", "st-failed")) + '</td><td class="mono">' + (t.expiresAt ? esc(new Date(t.expiresAt * 1000).toLocaleString()) : "永不过期") + '</td><td class="mono">' + (t.lastUsedAt ? esc(new Date(t.lastUsedAt * 1000).toLocaleString()) : "-") + '</td><td class="ops">' + (t.active ? '<button class="btn btn-sm btn-danger" data-tokrevoke="' + t.tokenId + '">吊销</button>' : "") + "</td></tr>", "暂无 Token（请求头使用 Authorization: Bearer rypat_...）") +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>' + t("settings.audit.configTitle", "配置变更审计（最近 20 条）") + '</b><span class="hint">' + t("settings.audit.configHint", "记录运行期设置修改前后的值") + '</span></div><div class="card-body">' +
    dataTable(["时间", "配置键", "旧值", "新值", "操作人"], auditr.data || [], (a) => '<tr><td class="mono">' + esc(a.createTime) + '</td><td class="mono">' + esc(a.configKey) + '</td><td class="mono">' + esc((a.oldValue || "").slice(0, 40)) + '</td><td class="mono">' + esc((a.newValue || "").slice(0, 40)) + "</td><td>" + esc(a.actor) + "</td></tr>", "暂无审计记录") +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>' + t("settings.audit.allTitle", "统一操作审计（最近 20 条）") + '</b><span class="hint">' + t("settings.audit.allHint", "登录 / 用户与角色 / Token / 任务 / 导出 / 设置变更，敏感字段自动脱敏") + '</span></div><div class="card-body">' +
    dataTable(["ID", "操作人", "动作", "对象", "详情", "时间"], (auditAll.data || []), (a) => '<tr><td>' + a.auditId + '</td><td><b>' + esc(a.actor) + '</b></td><td class="mono">' + esc(a.action) + '</td><td class="mono">' + esc((a.target || "").slice(0, 24)) + '</td><td class="sub">' + esc((a.detail || "").slice(0, 120)) + '</td><td class="mono">' + esc(a.createTime) + "</td></tr>", "暂无审计记录") +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>' + t("settings.logs.title", "持久化运行日志（biz_app_log 最近 30 条）") + '</b><span class="hint">' + t("settings.logs.hint", "内存日志环每 tick 落库；重启不丢失") + '</span></div><div class="card-body">' +
    dataTable(["级别", "来源", "消息", "时间"], ((logsAll.data && logsAll.data.rows) || []), (l) => '<tr><td>' + badge(l.level, l.level === "warn" || l.level === "error" ? "st-failed" : "tier") + '</td><td class="mono">' + esc(l.target) + "</td><td>" + esc(l.message) + '</td><td class="mono">' + esc(l.createTime) + "</td></tr>", "暂无持久化日志") +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>' + t("settings.diag.title", "运行信息与诊断") + '</b></div><div class="card-body">' +
    '<div class="kv"><div><span>BabelTele</span><b>' + esc(rt.babelteleTier) + "</b></div><div><span>" + t('settings.diag.otel', 'OTLP 端点') + "</span><b>" + esc(rt.otelEndpoint || "未启用") + "</b></div><div><span>" + t('settings.diag.updateUrl', '更新源') + "</span><b>" + esc(rt.updateUrl || "未配置") + "</b></div><div><span>" + t('settings.diag.dataDir', '数据目录') + "</span><b>" + esc(rt.dataDir || "") + "</b></div></div>" +
    '<div class="ops" style="margin-top:8px"><button class="btn btn-sm" id="set-diag">' + t("settings.diag.export", "导出诊断包 zip") + '</button><button class="btn btn-sm" id="set-fullbackup">' + t("settings.diag.fullBackup", "全量明文备份 zip") + '</button><button class="btn btn-sm" id="set-update">' + t("settings.diag.checkUpdate", "检查更新") + '</button></div><div id="set-update-out"></div></div></div>' +
    "</div>";

  const saveItems = async (itemsMap, okMsg) => {
    try {
      const r = await api("/business/settings", { method: "PUT", body: { items: itemsMap } });
      toast(okMsg || r.msg);
      return r;
    } catch (e) {
      toast(e.message, "err");
      throw e;
    }
  };
  $("#set-sec-save").onclick = async () => {
    try {
      const r = await api("/business/settings/security", { method: "PUT", body: { hostAllow: $("#set-host-allow").value.trim(), pathPrefix: $("#set-path-prefix").value.trim() } });
      toast(r.msg);
      if (r.data && r.data.restartRequired) toast("路径前缀修改需重启后端生效", "ok");
      await saveItems({ "sys.account.captchaEnabled": $("#set-captcha").value }, "验证码设置已保存");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-pwd").onclick = openChangePasswordModal;
  $("#set-mfa").onclick = openMfaModal;
  $("#set-revoke").onclick = openRevokeModal;
  $("#set-scope-save").onclick = async () => {
    await saveItems({ "biz.scope.auto_approve": $("#set-scope").value }, "范围策略已保存").catch(() => {});
  };
  $("#set-search-save").onclick = async () => {
    const items = {
      "biz.search.provider": $("#set-search-provider").value,
      "biz.search.base_url": $("#set-search-base").value.trim(),
      "biz.search.api_key": $("#set-search-key").value.trim(),
      "biz.search.deepseek_key": $("#set-search-ds").value.trim(),
      "biz.search.tavily_key": $("#set-search-tv").value.trim(),
      "biz.search.serper_key": $("#set-search-sp").value.trim(),
      "biz.search.brave_key": $("#set-search-br").value.trim(),
    };
    await saveItems(items, "搜索设置已保存").catch(() => {});
  };
  $("#set-search-test").onclick = async () => {
    try {
      $("#set-search-out").innerHTML = '<div class="loading">搜索中…</div>';
      const r = await api("/business/settings/web-search/test", { method: "POST", body: { query: $("#set-search-test-q").value.trim() } });
      const d2 = r.data || {};
      $("#set-search-out").innerHTML = d2.ok
        ? '<div class="meta-row">' + badge("后端 " + d2.provider, "tier") + badge("结果 " + (d2.results || []).length, "tier") + '</div><pre class="code">' + esc(JSON.stringify((d2.results || []).slice(0, 3), null, 2)) + "</pre>"
        : '<div class="banner banner-warn">' + esc(d2.error || "未配置") + "<br/>" + esc((d2.hints || []).join("；")) + "</div>";
    } catch (e) {
      $("#set-search-out").innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>";
    }
  };
  $("#set-vis-save").onclick = async () => {
    await saveItems({
      "biz.vision.base_url": $("#set-vis-base").value.trim(),
      "biz.vision.api_key": $("#set-vis-key").value.trim(),
      "biz.vision.model": $("#set-vis-model").value.trim(),
      "biz.llm.vision.profile_id": $("#set-vis-pid").value.trim(),
    }, "视觉设置已保存").catch(() => {});
  };
  $("#set-ret-save").onclick = async () => {
    await saveItems({ "biz.traffic.retention_days": $("#set-ret-days").value.trim() || "0" }, "流量保留策略已保存").catch(() => {});
  };
  $("#set-ret-clean").onclick = async () => {
    try {
      const r = await api("/business/traffic/retention/cleanup", { method: "POST", body: { days: Number($("#set-ret-days").value) || 0, dryRun: true } });
      $("#set-ret-out").innerHTML = '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>";
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-pv-save").onclick = async () => {
    try {
      const v = { enabled: $("#set-pv-en").value === "true", peakStart: $("#set-pv-start").value.trim(), peakEnd: $("#set-pv-end").value.trim() };
      const r = await api("/business/scheduler/peak-valley", { method: "PUT", body: v });
      toast(r.msg);
      await saveItems({ "biz.scheduler.peak_valley": JSON.stringify(v) }, "峰谷配置已同步");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-price-save").onclick = async () => {
    try {
      const r = await api("/business/llm/pricing", { method: "PUT", body: { model: $("#set-price-model").value.trim(), inputPerM: Number($("#set-price-in").value) || 0, outputPerM: Number($("#set-price-out").value) || 0 } });
      toast(r.msg);
      navigate("settings");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-diag").onclick = async () => {
    try { await downloadWithAuth("/business/diagnostics/export", "ruoyi-diagnostics.zip"); toast("诊断包已导出"); } catch (e) { toast(e.message, "err"); }
  };
  $("#set-fullbackup").onclick = async () => {
    try { await downloadWithAuth("/system/backup/export", "ruoyi-full-backup.zip"); toast("全量明文备份已导出"); } catch (e) { toast(e.message, "err"); }
  };
  $("#set-update").onclick = async () => {
    try {
      const r = await api("/business/update/check");
      const x = r.data || {};
      $("#set-update-out").innerHTML = '<div class="meta-row">' + badge("当前 " + (x.currentVersion || "-"), "tier") + badge("最新 " + (x.latestVersion || "-"), "tier") + badge(x.updateAvailable ? "有可用更新" : "已是最新", x.updateAvailable ? "st-completed" : "tier") + "</div>" + (x.configured ? "" : '<p class="hint">' + esc(x.note || "未配置更新源 RUOYI_UPDATE_URL") + "</p>");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-chat-send-mode").onchange = () => {
    setChatSendMode($("#set-chat-send-mode").value);
    toast("发送方式已保存（跨页面同步）");
  };
  const unsubSettingsSendMode = subscribeChatSendMode(() => {
    const sel = $("#set-chat-send-mode");
    if (sel) sel.value = getChatSendMode();
  });
  $("#set-art-save").onclick = async () => {
    const count = Number($("#set-art-count").value);
    const mb = Number($("#set-art-mb").value);
    const pages = Number($("#set-doc-pages").value);
    if (!Number.isFinite(count) || count < 0) return toast("附件数量上限需为非负整数", "err");
    if (!Number.isFinite(mb) || mb < 0) return toast("容量上限需为非负数字", "err");
    if (!Number.isFinite(pages) || pages < 1 || pages > 10) return toast("预览页数需为 1-10", "err");
    await saveItems({
      "biz.artifact.max_count": String(Math.round(count)),
      "biz.artifact.max_bytes": String(Math.round(mb * 1048576)),
      "biz.docpreview.max_pages": String(Math.round(pages)),
    }, "附件配额与预览设置已保存").catch(() => {});
  };
  $("#set-defense-save").onclick = async () => {
    await saveItems({
      "biz.honeyguard.enabled": $("#set-hg-en").value,
      "biz.honeyguard.mode": $("#set-hg-mode").value,
      "biz.opsec.identity_enabled": $("#set-op-en").value,
      "biz.opsec.user_agent": $("#set-op-ua").value.trim(),
      "biz.opsec.lateral_enabled": $("#set-lo-en").value,
      "biz.opsec.lateral_min_interval_sec": $("#set-lo-interval").value.trim() || "90",
      "biz.opsec.lateral_jitter_pct": $("#set-lo-jitter").value.trim() || "30",
      "biz.opsec.lateral_max_per_host_day": $("#set-lo-max").value.trim() || "3",
      "biz.opsec.lateral_high_noise_mode": $("#set-lo-mode").value,
      "biz.roe.require_scope": $("#set-roe-scope").value,
      "biz.roe.window_start": $("#set-roe-ws").value.trim(),
      "biz.roe.window_end": $("#set-roe-we").value.trim(),
      "biz.roe.max_rps": $("#set-roe-rps").value.trim() || "0",
      "biz.llmguard.enabled": $("#set-lg-en").value,
      "biz.enrich.enabled": $("#set-en-en").value,
      "biz.auto_gc.enabled": $("#set-gc-en").value,
      "biz.auto_gc.days": $("#set-gc-days-auto").value.trim() || "30",
      "biz.vulnintel.auto_sync_minutes": $("#set-vi-auto").value.trim() || "0",
      "biz.llm.daily_budget_usd": $("#set-llm-budget").value.trim() || "0",
      "biz.alert.queue_threshold": $("#set-alert-queue").value.trim() || "0",
    }, "防线与自动化配置已保存").catch(() => {});
  };
  const sbxResetBtn = $("#set-sbx-reset");
  if (sbxResetBtn) sbxResetBtn.onclick = async () => {
    const tid = prompt("要销毁沙箱容器的任务 ID", "");
    if (!tid) return;
    try {
      const r = await api("/business/sandbox/reset", { method: "POST", body: { taskId: Number(tid) } });
      toast(r.msg || "沙箱容器已销毁");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-res-save").onclick = async () => {
    try {
      const r = await api("/business/resource", { method: "PUT", body: { workers: Number($("#set-res-workers").value) || 1, concurrencyLimit: Number($("#set-res-conc").value) || 1, concurrencyEnabled: $("#set-res-en").value === "true" } });
      toast(r.msg || "资源已保存");
      navigate("settings");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-res-retune").onclick = async () => {
    try {
      const r = await api("/business/resource/retune", { method: "POST" });
      toast(r.msg || "已自动调优");
      navigate("settings");
    } catch (e) { toast(e.message, "err"); }
  };
  const runGc = async (dryRun) => {
    try {
      const r = await api("/business/gc", { method: "POST", body: { days: Number($("#set-gc-days").value) || 30, dryRun } });
      $("#set-gc-out").innerHTML = '<div class="meta-row">' + badge(r.msg || "", dryRun ? "tier" : "st-completed") + "</div><pre class=\"code\">" + esc(JSON.stringify(r.data || {}, null, 2)) + "</pre>";
      toast(r.msg || "GC 完成");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-gc-dry").onclick = () => runGc(true);
  $("#set-gc-run").onclick = () => {
    if (!confirm("确认执行 GC 删除过期记录？")) return;
    runGc(false);
  };
  $("#set-tok-add").onclick = async () => {
    const name = prompt("Token 名称（用途）", "ci");
    if (!name) return;
    const days = prompt("有效天数（0=永不过期）", "30");
    if (days === null) return;
    try {
      const r = await api("/business/api-token", { method: "POST", body: { name: name.trim(), expiresInDays: Number(days) || 0 } });
      const tok = r.data.token;
      if (navigator.clipboard) navigator.clipboard.writeText(tok).catch(() => {});
      openModal("API Token 已生成（仅显示一次）", '<p class="hint">明文仅显示一次，已尝试复制到剪贴板。</p><pre class="code">' + esc(tok) + '</pre><div class="ops"><button class="btn btn-sm btn-primary" onclick="location.hash=\'#/settings\';location.reload()">刷新列表</button></div>');
      toast("Token 已创建");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-tg-add").onclick = async () => {
    try {
      const r = await api("/business/notify/channel", { method: "POST", body: {
        name: $("#set-tg-name").value.trim() || "Telegram",
        kind: "telegram",
        config: { botToken: $("#set-tg-token").value.trim(), chatId: $("#set-tg-chat").value.trim() },
        minIntervalS: Number($("#set-tg-interval").value) || 0,
      } });
      toast(r.msg || "Telegram 渠道已添加");
      navigate("settings");
    } catch (e) { toast(e.message, "err"); }
  };
  $("#set-nc-add").onclick = async () => {
    try {
      const name = $("#set-nc-name").value.trim();
      if (!name) return toast("请填写渠道名称", "err");
      let cfg;
      try {
        cfg = JSON.parse($("#set-nc-cfg").value.trim() || "{}");
      } catch {
        return toast("配置不是合法 JSON", "err");
      }
      const r = await api("/business/notify/channel", { method: "POST", body: { name, kind: $("#set-nc-kind").value, config: cfg, minIntervalS: Number($("#set-nc-interval").value) || 0 } });
      toast(r.msg || "渠道已添加");
      navigate("settings");
    } catch (e) { toast(e.message, "err"); }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d2 = btn.dataset;
    try {
      if (d2.nchdel) {
        if (!confirm("确认删除该通知渠道？")) return;
        const r = await api("/business/notify/channel/" + d2.nchdel, { method: "DELETE" });
        toast(r.msg || "已删除");
        navigate("settings");
      } else if (d2.ndretry) {
        const r = await api("/business/notify/delivery/" + d2.ndretry + "/retry", { method: "POST" });
        toast(r.msg || "已重试");
        navigate("settings");
      } else if (d2.tokrevoke) {
        if (!confirm("确认吊销该 Token？吊销后立即失效")) return;
        const r = await api("/business/api-token/" + d2.tokrevoke, { method: "DELETE" });
        toast(r.msg || "已吊销");
        navigate("settings");
      } else if (d2.roleSave) {
        const sel = el.querySelector('[data-role-sel="' + d2.roleSave + '"]');
        const r = await api("/business/llm/profile/" + d2.roleSave + "/role", { method: "PUT", body: { role: sel ? sel.value : "" } });
        toast(r.msg);
      } else if (d2.retry) {
        const r = await api("/business/cleanup/jobs/" + d2.retry + "/retry", { method: "POST", body: {} });
        toast(r.msg);
        navigate("settings");
      }
    } catch (e) { toast(e.message, "err"); }
  };
};
}
