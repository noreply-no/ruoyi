// 评测/代理池/红队设施/运维视图 — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
export function registerInfraViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;
views.eval = async (el) => {
  const sc = await api("/business/eval/scenarios");
  const scenarios = (sc.data && sc.data.scenarios) || [];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>质量回归自检（确定性，不依赖外部模型/网络）</b><button class="btn btn-primary" id="ev-run">运行自检</button></div><div class="card-body"><div id="ev-result"></div>' +
    dataTable(["场景", "说明"], scenarios, (s) => '<tr><td class="mono">' + esc(s.name) + "</td><td>" + esc(s.description) + "</td></tr>") +
    "</div></div>";
  $("#ev-run").onclick = async () => {
    try {
      toast("自检运行中…");
      const r = await api("/business/eval/run", { method: "POST" });
      const d = r.data;
      $("#ev-result").innerHTML =
        '<div class="meta-row">' + badge("通过 " + d.passed + "/" + d.total, d.allPassed ? "st-completed" : "st-failed") + '</div>' +
        dataTable(["场景", "结果", "详情"], d.results || [], (x) => '<tr><td class="mono">' + esc(x.name) + "</td><td>" + badge(x.passed ? "通过" : "失败", x.passed ? "st-completed" : "st-failed") + '</td><td class="mono">' + esc(x.detail) + "</td></tr>");
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

// ---------------- P2：代理池与出口 ----------------
views.proxy = async (el) => {
  const [pl, mh, ms, eg, egs] = await Promise.all([
    api("/business/proxypool/list"),
    api("/business/proxypool/mihomo/status"),
    api("/business/proxypool/mitm/status"),
    api("/business/egress/ssh"),
    api("/business/egress/status").catch(() => ({ data: {} })),
  ]);
  const proxies = pl.data || [];
  const m = mh.data || {};
  const mitm = ms.data || {};
  const egress = eg.data || [];
  const egr = egs.data || {};
  const stateLabel = (s) => (s === "ok" ? badge("可用", "st-completed") : s === "failed" ? badge("失败", "st-failed") : badge(s || "未检测", "tier"));
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>代理池（' + proxies.length + '）</b><span class="hint">原生 HTTP 工具出站按延迟优先选择启用代理；全部停用时 fail-closed（egress_blocked）</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="px-url" placeholder="http://127.0.0.1:7890 或 socks5://127.0.0.1:1080"/><input id="px-remark" placeholder="备注"/><button class="btn btn-primary" id="px-add">新增代理</button><button class="btn" id="px-detect">探测本机代理</button><button class="btn" id="px-check-all">检测全部</button></div>' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="px-sub" placeholder="订阅地址（纯文本 / base64 代理列表）"/><button class="btn" id="px-sub-fetch">拉取订阅</button></div>' +
    '<textarea id="px-bulk" rows="2" placeholder="批量导入：每行一个代理地址（支持 # 注释）"></textarea><div style="margin:8px 0 12px"><button class="btn" id="px-bulk-add">批量导入</button></div>' +
    dataTable(["ID", "URL", "类型", "来源", "状态", "延迟(ms)", "启用", "备注", "操作"], proxies, (p) =>
      '<tr><td>' + p.proxyId + '</td><td class="mono">' + esc(p.url) + "</td><td>" + esc(p.kind) + "</td><td>" + esc(p.source) + "</td><td>" + stateLabel(p.status) + '</td><td class="mono">' + (p.latencyMs ?? "-") + "</td><td>" + (p.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + "</td><td>" + esc(p.remark || "") +
      '</td><td class="ops"><button class="btn btn-sm" data-pcheck="' + p.proxyId + '">检测</button><button class="btn btn-sm" data-ptoggle="' + p.proxyId + '" data-en="' + (p.enabled ? "1" : "0") + '">' + (p.enabled ? "停用" : "启用") + '</button><button class="btn btn-sm" data-pdel="' + p.proxyId + '">删除</button></td></tr>') +
    "</div></div>" +
    '<div class="split"><div class="card" id="clash-section"><div class="card-head"><b>mihomo / Clash 内核</b>' + (m.running ? badge("运行中", "st-completed") : badge("未运行", "tier")) + '</div><div class="card-body">' +
    '<div class="meta-row">' + badge("内核 " + (m.installed ? "已安装" : "未安装"), m.installed ? "st-completed" : "tier") + badge("启用代理 " + (m.enabledProxies ?? 0), "tier") + badge("mixed-port " + (m.mixedPort ?? 7890), "tier") + "</div>" +
    '<p class="hint">' + esc(m.note || "") + '</p><div style="margin:8px 0"><button class="btn btn-sm btn-primary" id="mh-cfg">生成并查看配置</button> <button class="btn btn-sm" id="mh-install">检测内核</button> <button class="btn btn-sm" id="mh-start">启动</button> <button class="btn btn-sm" id="mh-stop">停止</button></div>' +
    '<pre class="code" id="mh-yaml" style="display:none"></pre></div></div>' +
    '<div class="card"><div class="card-head"><b>MITM 记录代理</b>' + (mitm.running ? badge("运行中", "st-completed") : badge("未运行", "tier")) + '</div><div class="card-body">' +
    '<div class="meta-row">' + badge("代理地址 " + (mitm.proxyUrl || "-"), "tier") + badge("CA " + (mitm.caReady ? "就绪" : "未生成"), mitm.caReady ? "st-completed" : "tier") + badge("叶证书缓存 " + (mitm.leafCacheSize ?? 0), "tier") + "</div>" +
    '<div class="form-grid" style="margin:8px 0"><input id="mitm-port" value="0" placeholder="端口（0=随机）"/><button class="btn btn-primary" id="mitm-start">启动代理</button><button class="btn" id="mitm-stop">停止</button><button class="btn" id="mitm-ca">下载 CA 证书</button></div>' +
    '<p class="hint">客户端信任 ruoyi MITM CA 后，HTTPS 流量可被解密并落库到「流量与回放」（source=mitm_https / mitm_http）。</p></div></div></div>' +
    '<div class="card" id="ssh-section"><div class="card-head"><b>SSH 跳板出口（' + egress.length + '）</b><span class="hint">任务出口回执在「任务管理」详情或 GET /business/task/{id}/egress 查看</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="eg-name" placeholder="名称"/><input id="eg-host" placeholder="主机"/><input id="eg-port" value="22" placeholder="端口"/><input id="eg-user" placeholder="用户名"/><input id="eg-secret" type="password" placeholder="口令/密钥"/><button class="btn btn-primary" id="eg-add">新增</button></div>' +
    dataTable(["ID", "名称", "地址", "用户", "认证", "状态", "当前", "操作"], egress, (g) =>
      "<tr><td>" + g.egressId + "</td><td><b>" + esc(g.name) + '</b></td><td class="mono">' + esc(g.host) + ":" + g.port + "</td><td>" + esc(g.username) + "</td><td>" + esc(g.authType) + "</td><td>" + stateLabel(g.status) + "</td><td>" + (g.active ? badge("当前出口", "st-completed") : "-") +
      '</td><td class="ops"><button class="btn btn-sm" data-egtest="' + g.egressId + '">测试</button><button class="btn btn-sm btn-primary" data-eguse="' + g.egressId + '">设为出口</button><button class="btn btn-sm" data-egstop="' + g.egressId + '">停止</button><button class="btn btn-sm" data-egdel="' + g.egressId + '">删除</button></td></tr>') +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>出口状态总览</b><span class="hint">任务级出口回执只读；代理池全部停用时 fail-closed</span></div><div class="card-body">' +
    '<div class="meta-row">' + badge("当前出口 ID " + (egr.activeEgressId ?? 0), "tier") + badge("代理 " + ((egr.proxyPool && egr.proxyPool.enabled) ?? 0) + " / " + ((egr.proxyPool && egr.proxyPool.total) ?? 0) + " 启用", "tier") + badge("生效代理 " + ((egr.proxyPool && egr.proxyPool.effective) || "无"), "tier") + badge("SSH 隧道 " + ((egr.tunnels || []).length), "tier") + badge("回连 listener " + (egr.listeners ?? 0), "tier") + badge("SSH 能力 " + ((egr.sshCapability && egr.sshCapability.available) ? "可用" : "未配置"), (egr.sshCapability && egr.sshCapability.available) ? "st-completed" : "tier") + "</div>" +
    '<p class="hint">' + esc(egr.note || "") + "</p>" +
    dataTable(["出口", "模式", "本地端口", "目标", "代理", "PID", "存活"], egr.tunnels || [], (t) => "<tr><td>" + esc(t.egressId ?? "") + "</td><td>" + badge(t.mode || "", "tier") + '</td><td class="mono">' + esc(t.localPort ?? "") + '</td><td class="mono">' + esc(t.target || "") + '</td><td class="mono">' + esc(t.proxyUrl || "-") + '</td><td class="mono">' + esc(t.pid ?? "") + "</td><td>" + (t.alive ? badge("存活", "st-completed") : badge("已退出", "st-failed")) + "</td></tr>", "暂无活跃隧道") +
    "</div></div>";
  const refresh = () => navigate("proxy");
  const act = async (fn) => {
    try {
      const r = await fn();
      if (r && r.msg) toast(r.msg);
      refresh();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#px-add").onclick = () => act(() => api("/business/proxypool", { method: "POST", body: { url: $("#px-url").value.trim(), remark: $("#px-remark").value.trim() } }));
  $("#px-detect").onclick = async () => {
    try {
      const r = await api("/business/proxypool/detect-local", { method: "POST", body: {} });
      const found = r.data || [];
      toast(found.length ? "发现本机代理：" + found.map((x) => x.url).join(", ") : "未发现常见本机代理端口");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#px-check-all").onclick = () => act(() => api("/business/proxypool/check", { method: "POST", body: {} }));
  $("#px-sub-fetch").onclick = () => act(() => api("/business/proxypool/subscription/fetch", { method: "POST", body: { url: $("#px-sub").value.trim() } }));
  $("#px-bulk-add").onclick = () => act(() => api("/business/proxypool/bulk", { method: "POST", body: { text: $("#px-bulk").value } }));
  $("#mh-cfg").onclick = async () => {
    try {
      const r = await api("/business/proxypool/mihomo/config");
      const pre = $("#mh-yaml");
      pre.style.display = "block";
      pre.textContent = "# " + r.data.path + "\n" + r.data.yaml;
      toast("已生成 mihomo 配置（" + r.data.proxies + " 个代理）");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#mh-install").onclick = () => act(() => api("/business/proxypool/mihomo/install", { method: "POST", body: {} }));
  $("#mh-start").onclick = () => act(() => api("/business/proxypool/mihomo/start", { method: "POST", body: {} }));
  $("#mh-stop").onclick = () => act(() => api("/business/proxypool/mihomo/stop", { method: "POST", body: {} }));
  $("#mitm-start").onclick = () => act(() => api("/business/proxypool/mitm/start", { method: "POST", body: { port: Number($("#mitm-port").value) || 0 } }));
  $("#mitm-stop").onclick = () => act(() => api("/business/proxypool/mitm/stop", { method: "POST", body: {} }));
  $("#mitm-ca").onclick = async () => {
    try {
      await downloadWithAuth("/business/tls/ca.pem", "ruoyi-mitm-ca.pem");
      toast("CA 证书已下载");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#eg-add").onclick = () => act(() => api("/business/egress/ssh", { method: "POST", body: {
    name: $("#eg-name").value.trim(), host: $("#eg-host").value.trim(), port: Number($("#eg-port").value) || 22,
    username: $("#eg-user").value.trim(), secret: $("#eg-secret").value,
  } }));
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d = btn.dataset;
    if (d.pcheck) return act(() => api("/business/proxypool/check", { method: "POST", body: { proxyId: Number(d.pcheck) } }));
    if (d.ptoggle) return act(() => api("/business/proxypool", { method: "PUT", body: { proxyId: Number(d.ptoggle), enabled: d.en === "0" } }));
    if (d.pdel) return act(() => api("/business/proxypool/" + d.pdel, { method: "DELETE" }));
    if (d.egtest) return act(() => api("/business/egress/ssh/" + d.egtest + "/test", { method: "POST", body: {} }));
    if (d.eguse) return act(() => api("/business/egress/ssh/" + d.eguse + "/use", { method: "POST", body: {} }));
    if (d.egstop) return act(() => api("/business/egress/ssh/" + d.egstop + "/stop", { method: "POST", body: {} }));
    if (d.egdel) return act(() => api("/business/egress/ssh/" + d.egdel, { method: "DELETE" }));
  };
};

// ---------------- P2：回连与原生 C2 / Payload Lab / OAST ----------------
// ---------------- 监听器 / C2 集成页（Sliver C2 集成桥 + c2profile 画像 + C2 出口配置 + 回连接收器） ----------------
views.c2 = async (el) => {
  const linesToList = (txt) => (txt || "").split(/[\n,;]/).map((x) => x.trim()).filter(Boolean);
  const linesToMap = (txt, sep) => {
    const out = {};
    for (const line of (txt || "").split("\n")) {
      const i = line.indexOf(sep);
      if (i <= 0) continue;
      const k = line.slice(0, i).trim();
      if (k) out[k] = line.slice(i + 1).trim();
    }
    return Object.keys(out).length ? out : {};
  };
  const fmtBytes = (n) => {
    const v = Number(n) || 0;
    if (v < 1024) return v + " B";
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + " KB";
    return (v / 1024 / 1024).toFixed(1) + " MB";
  };
  const copyText = async (text) => {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try { await navigator.clipboard.writeText(text); return; } catch (_) { /* fallback below */ }
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  };

  el.innerHTML =
    '<div class="card" id="sliver-bridge-card"><div class="card-head"><b>Sliver C2 集成桥</b><span class="hint"><button class="btn btn-sm" id="sv-refresh">刷新状态</button></span></div><div class="card-body">' +
    '<p class="hint" style="margin:0 0 10px">Sliver 是外部 C2 框架：平台不自建交互式 C2，只提供 <b>安装/使用配方</b> 与 <b>自定义 c2profile 流量画像</b>。会话控制在 Bash 里用 <code>sliver-client</code> 完成；生成植入体时带 <code>--c2profile</code> 使用自定义画像（不要用默认 HTTP profile）。平台只落配方与画像，不接住 Sliver 的回连流量（回连接收用 <code>listener_start</code>）。</p>' +
    '<div id="sv-status" class="meta-row">加载中…</div>' +
    '<pre class="code" id="sv-recipe" style="margin-top:8px"></pre></div></div>' +

    '<div class="card" id="sliver-profile-card"><div class="card-head"><b>自定义流量画像（c2profile）</b><span class="hint">不回落 Sliver 默认指纹；UA/路径/文件名/后缀须显式给出</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><label>画像名<br><input id="sv-name" placeholder="例如 wp-assets"/></label><label>User-Agent（必填，勿用默认）<br><input id="sv-ua" placeholder="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0"/></label></div>' +
    '<div class="form-grid" style="margin-bottom:8px"><label>回调路径池（每行/逗号一条）<br><textarea id="sv-paths" rows="3" class="mono" placeholder="/static/js/app.js&#10;/static/css/style.css"></textarea></label><label>文件名池<br><textarea id="sv-files" rows="3" class="mono" placeholder="app.js, style.css"></textarea></label><label>后缀池<br><textarea id="sv-ext" rows="3" class="mono">.js, .css, .png</textarea></label></div>' +
    '<div class="form-grid" style="margin-bottom:8px"><label>额外请求头（每行 Name: Value）<br><textarea id="sv-headers" rows="2" class="mono" placeholder="Referer: https://example.com/"></textarea></label><label>附加 query 参数（每行 k=v）<br><textarea id="sv-params" rows="2" class="mono" placeholder="v=1"></textarea></label><label>cookie 池（每行一条）<br><textarea id="sv-cookies" rows="2" class="mono" placeholder="sid=1"></textarea></label></div>' +
    '<div class="form-grid" style="margin-bottom:8px"><label>回连域名（命令提示用）<br><input id="sv-domain" placeholder="c2.example.com"/></label><label>目标 OS<br><select id="sv-os"><option value="linux">linux</option><option value="windows">windows</option><option value="darwin">darwin</option></select></label><label>目标架构<br><select id="sv-arch"><option value="amd64">amd64</option><option value="arm64">arm64</option></select></label><label>Nonce 位置<br><select id="sv-nonce"><option value="query">query</option><option value="path">path</option></select></label></div>' +
    '<div class="meta-row" style="margin-bottom:8px"><label><input type="checkbox" id="sv-rvh" checked/> 随机化响应头版本（random_version_headers）</label></div>' +
    '<div class="meta-row"><button class="btn btn-primary" id="sv-gen">生成 c2profile JSON</button><button class="btn" id="sv-dl" disabled>下载 JSON</button><button class="btn" id="sv-copy" disabled>复制 JSON</button></div>' +
    '<div id="sv-result" style="display:none;margin-top:10px"><div class="meta-row" id="sv-result-title" style="margin-bottom:4px"></div><pre class="code" id="sv-json" style="max-height:320px;overflow:auto"></pre><pre class="code" id="sv-cmds" style="margin-top:8px"></pre></div>' +
    '</div></div>' +

    '<div class="card" id="c2-config-card"><div class="card-head"><b>C2 出口配置</b><span class="hint">决定反弹 shell / listener 回连地址解析方式</span></div><div class="card-body">' +
    '<p class="hint" style="margin:0 0 10px">决定反弹 shell / OOB 该连哪里：<b>direct</b>=本机可达（零配置）；<b>ssh</b>=本机无公网+公网中转机，平台自动建 SSH 反向隧道；<b>manual</b>=已有手工转发，只展示中转地址。agent 调 <code>listener_start</code> 时回连地址以此配置解析。</p>' +
    '<div class="form-grid" style="margin-bottom:8px">' +
    '<label>模式<br><select id="c2cfg-mode"><option value="direct">direct · 本机可达</option><option value="ssh">ssh · 公网中转机托管</option><option value="manual">manual · 已有手工转发</option></select></label>' +
    '<label id="c2cfg-host-wrap">中转机公网地址（回显给目标的 LHOST）<br><input id="c2cfg-host" placeholder="例如 1.2.3.4"/></label>' +
    '<label id="c2cfg-iface-wrap">出口网卡（可选，留空自动取默认路由源地址）<br><input id="c2cfg-iface" placeholder="例如 eth0"/></label></div>' +
    '<div class="form-grid" id="c2cfg-ssh-wrap" style="margin-bottom:8px">' +
    '<label>中转机 SSH（user@host[:port]）<br><input id="c2cfg-ssh" placeholder="root@1.2.3.4:22"/></label>' +
    '<label>SSH 密码<br><input type="password" id="c2cfg-pass" placeholder="留空保持不变"/></label>' +
    '<label>SSH 私钥路径（可选，与密码二选一）<br><input id="c2cfg-key" placeholder="/root/.ssh/id_rsa"/></label></div>' +
    '<div class="meta-row"><button class="btn btn-primary" id="c2cfg-save">保存配置</button><span id="c2cfg-cur" class="hint"></span></div>' +
    '</div></div>' +

    '<div class="card" id="c2-listeners-card"><div class="card-head"><b id="ls-title">回连接收器（0）</b><span class="hint"><button class="btn btn-sm" id="ls-refresh">刷新</button> <button class="btn btn-sm" id="go-redteam">原生 C2</button> <button class="btn btn-sm" id="go-payload">Payload Lab</button></span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px">' +
    '<input id="ls-name" placeholder="名称（例如 shell-main，1-64 字符）"/>' +
    '<input id="ls-port" placeholder="端口（1024-65535，或 0 随机）" value=""/>' +
    '<select id="ls-mode"><option value="">默认（跟随 C2 出口配置）</option><option value="direct">direct</option><option value="ssh">ssh</option><option value="manual">manual</option></select>' +
    '<input id="ls-cb" placeholder="手工回连地址（manual 可填，如 1.2.3.4:4444）"/>' +
    '<button class="btn btn-primary" id="ls-start">启动回连接收器</button></div>' +
    '<p class="hint" style="margin:0 0 10px">绑定 0.0.0.0（外部目标可回连），保持连接不断开并捕获最多 64KB 预览。交互式 shell 操作可在 Bash 用 nc/socat 连接本地端口，Sliver 会话用 sliver-client。</p>' +
    '<div id="ls-list"></div>' +
    '</div></div>';

  const $el = (id) => el.querySelector("#" + id);
  let sliverResult = null;
  let c2Cfg = { mode: "direct", has_pass: false };
  let expanded = null;
  let lastLsSig = "";

  const renderSliverStatus = (st) => {
    const row = (label, s) =>
      '<div class="meta-row" style="margin-bottom:4px"><span style="display:inline-block;min-width:110px" class="hint">' + esc(label) + '</span>' +
      (s && s.available ? badge("已安装", "st-completed") : badge("未安装", "tier")) +
      '<code class="mono">' + esc((s && s.bin) || label) + '</code><span class="hint">' + esc((s && s.purpose) || "") + "</span></div>";
    $el("sv-status").innerHTML = row("sliver-client", st && st.client) + row("sliver-server", st && st.server) +
      '<div class="meta-row"><button class="btn btn-sm" id="sv-go-hostenv">去宿主环境安装</button></div>';
    $el("sv-recipe").textContent = (st && st.recipe) || "";
    const goBtn = $el("sv-go-hostenv");
    if (goBtn) goBtn.onclick = () => navigate("tools");
  };

  const loadSliverStatus = async () => {
    try {
      const r = await api("/business/sliver/status");
      renderSliverStatus(r.data || {});
    } catch (e) {
      $el("sv-status").innerHTML = '<span class="hint">加载 Sliver 桥状态失败：' + esc(e.message) + "</span>";
    }
  };

  const renderC2Cfg = () => {
    const m = c2Cfg.mode || "direct";
    $el("c2cfg-mode").value = m;
    $el("c2cfg-host-wrap").style.display = m === "direct" ? "none" : "";
    $el("c2cfg-ssh-wrap").style.display = m === "ssh" ? "" : "none";
    $el("c2cfg-iface-wrap").style.display = m === "direct" ? "" : "none";
    $el("c2cfg-host").value = c2Cfg.host || "";
    $el("c2cfg-ssh").value = c2Cfg.ssh || "";
    $el("c2cfg-key").value = c2Cfg.key || "";
    $el("c2cfg-iface").value = c2Cfg.iface || "";
    $el("c2cfg-pass").value = "";
    $el("c2cfg-pass").placeholder = c2Cfg.has_pass ? "已设置（留空保持不变）" : "中转机 SSH 密码";
    $el("c2cfg-cur").textContent = "当前模式：" + m + (c2Cfg.ssh ? " · " + c2Cfg.ssh : "") + (c2Cfg.host ? " · " + c2Cfg.host : "");
  };

  const loadC2Cfg = async () => {
    try {
      const r = await api("/business/c2/config");
      c2Cfg = r.data || { mode: "direct" };
      renderC2Cfg();
    } catch (e) {
      toast("加载 C2 配置失败：" + e.message, "err");
    }
  };

  const renderSessions = async (name) => {
    const box = $el("sess-" + name);
    if (!box) return;
    box.innerHTML = '<div class="hint" style="padding:6px">加载会话中…</div>';
    try {
      const r = await api("/business/listener/" + encodeURIComponent(name) + "/sessions");
      const rows = r.data || [];
      if (!rows.length) {
        box.innerHTML = '<div class="hint" style="padding:6px">暂无回连会话</div>';
        return;
      }
      box.innerHTML = rows.map((s) =>
        '<details style="border-top:1px solid rgba(128,128,128,.2);padding:6px 4px"><summary style="cursor:pointer">' +
        (s.open ? badge("在线", "st-completed") : badge("已断开", "tier")) + ' ' +
        '<b class="mono">' + esc(s.remote || s.remoteAddr || "") + '</b> ' +
        '<span class="hint">接入 ' + esc(s.connected_at || s.createTime || "") + ' · ' + fmtBytes(s.bytes_in != null ? s.bytes_in : s.bytes) + '</span>' +
        '</summary><pre class="code" style="margin-top:6px;max-height:220px;overflow:auto">' + esc(s.preview || "（无捕获内容）") + '</pre></details>'
      ).join("");
    } catch (e) {
      box.innerHTML = '<div class="hint" style="padding:6px">加载会话失败：' + esc(e.message) + "</div>";
    }
  };

  const renderListenerList = (listeners, forceSessions) => {
    $el("ls-title").textContent = "回连接收器（" + listeners.length + "）";
    if (!listeners.length) {
      $el("ls-list").innerHTML = '<p class="hint">暂无运行中的回连接收器。启动后监听 0.0.0.0，目标回连可在此查看。</p>';
      return;
    }
    $el("ls-list").innerHTML = listeners.map((l) =>
      '<div style="border:1px solid rgba(128,128,128,.25);border-radius:6px;padding:8px;margin-bottom:8px"><div class="meta-row">' +
      badge(l.name, "tier") + ' <b class="mono">:' + l.port + "</b> " +
      '<span class="hint">起于 ' + esc(l.started_at || l.startedAt || "") + "</span> " +
      (l.openSessions > 0 ? badge(l.openSessions + " 在线 / 共 " + l.sessions + " 会话", "st-completed") : badge(l.sessions + " 会话", "tier")) +
      '<span style="flex:1"></span>' +
      '<button class="btn btn-sm" data-lsexp="' + esc(l.name) + '">' + (expanded === l.name ? "收起会话" : "查看会话") + "</button> " +
      '<button class="btn btn-sm btn-danger" data-lsstop="' + esc(l.name) + '">停止</button></div>' +
      '<div class="hint mono" style="margin-top:4px">模式 ' + esc(l.mode || "direct") + ' · 回连地址 ' + esc(l.callbackAddr || "") + '</div>' +
      (expanded === l.name ? '<div id="sess-' + esc(l.name) + '" style="margin-top:6px"></div>' : "") +
      "</div>"
    ).join("");
    if (expanded) {
      const stillThere = listeners.some((l) => l.name === expanded);
      if (stillThere && (forceSessions || !lastLsSig)) renderSessions(expanded);
    }
  };

  const loadListeners = async (forceSessions = false) => {
    try {
      const r = await api("/business/listener/list");
      const listeners = r.data || [];
      const sig = JSON.stringify(listeners.map((l) => [l.name, l.port, l.sessions, l.openSessions]));
      if (sig !== lastLsSig || forceSessions) {
        lastLsSig = sig;
        renderListenerList(listeners, forceSessions);
      } else {
        $el("ls-title").textContent = "回连接收器（" + listeners.length + "）";
      }
    } catch (e) {
      // 轮询失败不刷屏；手动刷新时由按钮提示
    }
  };

  $el("sv-refresh").onclick = () => loadSliverStatus();
  $el("c2cfg-mode").onchange = () => {
    const m = $el("c2cfg-mode").value;
    $el("c2cfg-host-wrap").style.display = m === "direct" ? "none" : "";
    $el("c2cfg-ssh-wrap").style.display = m === "ssh" ? "" : "none";
    $el("c2cfg-iface-wrap").style.display = m === "direct" ? "" : "none";
  };
  $el("c2cfg-save").onclick = async () => {
    const mode = $el("c2cfg-mode").value;
    const patch = { mode };
    if (mode === "manual" || mode === "ssh") patch.host = $el("c2cfg-host").value.trim();
    if (mode === "ssh") {
      patch.ssh = $el("c2cfg-ssh").value.trim();
      patch.key = $el("c2cfg-key").value.trim();
      const p = $el("c2cfg-pass").value;
      if (p !== "") patch.password = p;
    }
    if (mode === "direct") patch.iface = $el("c2cfg-iface").value.trim();
    try {
      const r = await api("/business/c2/config", { method: "PUT", body: patch });
      c2Cfg = r.data || c2Cfg;
      renderC2Cfg();
      toast("C2 出口配置已保存");
    } catch (e) {
      toast("保存 C2 出口配置失败：" + e.message, "err");
    }
  };

  $el("sv-gen").onclick = async () => {
    const payload = {
      name: $el("sv-name").value.trim(),
      user_agent: $el("sv-ua").value.trim(),
      paths: linesToList($el("sv-paths").value),
      files: linesToList($el("sv-files").value),
      extensions: linesToList($el("sv-ext").value),
      headers: linesToMap($el("sv-headers").value, ":"),
      cookies: linesToList($el("sv-cookies").value),
      url_parameters: linesToMap($el("sv-params").value, "="),
      random_version_headers: $el("sv-rvh").checked,
      nonce_mode: $el("sv-nonce").value,
      http_domain: $el("sv-domain").value.trim(),
      os: $el("sv-os").value,
      arch: $el("sv-arch").value,
    };
    try {
      const r = await api("/business/sliver/profile", { method: "POST", body: payload });
      sliverResult = r.data;
      $el("sv-result").style.display = "block";
      $el("sv-result-title").textContent = (sliverResult.name || "profile") + ".json";
      $el("sv-json").textContent = sliverResult.json || JSON.stringify(sliverResult.profile, null, 2);
      $el("sv-cmds").textContent = (sliverResult.commands || []).join("\n");
      $el("sv-dl").disabled = false;
      $el("sv-copy").disabled = false;
      toast("已生成 c2profile JSON");
    } catch (e) {
      toast("生成失败：" + e.message, "err");
    }
  };
  $el("sv-dl").onclick = () => {
    if (!sliverResult) return;
    const blob = new Blob([sliverResult.json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = (sliverResult.name || "c2profile") + ".json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };
  $el("sv-copy").onclick = async () => {
    if (!sliverResult) return;
    try {
      await copyText(sliverResult.json);
      toast("已复制 c2profile JSON");
    } catch (e) {
      toast("复制失败：" + e.message, "err");
    }
  };

  $el("ls-refresh").onclick = () => loadListeners(true);
  $el("go-redteam").onclick = () => navigate("redteam");
  $el("go-payload").onclick = () => navigate("payload");
  $el("ls-start").onclick = async () => {
    const name = $el("ls-name").value.trim();
    const rawPort = $el("ls-port").value.trim();
    const port = rawPort === "" ? 0 : Number(rawPort);
    if (!Number.isInteger(port) || port < 0 || port > 65535 || (port !== 0 && port < 1024)) {
      return toast("端口须为 1024-65535（或 0 随机分配）的整数", "err");
    }
    try {
      const r = await api("/business/listener/start", {
        method: "POST",
        body: { name, port, mode: $el("ls-mode").value, callbackAddr: $el("ls-cb").value.trim() },
      });
      const d = r.data || {};
      toast("已启动 " + (d.name || name) + "，回连地址 " + (d.connect_back ? d.connect_back.lhost + ":" + d.connect_back.lport : d.port));
      $el("ls-name").value = "";
      $el("ls-port").value = "";
      expanded = d.name || null;
      await loadListeners(true);
    } catch (e) {
      toast("启动失败：" + e.message, "err");
    }
  };

  $el("ls-list").onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d = btn.dataset;
    if (d.lsexp) {
      expanded = expanded === d.lsexp ? null : d.lsexp;
      lastLsSig = "";
      await loadListeners(true);
      return;
    }
    if (d.lsstop) {
      if (!window.confirm("停止监听器「" + d.lsstop + "」？端口立即关闭，会话数据保留留档。")) return;
      try {
        const r = await api("/business/listener/" + encodeURIComponent(d.lsstop) + "/stop", { method: "POST", body: {} });
        const data = r.data || {};
        const n = Array.isArray(data.sessions) ? data.sessions.length : 0;
        toast("已停止 " + (data.stopped || d.lsstop) + "（" + n + " 条会话已留档）");
        if (expanded === d.lsstop) expanded = null;
        lastLsSig = "";
        await loadListeners(true);
      } catch (e) {
        toast("停止失败：" + e.message, "err");
      }
    }
  };

  await Promise.all([loadSliverStatus(), loadC2Cfg(), loadListeners(true)]);
  const timer = setInterval(() => {
    if (!el.isConnected) {
      clearInterval(timer);
      return;
    }
    void loadListeners(false);
  }, 10000);
};

views.redteam = async (el) => {
  const [ls, c2l, c2s, c2e, tpl, builds, oasts] = await Promise.all([
    api("/business/listener/list"),
    api("/business/c2n/listeners"),
    api("/business/c2n/sessions"),
    api("/business/c2n/events"),
    api("/business/payload-lab/templates"),
    api("/business/payload-lab/builds"),
    api("/business/oast/list"),
  ]);
  const listeners = ls.data || [];
  const c2Listeners = c2l.data || [];
  const sessions = c2s.data || [];
  const tasks = (c2e.data && c2e.data.tasks) || [];
  const templates = tpl.data || [];
  const buildRows = builds.data || [];
  const oastRows = oasts.data || [];
  const c2Badge = (s) => (s === "approved" || s === "done" || s === "active" ? badge(s, "st-completed") : s === "rejected" || s === "failed" || s === "disabled" ? badge(s, "st-failed") : badge(s, "tier"));
  el.innerHTML =
    '<div class="card" id="c2-section"><div class="card-head"><b>Listener 回连（' + listeners.length + '）</b><span class="hint">TCP 回连接收器，记录对端地址与首包预览</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="ln-name" placeholder="名称（可空）"/><input id="ln-port" value="0" placeholder="端口（0=随机）"/><button class="btn btn-primary" id="ln-start">启动 listener</button></div>' +
    dataTable(["名称", "监听地址", "会话数", "状态", "操作"], listeners, (l) =>
      '<tr><td><b>' + esc(l.name) + '</b></td><td class="mono">' + esc(l.addr) + "</td><td>" + l.sessions + '</td><td>' + badge("运行中", "st-completed") + '</td><td class="ops"><button class="btn btn-sm" data-lnsess="' + esc(l.name) + '">查看会话</button><button class="btn btn-sm" data-lnstop="' + esc(l.name) + '">停止</button></td></tr>') +
    '<pre class="code" id="ln-sessions" style="display:none;margin-top:8px"></pre></div></div>' +
    '<div class="card" id="c2n-section"><div class="card-head"><b>原生 C2（HTTP Beacon · 人工审批）</b><span class="hint">植入体注册需审批；命令下发后需批准才会在下次轮询下发</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="c2-name" placeholder="listener 名称（默认 native-http）"/><input id="c2-path" value="/c2/beacon" placeholder="Beacon 路径"/><select id="c2-mode"><option value="direct">direct</option><option value="manual">manual</option><option value="ssh">ssh</option></select><input id="c2-callback" placeholder="回调地址（manual 时使用，可空）"/><button class="btn btn-primary" id="c2-add">创建 C2 listener</button></div>' +
    dataTable(["ID", "名称", "Token", "路径", "状态", "操作"], c2Listeners, (l) =>
      "<tr><td>" + l.listenerId + "</td><td><b>" + esc(l.name) + '</b></td><td class="mono">' + esc(l.token) + '</td><td class="mono">' + esc(l.path) + "</td><td>" + c2Badge(l.status) +
      '</td><td class="ops"><button class="btn btn-sm btn-primary" data-c2start="' + l.listenerId + '">启动</button><button class="btn btn-sm" data-c2stop="' + l.listenerId + '">停用</button><button class="btn btn-sm" data-c2payload="' + l.listenerId + '">生成 Payload</button><button class="btn btn-sm" data-c2act="' + l.listenerId + '" data-status="' + (l.status === "active" ? "disabled" : "active") + '">' + (l.status === "active" ? "停用" : "启用") + '</button><button class="btn btn-sm" data-c2del="' + l.listenerId + '">删除</button></td></tr>') +
    '<div class="meta-row" style="margin:12px 0 6px"><b>植入体会话（' + sessions.length + '）</b></div>' +
    dataTable(["会话", "Listener", "植入体 ID", "来源地址", "状态", "最近心跳", "操作"], sessions, (s) =>
      "<tr><td>" + s.sessionId + "</td><td>" + s.listenerId + "</td><td class=\"mono\">" + esc(s.implantId) + '</td><td class="mono">' + esc(s.remoteAddr) + "</td><td>" + c2Badge(s.status) + '</td><td class="mono">' + esc(s.lastSeen || "") +
      '</td><td class="ops">' + (s.status === "pending" ? '<button class="btn btn-sm btn-primary" data-sapprove="' + s.sessionId + '">批准(新)</button><button class="btn btn-sm btn-primary" data-sdecide="' + s.sessionId + '" data-status="approved">批准</button><button class="btn btn-sm" data-sdecide="' + s.sessionId + '" data-status="rejected">拒绝</button>' : "") +
      '<button class="btn btn-sm" data-stasks="' + s.sessionId + '">任务</button></td></tr>') +
    '<div id="c2-task-panel" style="display:none;margin-top:10px"><div class="form-grid" style="margin-bottom:8px"><input id="c2-cmd" placeholder="下发命令（需审批）"/><button class="btn btn-primary" id="c2-task-add">创建任务</button></div><div id="c2-task-list"></div></div>' +
    '<div class="meta-row" style="margin:12px 0 6px"><b>近期任务（' + tasks.length + '）</b></div>' +
    dataTable(["任务", "会话", "命令", "状态", "输出", "操作"], tasks, (t) =>
      "<tr><td>" + t.taskId + "</td><td>" + t.sessionId + '</td><td class="mono">' + esc(t.command) + "</td><td>" + c2Badge(t.status) + '</td><td class="mono">' + esc((t.output || "").slice(0, 80)) +
      '</td><td class="ops">' + (t.status === "pending" ? '<button class="btn btn-sm btn-primary" data-tapprove="' + t.taskId + '">批准</button><button class="btn btn-sm" data-tcancel="' + t.taskId + '">取消</button>' : "") + "</td></tr>") +
    "</div></div>" +
    '<div class="split"><div class="card" id="payload-section"><div class="card-head"><b>载荷实验室 · Payload Lab</b><span class="hint">模板渲染 + 静态风险扫描（仅授权演练）</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><select id="pl-tpl">' + templates.map((t) => '<option value="' + esc(t.id) + '">' + esc(t.name) + "</option>").join("") + '</select><input id="pl-param" placeholder="模板参数 param（命令 / 参数名）"/><input id="pl-url" placeholder="模板参数 url（加载器地址）"/><select id="pl-enc"><option value="">不编码</option><option value="base64">base64</option><option value="hex">hex</option></select><input id="pl-callback" placeholder="回调基地址（可空）"/><input id="pl-implant" placeholder="implantId（可空）"/><input id="pl-token" placeholder="C2/OAST token"/><input id="pl-lhost" placeholder="lhost"/><input id="pl-lport" placeholder="lport"/><button class="btn btn-primary" id="pl-build">构建</button></div>' +
    '<pre class="code" id="pl-result" style="display:none"></pre>' +
    dataTable(["ID", "模板", "SHA256", "风险", "构建人", "时间", "操作"], buildRows, (b) =>
      "<tr><td>" + b.buildId + "</td><td>" + esc(b.template) + '</td><td class="mono">' + esc((b.sha256 || "").slice(0, 12)) + "</td><td>" + badge((b.scanResult && b.scanResult.risk) || "-", (b.scanResult && b.scanResult.risk) === "high" ? "st-failed" : "tier") +
      '</td><td>' + esc(b.createBy) + '</td><td class="mono">' + esc(b.createTime) + '</td><td class="ops"><button class="btn btn-sm" data-pldl="' + b.buildId + '">下载</button></td></tr>') +
    '</div></div><div class="card"><div class="card-head"><b>OAST 带外回连探针</b></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="oa-task" value="1" placeholder="任务 ID"/><button class="btn btn-primary" id="oa-gen">生成探针</button></div><div id="oa-result"></div>' +
    dataTable(["Token", "任务", "命中次数", "时间", "操作"], oastRows, (o) =>
      '<tr><td class="mono">' + esc(o.token) + "</td><td>" + o.taskId + "</td><td>" + o.hits + '</td><td class="mono">' + esc(o.createTime) + '</td><td class="ops"><button class="btn btn-sm" data-oahits="' + esc(o.token) + '">查看命中</button></td></tr>') +
    '<pre class="code" id="oa-hits" style="display:none;margin-top:8px"></pre></div></div></div>';
  const refresh = () => navigate("redteam");
  const act = async (fn) => {
    try {
      const r = await fn();
      if (r && r.msg) toast(r.msg);
      refresh();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  let curSession = 0;
  const loadTasks = async (sid) => {
    curSession = sid;
    const r = await api("/business/c2n/sessions/" + sid + "/tasks");
    const rows = r.data || [];
    $("#c2-task-panel").style.display = "block";
    $("#c2-task-list").innerHTML = dataTable(["任务", "命令", "状态", "输出", "操作"], rows, (t) =>
      "<tr><td>" + t.taskId + '</td><td class="mono">' + esc(t.command) + "</td><td>" + c2Badge(t.status) + '</td><td class="mono">' + esc((t.output || "").slice(0, 60)) +
      '</td><td class="ops">' + (t.status === "pending" ? '<button class="btn btn-sm btn-primary" data-tapprove="' + t.taskId + '">批准</button><button class="btn btn-sm" data-tcancel="' + t.taskId + '">取消</button>' : "") + "</td></tr>");
  };
  $("#ln-start").onclick = () => act(() => api("/business/listener/start", { method: "POST", body: { name: $("#ln-name").value.trim(), port: Number($("#ln-port").value) || 0 } }));
  $("#c2-add").onclick = () => act(() => api("/business/c2n/listeners", { method: "POST", body: { name: $("#c2-name").value.trim(), path: $("#c2-path").value.trim(), mode: $("#c2-mode").value, callbackAddr: $("#c2-callback").value.trim() } }));
  $("#c2-task-add").onclick = async () => {
    if (!curSession) return toast("请先选择会话", "err");
    try {
      const r = await api("/business/c2n/sessions/" + curSession + "/tasks", { method: "POST", body: { command: $("#c2-cmd").value.trim() } });
      toast(r.msg || "任务已创建");
      $("#c2-cmd").value = "";
      await loadTasks(curSession);
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#pl-build").onclick = async () => {
    try {
      const r = await api("/business/payload-lab/build", { method: "POST", body: {
        template: $("#pl-tpl").value, callback: $("#pl-callback").value.trim(), implant: $("#pl-implant").value.trim(),
        token: $("#pl-token").value.trim(), lhost: $("#pl-lhost").value.trim(), lport: Number($("#pl-lport").value) || 0,
        params: { param: $("#pl-param").value.trim(), url: $("#pl-url").value.trim() },
        param: $("#pl-param").value.trim(), url: $("#pl-url").value.trim(), encoding: $("#pl-enc").value,
      } });
      const d = r.data;
      const pre = $("#pl-result");
      pre.style.display = "block";
      pre.textContent = "# buildId=" + d.buildId + " sha256=" + d.sha256 + " risk=" + d.scan.risk + "\n" + d.content;
      toast("构建成功 #" + d.buildId);
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#oa-gen").onclick = async () => {
    try {
      const r = await api("/business/oast/generate", { method: "POST", body: { taskId: Number($("#oa-task").value) || 0 } });
      $("#oa-result").innerHTML = '<div class="meta-row">' + badge("token " + r.data.token, "tier") + '</div><pre class="code">' + esc(r.data.url) + "</pre>";
      toast(r.msg || "探针已生成");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d = btn.dataset;
    try {
      if (d.lnstop) return act(() => api("/business/listener/" + encodeURIComponent(d.lnstop) + "/stop", { method: "POST", body: {} }));
      if (d.lnsess) {
        const r = await api("/business/listener/" + encodeURIComponent(d.lnsess) + "/sessions");
        const pre = $("#ln-sessions");
        pre.style.display = "block";
        pre.textContent = JSON.stringify(r.data || [], null, 2);
        return;
      }
      if (d.c2del) return act(() => api("/business/c2n/listeners/" + d.c2del, { method: "DELETE" }));
      if (d.c2start) return act(() => api("/business/c2n/listeners/" + d.c2start + "/start", { method: "POST" }));
      if (d.c2stop) return act(() => api("/business/c2n/listeners/" + d.c2stop + "/stop", { method: "POST" }));
      if (d.c2payload) {
        const kind = prompt("Payload 类型（bash / python / powershell / http）", "bash");
        if (!kind) return;
        const r = await api("/business/c2n/listeners/" + d.c2payload + "/payload", { method: "POST", body: { kind: kind.trim() } });
        const x = r.data || {};
        openModal(
          "C2 Payload · " + (x.listenerName || d.c2payload) + " · " + (x.kind || ""),
          '<div class="meta-row">' + badge("implant " + (x.implantId || ""), "tier") + badge("beacon " + (x.beaconUrl || ""), "tier") + '</div><p class="hint">' + esc(x.note || "") + '</p><pre class="code" style="max-height:50vh;overflow:auto">' + esc(x.payload || "") + '</pre><div class="ops"><button class="btn btn-sm" id="c2pl-copy">复制 Payload</button></div>',
          true,
        );
        $("#c2pl-copy").onclick = () => {
          navigator.clipboard && navigator.clipboard.writeText(x.payload || "");
          toast("已复制到剪贴板");
        };
        return;
      }
      if (d.c2act) return act(() => api("/business/c2n/listeners/" + d.c2act + "/status", { method: "POST", body: { status: d.status } }));
      if (d.sapprove) return act(() => api("/business/c2n/sessions/" + d.sapprove + "/approve", { method: "POST" }));
      if (d.tapprove) return act(() => api("/business/c2n/tasks/" + d.tapprove + "/approve", { method: "POST" }));
      if (d.tcancel) return act(() => api("/business/c2n/tasks/" + d.tcancel + "/cancel", { method: "POST" }));
      if (d.sdecide) return act(() => api("/business/c2n/sessions/" + d.sdecide + "/decide", { method: "POST", body: { status: d.status } }));
      if (d.stasks) return await loadTasks(d.stasks);
      if (d.tact) {
        const r = await api("/business/c2n/tasks/" + d.tact + "/action", { method: "POST", body: { action: d.action } });
        toast(r.msg || "已处理");
        return refresh();
      }
      if (d.pldl) {
        await downloadWithAuth("/business/payload-lab/builds/" + d.pldl + "/download", "ruoyi-payload-" + d.pldl + ".txt");
        return toast("载荷已下载");
      }
      if (d.oahits) {
        const r = await api("/business/oast/hits?token=" + encodeURIComponent(d.oahits));
        const pre = $("#oa-hits");
        pre.style.display = "block";
        pre.textContent = JSON.stringify(r.data || [], null, 2);
        return;
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

// ---------------- P2：证书 / 宿主 / 自更新 / 遥测 ----------------
views.ops = async (el) => {
  const [ts, certs, hd, fixg, tm] = await Promise.all([
    api("/business/tls/status"),
    api("/business/tls/certs"),
    api("/business/hostd/status"),
    api("/business/hostenv/fix"),
    api("/business/telemetry/metrics"),
  ]);
  const t = ts.data || {};
  const certRows = certs.data || [];
  const h = hd.data || {};
  const fx = fixg.data || {};
  const mt = tm.data || {};
  const otel = mt.otel || {};
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>TLS 与证书</b><span class="hint">' + esc(t.httpsTermination || "") + '</span></div><div class="card-body">' +
    '<div class="meta-row">' + badge("MITM CA " + (t.caReady ? "就绪" : "未生成"), t.caReady ? "st-completed" : "tier") + badge("证书 " + (t.certificates ?? 0), "tier") + badge("待验证 ACME " + (t.pendingAcmeOrders ?? 0), "tier") + "</div>" +
    '<div class="form-grid" style="margin:8px 0"><input id="tls-domain" placeholder="域名（自签 / ACME）"/><input id="tls-name" placeholder="证书名称（可空）"/><button class="btn btn-primary" id="tls-self">生成自签证书</button><button class="btn" id="tls-acme">创建 ACME 订单</button><button class="btn" id="tls-ca">下载 MITM CA</button></div>' +
    '<div id="tls-out"></div>' +
    dataTable(["ID", "名称", "类型", "域名", "到期时间", "状态", "时间"], certRows, (c) =>
      "<tr><td>" + c.certId + "</td><td><b>" + esc(c.name) + "</b></td><td>" + esc(c.kind) + '</td><td class="mono">' + esc(c.domain) + '</td><td class="mono">' + esc(c.notAfter) + "</td><td>" + (c.status === "active" ? badge("生效", "st-completed") : badge(c.status, "tier")) + '</td><td class="mono">' + esc(c.createTime) + "</td></tr>") +
    "</div></div>" +
    '<div class="split"><div class="card"><div class="card-head"><b>宿主环境 / hostd</b>' + badge(h.mode || "embedded", "tier") + '</div><div class="card-body">' +
    '<div class="meta-row">' + badge((h.hostname || "") + " · " + (h.os || "") + "/" + (h.arch || ""), "tier") + badge("PID " + (h.pid ?? "-"), "tier") + badge("作业 " + ((h.jobs && h.jobs.total) ?? 0) + "（运行中 " + ((h.jobs && h.jobs.running) ?? 0) + "）", "tier") + "</div>" +
    '<p class="hint">' + esc(h.note || "") + '</p>' +
    '<div class="meta-row" style="margin:8px 0">' + badge("自动安装 " + (fx.autoInstallEnabled ? "已启用" : "未启用"), fx.autoInstallEnabled ? "st-completed" : "tier") + "</div>" +
    '<div style="margin:8px 0"><b>缺失工具：</b>' + ((fx.missing || []).length ? fx.missing.map((x) => badge(x, "tier")).join(" ") : badge("无", "st-completed")) + "</div>" +
    '<div class="form-grid" style="margin:8px 0"><button class="btn" id="hx-refresh">重新检测</button><button class="btn btn-primary" id="hx-fix">一键生成修复作业</button><input id="hx-proxy" placeholder="代理连通性检测 URL"/><button class="btn" id="hx-pcheck">检测</button></div>' +
    '<div id="hx-out"></div></div></div>' +
    '<div class="card"><div class="card-head"><b>自更新</b></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="up-url" placeholder="release JSON 地址（可空，使用 RUOYI_UPDATE_URL）"/><button class="btn" id="up-check">检查更新</button></div>' +
    '<div id="up-out"></div>' +
    '<div class="form-grid" style="margin:8px 0"><input id="up-dl" placeholder="二进制下载地址"/><input id="up-ver" placeholder="目标版本"/><button class="btn btn-primary" id="up-apply">下载并应用</button><button class="btn" id="up-rollback">回滚</button></div>' +
    '<div class="meta-row" style="margin-top:8px">' + badge("遥测请求 " + (mt.requestsTotal ?? 0), "tier") + badge("错误 " + (mt.errorsTotal ?? 0), (mt.errorsTotal ?? 0) > 0 ? "st-failed" : "tier") + badge("P95 " + ((mt.latencyMs && mt.latencyMs.p95) ?? 0) + "ms", "tier") + badge("OTLP " + (otel.enabled ? "已启用" : "未启用"), otel.enabled ? "st-completed" : "tier") + "</div>" +
    '<p class="hint">' + esc(otel.endpoint || "设置 OTEL_EXPORTER_OTLP_ENDPOINT 后可导出 OTLP/HTTP JSON span") + '</p></div></div></div>';
  const refresh = () => navigate("ops");
  $("#tls-self").onclick = async () => {
    try {
      const r = await api("/business/tls/selfsigned", { method: "POST", body: { domain: $("#tls-domain").value.trim(), name: $("#tls-name").value.trim() } });
      toast(r.msg || "自签证书已生成");
      openModal("自签证书 #" + r.data.certId, '<div class="meta-row">' + badge(r.data.domain, "tier") + badge("到期 " + r.data.notAfter, "tier") + '</div><pre class="code">' + esc(r.data.certPem) + "</pre>", true);
      refresh();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#tls-acme").onclick = async () => {
    try {
      const r = await api("/business/tls/acme", { method: "POST", body: { domain: $("#tls-domain").value.trim() } });
      const d = r.data;
      $("#tls-out").innerHTML = '<pre class="code">' + esc("订单 #" + d.orderId + "（" + d.status + "）\nDNS 记录: " + d.dnsRecord + " TXT = " + d.dnsValue + "\n" + d.next) + "</pre>";
      toast(r.msg || "ACME 订单已创建");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#tls-ca").onclick = async () => {
    try {
      await downloadWithAuth("/business/tls/ca.pem", "ruoyi-mitm-ca.pem");
      toast("MITM CA 已下载");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#hx-refresh").onclick = () => refresh();
  $("#hx-fix").onclick = async () => {
    try {
      const r = await api("/business/hostenv/fix", { method: "POST", body: {} });
      toast(r.msg || "已创建修复作业");
      refresh();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#hx-pcheck").onclick = async () => {
    try {
      const r = await api("/business/hostenv/proxy-check", { method: "POST", body: { proxyUrl: $("#hx-proxy").value.trim() } });
      $("#hx-out").innerHTML = '<div class="meta-row">' + badge(r.data.ok ? "可达 " + (r.data.latencyMs ?? 0) + "ms" : "不可达", r.data.ok ? "st-completed" : "st-failed") + "</div><pre class=\"code\">" + esc(r.data.detail || "") + "</pre>";
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#up-check").onclick = async () => {
    try {
      const u = $("#up-url").value.trim();
      const r = await api("/business/update/check" + (u ? "?url=" + encodeURIComponent(u) : ""));
      const d = r.data;
      $("#up-out").innerHTML = '<div class="meta-row">' + badge("当前 " + d.currentVersion, "tier") + badge("最新 " + d.latestVersion, "tier") + badge(d.updateAvailable ? "有可用更新" : "已是最新", d.updateAvailable ? "st-completed" : "tier") + "</div>" +
        (d.configured ? '<pre class="code">' + esc("下载地址: " + (d.downloadUrl || "-") + "\n说明: " + (typeof d.notes === "string" ? d.notes : JSON.stringify(d.notes || ""))) + "</pre>" : '<p class="hint">' + esc(d.note || "") + "</p>");
      if (d.downloadUrl) $("#up-dl").value = typeof d.downloadUrl === "string" ? d.downloadUrl : "";
      $("#up-ver").value = d.latestVersion || "";
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#up-apply").onclick = async () => {
    try {
      const r = await api("/business/update/apply", { method: "POST", body: { url: $("#up-dl").value.trim(), version: $("#up-ver").value.trim() } });
      toast(r.msg || "更新包已处理");
      openModal("更新结果", '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#up-rollback").onclick = async () => {
    try {
      const r = await api("/business/update/rollback", { method: "POST", body: {} });
      toast(r.msg || "回滚已处理");
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

// ---------------- 成熟平台页面：对话 / 命令审计 / 日志 / 工作空间 / WebShell / 工具库 / 情报同步 / 设置 ----------------
// ---------------- 对话工作台（共享：对话页 + 任务工作台嵌入） ----------------
}
