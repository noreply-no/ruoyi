// ruoyi（若依）控制台前端 — Cloudflare Workers（静态资源 + /api 同源代理到 Cloudflare Tunnel 后端）
// 纯原生 ES Module，无构建步骤；现代暗色/亮色主题 + 任务工作台 + 对话工作台。

import { registerArtifactViewer, classifyArtifact } from "./artifact-viewer.js";
import { esc, fmtTime, fmtSizeBytes, mdLite } from "./ui-utils.js";
import { createHumanUI } from "./human-ui.js";
import { registerLlmViews } from "./llm-workbench.js";
import { createTaskWizard } from "./task-wizard.js";
import { createLlmChain } from "./llm-chain.js";
import { registerAgentViews } from "./agent-workbench.js";
import { enhanceSettings } from "./settings-enhancer.js";
import { enhanceAssets } from "./assets-enhancer.js";
import { enhanceScopes } from "./scope-enhancer.js";
import { enhanceManage } from "./manage-enhancer.js";
import { enhanceIntel } from "./intel-enhancer.js";
import { registerLateralViews } from "./lateral-workbench.js";
import { LOCALES, normalizeLang, lookup, uiKey, formatMessage } from "./i18n.js";
import { registerSettingsViews } from "./views-settings.js";
import { registerChatViews } from "./views-chat.js";
import { registerMonitorViews } from "./views-monitor.js";
import { registerInfraViews } from "./views-infra.js";
import { registerTrafficViews } from "./views-traffic.js";
import { registerAgentsViews } from "./views-agents.js";
import { registerIntelViews } from "./views-intel.js";
import { registerFindingsViews } from "./views-findings.js";
import { registerRuoyiViews } from "./views-ruoyi.js";
import { registerGatewayViews } from "./views-gateway.js";
import { registerAdminViews } from "./views-admin.js";
import { CHAT_SEND_MODE_OPTIONS, chatSendModeHint, getChatSendMode, setChatSendMode, shouldSubmitOnKey, subscribeChatSendMode } from "./chat-prefs.js";

// API 基址：默认同源 /api（dev-server 反代到后端）；/runtime-config.js 可注入
// window.RUOYI_API_BASE（如 https://api.monoi.us.ci）让前端直连独立 API 子域。
const API_BASE = (window.RUOYI_API_BASE && String(window.RUOYI_API_BASE).trim().replace(/\/+$/, "")) || "/api";
window.RUOYI_API_BASE = API_BASE;

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
// LLM 配置链多选控件（任务向导与任务工作台设置共用）
const llmChain = createLlmChain({ esc });

/** @type {any} */
let openArtifactPreviewModal = null;
/** @type {any} */
let openArtifactDataModal = null;
/** @type {any} */
let mountChatPanel = null;

const state = {
  token: localStorage.getItem("ruoyi_token") || "",
  user: null,
  roles: [],
  perms: [],
  page: "dashboard",
  findingsFilter: { taskId: "", severity: "", status: "", groupBy: "fingerprint" },
  scopeTask: "1",
  interceptTask: "1",
  pageTimer: null,
  messages: {},
  lang: normalizeLang(localStorage.getItem("ruoyi_lang") || "zh-CN"),
  theme: localStorage.getItem("ruoyi_theme") || (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"),
  sidebarCollapsed: localStorage.getItem("ruoyi_sidebar") === "1",
  workbenchTask: null,
  workbenchTab: "overview",
  chatTask: null,
  chatConv: null,
  chatAbort: null,
  sseAbort: null,
  agentKey: "planner",
  skillName: "",
  chatStreaming: false,
  trafficSelected: null,
  findingsView: "list",
  findingDetail: null,
  taskSort: "updateTime",
  taskPageSize: 20,
  taskPage: 1,
  searchTimer: null,
};

function applyTheme() {
  document.documentElement.dataset.theme = state.theme;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", state.theme === "dark" ? "#0b1020" : "#f5f7fb");
}
applyTheme();

function t(key, fallback) {
  return lookup(state.messages || {}, key, fallback);
}

// 以中文原文为 msgid 的界面文案翻译（管理页面统一使用；字典键为 ui:<中文>）
function tr(source) {
  return lookup(state.messages || {}, uiKey(source), source);
}

// 带占位符的语义键翻译：tf("admin.users.title", "用户管理（共 {n}）", { n: 3 })
function tf(key, fallback, vars) {
  return formatMessage(lookup(state.messages || {}, key, fallback), vars);
}

const SEV_LABEL = { critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息" };
const STATUS_LABEL = { pending: "待运行", running: "运行中", paused: "已暂停", completed: "已完成", failed: "已失败", stopped: "已停止", timeout: "未完成(timeout)", archived: "已归档" };
const CHANNEL_LABEL = { agent: "Agent 对话（BabelTele 强制压缩）", report: "报告撰写（中文豁免）", finding_detail: "漏洞详情（中文豁免）" };

function hasPerm(perm) {
  if (!perm) return true;
  if (state.perms.includes("*:*:*")) return true;
  return state.perms.some((p) => {
    if (p === perm) return true;
    const a = p.split(":");
    const b = perm.split(":");
    return a.length === b.length && a.every((x, i) => x === "*" || x === b[i]);
  });
}



function toast(msg, type = "ok") {
  const root = $("#toast-root");
  if (!root) return;
  const el = document.createElement("div");
  el.className = "toast " + type;
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

function openModal(title, html, wide = false) {
  const previousFocus = document.activeElement;
  let dirty = false;
  $("#modal-root").innerHTML =
    '<div class="modal-mask" id="modal-mask"><div class="modal ' + (wide ? "wide" : "") + '" role="dialog" aria-modal="true" aria-labelledby="modal-title">' +
    '<div class="modal-head"><b id="modal-title">' + esc(title) + '</b><button class="icon-btn" id="modal-close" title="关闭" aria-label="关闭">✕</button></div>' +
    '<div class="modal-body">' + html + "</div></div></div>";
  $("#modal-close").onclick = () => closeModal(false);
  $("#modal-mask").onclick = (ev) => {
    if (ev.target.id === "modal-mask") closeModal(false);
  };
  const onKey = (ev) => {
    if (ev.key === "Escape") {
      closeModal(false);
    } else if (ev.key === "Tab") {
      const focusables = $$('#modal-root button:not([disabled]), #modal-root input:not([disabled]), #modal-root select:not([disabled]), #modal-root textarea:not([disabled]), #modal-root a[href]').filter((x) => x.offsetParent !== null);
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (ev.shiftKey && document.activeElement === first) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && document.activeElement === last) {
        ev.preventDefault();
        first.focus();
      }
    }
  };
  const formControls = $$('#modal-root input, #modal-root textarea, #modal-root select');
  formControls.forEach((el) => {
    el.addEventListener("input", () => { dirty = true; });
    el.addEventListener("change", () => { dirty = true; });
  });
  $("#modal-mask").__dirty = () => dirty;
  $("#modal-mask").__a11yKey = onKey;
  document.addEventListener("keydown", onKey);
  const firstFocus = $("#modal-close") || $("#modal-root input");
  if (firstFocus && firstFocus.focus) firstFocus.focus();
  $("#modal-root").__previousFocus = previousFocus;
}
function closeModal(force = true) {
  const mask = $("#modal-mask");
  if (!force && mask && typeof mask.__dirty === "function" && mask.__dirty() && !confirm(t("modal.unsaved", "有未保存的修改，确认关闭？"))) return;
  if (mask && mask.__a11yKey) document.removeEventListener("keydown", mask.__a11yKey);
  $("#modal-root").innerHTML = "";
  const prev = $("#modal-root").__previousFocus;
  if (prev && prev.focus) {
    try { prev.focus(); } catch (e) {}
  }
}

function badge(text, cls = "") {
  return '<span class="badge ' + cls + '">' + esc(text) + "</span>";
}
function sevBadge(s) {
  return badge(SEV_LABEL[s] || s, "sev-" + s);
}
function statusBadge(s) {
  return badge(STATUS_LABEL[s] || s, "st-" + s);
}

function dataTable(cols, rows, renderRow, empty = "暂无数据") {
  const head = "<thead><tr>" + cols.map((c) => "<th>" + esc(c) + "</th>").join("") + "</tr></thead>";
  if (!rows || !rows.length) {
    return '<div class="table-wrap"><table class="data">' + head + '<tbody><tr><td colspan="' + cols.length + '" class="empty">' + esc(empty) + "</td></tr></tbody></table></div>";
  }
  return (
    '<div class="table-wrap"><table class="data">' + head + "<tbody>" +
    rows.map(renderRow).join("") +
    "</tbody></table></div>"
  );
}


// ---------------- API ----------------
async function api(path, { method = "GET", body, raw = false, auth = true } = {}) {
  const headers = {};
  if (auth && state.token) headers.Authorization = "Bearer " + state.token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let resp;
  try {
    resp = await fetch(API_BASE + path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (e) {
    throw new Error("无法连接后端（GitHub Actions / Cloudflare Tunnel 可能未运行）：" + e.message);
  }
  if (raw) {
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    return resp;
  }
  let data;
  try {
    data = await resp.json();
  } catch {
    throw new Error("后端返回非 JSON（HTTP " + resp.status + "）");
  }
  if (data.code === 401) {
    clearSession();
    showLogin(data.msg || "登录已过期，请重新登录");
    throw new Error(data.msg || "未登录");
  }
  if (data.code !== undefined && data.code !== 200) {
    throw new Error(data.msg || "请求失败 code=" + data.code);
  }
  return data;
}

async function apiMultipart(path, formData, { method = "POST" } = {}) {
  const headers = {};
  if (state.token) headers.Authorization = "Bearer " + state.token;
  let resp;
  try {
    resp = await fetch(API_BASE + path, { method, headers, body: formData });
  } catch (e) {
    throw new Error("上传失败：" + e.message);
  }
  const data = await resp.json().catch(() => ({ code: resp.status, msg: "上传返回非 JSON" }));
  if (data.code !== undefined && data.code !== 200) throw new Error(data.msg || "上传失败 code=" + data.code);
  return data;
}

async function apiStream(path, { method = "POST", body, onEvent, signal } = {}) {
  const headers = {};
  if (state.token) headers.Authorization = "Bearer " + state.token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const resp = await fetch(API_BASE + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined, signal });
  if (!resp.ok) {
    const txt = await resp.text().catch(() => "");
    throw new Error("HTTP " + resp.status + " " + txt.slice(0, 200));
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  let doneEvent = null;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    const chunks = buf.split("\n\n");
    buf = chunks.pop();
    for (const chunk of chunks) {
      let ev = "message";
      let dataLines = [];
      for (const line of chunk.split("\n")) {
        if (line.startsWith("event:")) ev = line.slice(6).trim();
        else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
      }
      if (!dataLines.length) continue;
      let data = null;
      try {
        data = JSON.parse(dataLines.join("\n"));
      } catch {
        data = { raw: dataLines.join("\n") };
      }
      if (ev === "done") doneEvent = data;
      if (onEvent) onEvent(ev, data);
    }
  }
  return doneEvent;
}

async function downloadWithAuth(path, fallbackName) {
  const resp = await api(path, { raw: true });
  const ct = resp.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    const j = await resp.json().catch(() => ({}));
    throw new Error(j.msg || "导出失败");
  }
  const blob = await resp.blob();
  const cd = resp.headers.get("content-disposition") || "";
  let name = fallbackName;
  const mStar = /filename\*=UTF-8''([^;]+)/i.exec(cd);
  const m = /filename="?([^";]+)"?/i.exec(cd);
  if (mStar) {
    try { name = decodeURIComponent(mStar[1]); } catch (e) { if (m) name = m[1]; }
  } else if (m) {
    name = m[1];
  }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

function clearSession() {
  state.token = "";
  state.user = null;
  state.roles = [];
  state.perms = [];
  localStorage.removeItem("ruoyi_token");
}

// ---------------- 登录 / 初始化 / MFA ----------------
function showLogin(msg = "") {
  state.user = null;
  $("#modal-root").innerHTML = "";
  $("#app").innerHTML =
    '<div class="ry-login-page">' +
      '<div class="ry-login-panel">' +
        '<div class="ry-login-info">' +
          '<div class="ry-login-logo"><img src="/ruoyi.png" alt="若依"/></div>' +
          '<h4>欢迎使用 <strong>若依 后台管理系统</strong></h4>' +
          '<ul class="ry-login-features">' +
            '<li>SpringBoot</li><li>Mybatis</li><li>Shiro</li><li>Thymeleaf</li><li>Bootstrap</li>' +
          '</ul>' +
          '<div class="ry-login-copy">Copyright &copy; 2018-2026 ruoyi.vip All Rights Reserved.</div>' +
        '</div>' +
        '<div class="ry-login-form-wrap">' +
          '<button class="icon-btn ry-login-theme" id="login-theme" title="切换主题">' + (state.theme === "dark" ? "☀" : "☾") + "</button>" +
          '<form id="login-form" class="login-form" novalidate>' +
            '<h4 class="ry-login-title">登录：</h4>' +
            '<p class="ry-login-sub">你若不离不弃，我必生死相依</p>' +
            '<label>' + t("login.username", "用户名") + '<input id="login-username" autocomplete="username" value="" placeholder="用户名" aria-required="true" aria-describedby="login-user-err"/><span class="field-error" id="login-user-err" role="alert"></span></label>' +
            '<label>' + t("login.password", "密码") + '<span class="input-wrap"><input id="login-password" type="password" autocomplete="current-password" value="" placeholder="密码" aria-required="true" aria-describedby="login-pass-err"/><button type="button" class="icon-btn" id="login-pw-toggle" aria-label="显示或隐藏密码">◉</button></span><span class="field-error" id="login-pass-err" role="alert"></span></label>' +
            '<div id="captcha-row" class="captcha-row" style="display:none"><label>验证码<input id="login-code" maxlength="5" placeholder="验证码" /></label><img id="captcha-img" alt="验证码" title="点击刷新" /></div>' +
            '<div id="mfa-row" class="captcha-row" style="display:none"><label>MFA 验证码 / 恢复码<input id="mfa-code" placeholder="6 位 TOTP 或恢复码" /></label></div>' +
            '<button class="btn btn-primary btn-block" type="submit" id="login-btn">登 录</button>' +
            '<div id="login-msg" class="login-msg">' + esc(msg) + "</div>" +
          '</form>' +
          '<div id="login-providers" class="login-providers" style="display:none"></div>' +
        '</div>' +
      '</div>' +
    '</div>';
  $("#login-theme").onclick = () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    localStorage.setItem("ruoyi_theme", state.theme);
    applyTheme();
    showLogin(msg);
  };
  loadCaptcha();
  $("#captcha-img").addEventListener("click", loadCaptcha);
  api("/auth/providers", { auth: false }).then((pr) => {
    const pd = (pr && pr.data) || {};
    let html = "";
    if (pd.oidc && pd.oidc.enabled) html += '<button type="button" class="btn btn-block" id="login-oidc">使用 OIDC / SSO 登录</button>';
    if (pd.ldap && pd.ldap.enabled) html += '<div class="login-ldap"><input id="ldap-user" placeholder="LDAP / AD 用户名"/><input id="ldap-pass" type="password" placeholder="LDAP 密码"/><button type="button" class="btn btn-block" id="login-ldap">LDAP 登录</button></div>';
    const box = $("#login-providers");
    if (box && html) {
      box.style.display = "block";
      box.innerHTML = '<div class="login-sep">其他登录方式</div>' + html;
      const ob = $("#login-oidc");
      if (ob) ob.onclick = () => { location.href = API_BASE + "/auth/oidc/login"; };
      const lb = $("#login-ldap");
      if (lb) lb.onclick = async () => {
        try {
          const res = await api("/auth/ldap/login", { method: "POST", auth: false, body: { username: $("#ldap-user").value.trim(), password: $("#ldap-pass").value } });
          state.token = res.token;
          localStorage.setItem("ruoyi_token", res.token);
          await enterApp();
        } catch (e) { $("#login-msg").textContent = e.message; }
      };
    }
  }).catch(() => {});
  const pwToggle = $("#login-pw-toggle");
  if (pwToggle) pwToggle.onclick = () => {
    const input = $("#login-password");
    input.type = input.type === "password" ? "text" : "password";
    pwToggle.setAttribute("aria-label", input.type === "password" ? "显示密码" : "隐藏密码");
    input.focus();
  };
  const setFieldError = (id, msg) => {
    const el = $(id);
    if (!el) return;
    el.textContent = msg || "";
    const input = el.parentElement && el.parentElement.querySelector("input");
    if (input) {
      if (msg) input.setAttribute("aria-invalid", "true");
      else input.removeAttribute("aria-invalid");
    }
  };
  const errMap = { "#login-username": "#login-user-err", "#login-password": "#login-pass-err" };
  Object.entries(errMap).forEach(([sel, err]) => {
    const input = $(sel);
    if (input) input.addEventListener("input", () => setFieldError(err, ""));
  });
  let mfaToken = "";
  $("#login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("#login-btn");
    const msgEl = $("#login-msg");
    if (btn.disabled) return;
    if (mfaToken) {
      const codeEl = $("#mfa-code");
      if (!codeEl.value.trim()) {
        msgEl.textContent = t("login.mfaRequired", "请输入验证码");
        codeEl.setAttribute("aria-invalid", "true");
        codeEl.focus();
        return;
      }
      codeEl.removeAttribute("aria-invalid");
    } else {
      const userEl = $("#login-username");
      const passEl = $("#login-password");
      if (!userEl.value.trim()) {
        setFieldError("#login-user-err", t("login.required", "请输入用户名"));
        userEl.focus();
        return;
      }
      if (!passEl.value) {
        setFieldError("#login-pass-err", t("login.required", "请输入密码"));
        passEl.focus();
        return;
      }
      setFieldError("#login-user-err", "");
      setFieldError("#login-pass-err", "");
    }
    btn.disabled = true;
    btn.textContent = "登录中…";
    msgEl.textContent = "";
    try {
      if (mfaToken) {
        const res = await api("/mfa/verify", { method: "POST", auth: false, body: { mfaToken, code: $("#mfa-code").value.trim() } });
        state.token = res.token;
        localStorage.setItem("ruoyi_token", res.token);
        await enterApp();
        return;
      }
      const body = { username: $("#login-username").value.trim(), password: $("#login-password").value };
      const row = $("#captcha-row");
      if (row.style.display !== "none") {
        body.code = $("#login-code").value.trim();
        body.uuid = row.dataset.uuid || "";
      }
      const res = await api("/login", { method: "POST", body, auth: false });
      if (res.mfaRequired) {
        mfaToken = res.mfaToken;
        $("#mfa-row").style.display = "flex";
        $("#login-btn").textContent = "验证 MFA";
        msgEl.textContent = "请输入验证器 6 位验证码，或使用一次性恢复码";
        btn.disabled = false;
        return;
      }
      state.token = res.token;
      localStorage.setItem("ruoyi_token", res.token);
      await enterApp();
    } catch (e) {
      msgEl.textContent = e.message;
      btn.disabled = false;
      btn.textContent = mfaToken ? "验证 MFA" : "登 录";
      loadCaptcha();
    }
  });
}

async function loadCaptcha() {
  const row = $("#captcha-row");
  if (!row) return;
  try {
    const res = await api("/captchaImage", { auth: false });
    if (res.captchaEnabled) {
      row.style.display = "flex";
      row.dataset.uuid = res.uuid || "";
      $("#captcha-img").src = res.img;
      $("#login-code").value = "";
    } else {
      row.style.display = "none";
    }
  } catch (e) {
    const msgEl = $("#login-msg");
    if (msgEl) msgEl.textContent = e.message;
  }
}

async function loadMessages(lang) {
  try {
    const loc = await api("/i18n/messages?lang=" + encodeURIComponent(lang), { auth: false });
    const msgs = (loc.data && loc.data.messages) || {};
    state.messages = msgs;
    document.documentElement.lang = lang;
    try { localStorage.setItem("ruoyi_i18n_" + lang, JSON.stringify(msgs)); } catch (e) {}
    return true;
  } catch (e) {
    let cached = null;
    try { cached = JSON.parse(localStorage.getItem("ruoyi_i18n_" + lang) || "null"); } catch (err) {}
    state.messages = cached || {};
    document.documentElement.lang = lang;
    const content = $("#content");
    if (content) {
      content.insertAdjacentHTML("afterbegin", '<div class="banner banner-warn" id="i18n-fail">' + esc(t("i18n.loadFailed", "语言资源加载失败，已使用缓存；可重试。")) +
        ' <button class="btn btn-sm" id="i18n-retry">' + esc(t("common.retry", "重试")) + "</button></div>");
      const rb = $("#i18n-retry");
      if (rb) rb.onclick = async () => { const ok = await loadMessages(state.lang); if (ok) { const box = $("#i18n-fail"); if (box) box.remove(); toast(t("i18n.retryOk", "语言资源已恢复")); } };
    }
    return false;
  }
}

async function enterApp() {
  try {
    await loadMessages(state.lang);
    const info = await api("/getInfo");
    state.user = info.user;
    state.roles = info.roles || [];
    state.perms = info.permissions || [];
    renderShell();
    const rawHash = (location.hash || "#/dashboard").replace(/^#\//, "") || "dashboard";
    await navigate(rawHash);
  } catch (e) {
    if (state.token) toast(e.message, "err");
  }
}

// ---------------- 导航与外壳 ----------------
const NAV = [
  {
    group: "功能",
    items: [
      { key: "dashboard", title: "仪表盘", icon: "▦" },
      { key: "chat", title: "对话", icon: "▢", perm: "business:task:query" },
      { key: "tasks", title: "任务", icon: "◎", perm: "business:task:list" },
      { key: "findings", title: "发现", icon: "◉", perm: "business:finding:list" },
      { key: "traffic", title: "流量", icon: "≋", perm: "business:task:query" },
      { key: "commands", title: "工具执行", icon: "≡", perm: "business:task:query" },
      { key: "llmrecords", title: "LLM 录制", icon: "◫", perm: "business:task:query" },
      { key: "assets", title: "资产", icon: "▤", perm: "business:asset:list" },
      { key: "sync", title: "资产同步", icon: "⇅", perm: "business:task:query" },
      { key: "workspace", title: "工作空间", icon: "▢", perm: "business:task:query" },
    ],
  },
  {
    group: "系统",
    items: [
      { key: "llm", title: "LLM", icon: "⚡", perm: "business:task:query" },
      { key: "gateway", title: "模型网关", icon: "⚡", perm: "business:task:query" },
      { key: "agents", title: "Agent", icon: "✦", perm: "business:agent:list" },
      { key: "mcp", title: "MCP", icon: "◈", perm: "business:agent:list" },
      { key: "skills", title: "Skill", icon: "✦", perm: "business:agent:list" },
      { key: "toolmgr", title: "工具", icon: "⚙", perm: "business:task:query" },
      { key: "notify", title: "通知推送", icon: "✉", perm: "business:task:query" },
      { key: "vulnintel", title: "漏洞情报", icon: "◈", perm: "business:task:query" },
      { key: "knowledge", title: "知识库", icon: "▤", perm: "business:task:query" },
      { key: "help", title: "帮助", icon: "？", perm: "business:task:query" },
      { key: "proxy", title: "代理池", icon: "◍", perm: "business:task:query" },
      { key: "clash", title: "Clash 节点管理", icon: "☍", perm: "business:task:query" },
      { key: "ssh", title: "SSH 跳板", icon: "⇥", perm: "business:task:query" },
      { key: "tools", title: "宿主环境", icon: "⚒", perm: "business:task:query" },
      { key: "c2", title: "监听器 / C2", icon: "◉", perm: "business:task:query" },
      { key: "payload", title: "载荷实验室", icon: "⚗", perm: "business:task:query" },
      { key: "webshells", title: "WebShell 台账", icon: "⌗", perm: "business:task:query" },
      { key: "intercept", title: "拦截规则", icon: "⛨", perm: "business:intercept:list" },
      { key: "asset-intercept", title: "资产拦截", icon: "⛨", perm: "business:intercept:list" },
      { key: "approvals", title: "拦截审批", icon: "✓", perm: "business:intercept:list" },
      { key: "logs", title: "日志", icon: "≋", perm: "business:task:query" },
      { key: "settings", title: "系统配置", icon: "⚙", perm: "business:task:query" },
    ],
  },
  {
    group: "扩展功能",
    items: [
      { key: "workbench", title: "任务工作台", icon: "▣", perm: "business:task:query" },
      { key: "scopes", title: "范围管理", icon: "◎", perm: "business:scope:list" },
      { key: "reports", title: "报告管理", icon: "▦", perm: "business:report:list" },
      { key: "harness", title: "Harness 图谱", icon: "⌘", perm: "business:harness:query" },
      { key: "babel", title: "BabelTele 通信", icon: "⇄", perm: "business:babel:list" },
      { key: "engine", title: "引擎与活动", icon: "◐", perm: "business:task:query" },
      { key: "credentials", title: "凭据与约束", icon: "⚿", perm: "business:task:query" },
      { key: "templates", title: "任务模板", icon: "▤", perm: "business:task:list" },
      { key: "eval", title: "评测自检", icon: "✔", perm: "business:task:query" },
      { key: "lateral", title: "资源调度", icon: "⇥", perm: "business:task:query" },
      { key: "ops", title: "证书 / 宿主 / 更新", icon: "⛭", perm: "business:task:query" },
    ],
  },
  {
    group: "系统管理",
    items: [
      { key: "users", title: "用户管理", icon: "☺", perm: "system:user:list" },
      { key: "roles", title: "角色管理", icon: "♜", perm: "system:role:list" },
      { key: "dicts", title: "字典管理", icon: "☰", perm: "system:dict:list" },
      { key: "configs", title: "参数设置", icon: "⚙", perm: "system:config:list" },
      { key: "notices", title: "通知公告", icon: "✉", perm: "system:notice:list" },
    ],
  },
  {
    group: "系统监控",
    items: [
      { key: "online", title: "在线用户", icon: "◌", perm: "monitor:online:list" },
      { key: "operlog", title: "操作日志", icon: "≡", perm: "monitor:operlog:list" },
      { key: "logininfor", title: "登录日志", icon: "↪", perm: "monitor:logininfor:list" },
      { key: "server", title: "服务监控", icon: "▣", perm: "monitor:server:list" },
    ],
  },
];

function renderShell() {
  const groupsHtml = NAV.map((g) => {
    const items = g.items.filter((it) => hasPerm(it.perm));
    if (!items.length) return "";
    return (
      '<div class="nav-group"><div class="nav-group-title">' + esc(g.group) + "</div>" +
      items.map((it) => '<a class="nav-item" href="#/' + it.key + '" data-key="' + it.key + '"><span class="nav-icon">' + it.icon + '</span><span class="nav-text">' + esc(t("nav." + it.key, it.title)) + '</span><span class="nav-badge" data-badge="' + it.key + '"></span></a>').join("") +
      "</div>"
    );
  }).join("");
  const displayName = state.user.nickName || state.user.userName;
  $("#app").innerHTML =
    '<div class="layout' + (state.sidebarCollapsed ? " collapsed" : "") + '">' +
    '<aside class="sidebar"><div class="brand"><img class="brand-logo-img" src="/ruoyi.png" alt="若依"/><div class="brand-text"><div class="brand-name">若依</div></div>' +
    '<button class="icon-btn sidebar-collapse" id="btn-collapse" title="折叠侧边栏" aria-label="折叠或展开侧边栏" aria-expanded="true">☰</button></div>' +
    '<nav class="nav" aria-label="主导航">' + groupsHtml + "</nav>" +
    '<div class="side-user-wrap"><button class="side-user" id="btn-user" aria-haspopup="menu" aria-expanded="false"><span class="side-avatar">' + esc(String(displayName || "R").slice(0, 1).toUpperCase()) + '</span><span class="side-uname">' + esc(displayName) + '</span><span class="side-more">⋮</span></button>' +
    '<div class="user-menu" id="user-menu" role="menu" style="display:none">' +
    '<div class="user-menu-head"><b>' + esc(displayName) + "</b><span>" + esc(state.user.userName) + "</span></div>" +
    '<button data-act="profile">个人资料</button><button data-act="pwd">修改密码</button><button data-act="mfa">MFA 与恢复码</button><button data-act="revoke">吊销登录会话</button>' +
    '<button id="btn-logout" data-act="logout" class="danger">退出登录</button></div></div></aside>' +
    '<div class="main"><header class="topbar"><div class="topbar-left"><span class="crumb" id="crumb">仪表盘</span></div>' +
    '<div class="topbar-search"><span class="search-ico">⌕</span><input id="global-search" placeholder="搜索任务 / 问题 / 资源 / 会话…（Ctrl+K）" aria-label="全局搜索" autocomplete="off"/></div>' +
    '<div class="topbar-right">' +
    '<span class="ver-tag">版本 · dev</span>' +
    '<button class="icon-btn" id="btn-update" title="检查更新" aria-label="检查更新" style="display:none">↻<span class="dot"></span></button>' +
    '<select id="lang-select" class="lang-select" title="界面语言">' + LOCALES.map((l) => '<option value="' + l + '"' + (state.lang === l ? " selected" : "") + ">" + l + "</option>").join("") + "</select>" +
    '<button class="icon-btn" id="btn-theme" title="切换主题" aria-label="切换明暗主题">' + (state.theme === "dark" ? "☀" : "☾") + "</button>" +
    "</div></header>" +
    '<main class="content" id="content" role="main" tabindex="-1"></main></div></div>';
  const langSel = $("#lang-select");
  if (langSel) {
    langSel.onchange = async () => {
      state.lang = langSel.value;
      localStorage.setItem("ruoyi_lang", state.lang);
      await loadMessages(state.lang);
      renderShell();
      navigate(state.page || "dashboard");
    };
  }
  $("#btn-collapse").onclick = () => {
    state.sidebarCollapsed = !state.sidebarCollapsed;
    localStorage.setItem("ruoyi_sidebar", state.sidebarCollapsed ? "1" : "0");
    $("#btn-collapse").setAttribute("aria-expanded", String(!state.sidebarCollapsed));
    renderShell();
    navigate(state.page || "dashboard");
    $("#btn-collapse").focus();
  };
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && window.innerWidth <= 960 && !state.sidebarCollapsed) {
      state.sidebarCollapsed = true;
      localStorage.setItem("ruoyi_sidebar", "1");
      renderShell();
      navigate(state.page || "dashboard");
      const trigger = $("#btn-collapse");
      if (trigger) trigger.focus();
    }
  });
  $("#btn-theme").onclick = () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    localStorage.setItem("ruoyi_theme", state.theme);
    applyTheme();
    renderShell();
    navigate(state.page || "dashboard");
  };
  const searchInput = $("#global-search");
  if (searchInput) {
    searchInput.onfocus = () => openSearchModal();
    searchInput.onkeydown = (ev) => {
      if (ev.key === "Enter") openSearchModal(searchInput.value.trim());
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        searchInput.focus();
      }
    };
  }
  const userBtn = $("#btn-user");
  const userMenu = $("#user-menu");
  if (userBtn && userMenu) {
    userBtn.onclick = (ev) => {
      ev.stopPropagation();
      userMenu.style.display = userMenu.style.display === "none" ? "block" : "none";
      userBtn.setAttribute("aria-expanded", userMenu.style.display === "block" ? "true" : "false");
    };
    document.addEventListener("click", () => {
      if (userMenu) userMenu.style.display = "none";
      if (userBtn) userBtn.setAttribute("aria-expanded", "false");
    });
    userMenu.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const act = btn.dataset.act;
      userMenu.style.display = "none";
      if (act === "logout") {
        try {
          await api("/logout", { method: "POST" });
        } catch {}
        clearSession();
        showLogin("已退出登录");
      } else if (act === "profile") openProfileModal();
      else if (act === "pwd") openChangePasswordModal();
      else if (act === "mfa") openMfaModal();
      else if (act === "revoke") openRevokeModal();
    };
  }
  // 侧边栏计数与更新徽标
  api("/business/sidebar-status")
    .then((r) => {
      const d = r.data || {};
      const map = { tasks: d.tasksRunning ? String(d.tasksRunning) : "", findings: d.findingsHigh ? String(d.findingsHigh) : "", approvals: d.approvalsPending ? String(d.approvalsPending) : "", workbench: d.engineRunning ? String(d.engineRunning) : "", chat: d.conversationsTotal ? "" : "" };
      Object.keys(map).forEach((k) => {
        const el = document.querySelector('[data-badge="' + k + '"]');
        if (el) el.textContent = map[k] || "";
      });
    })
    .catch(() => {});
  api("/business/update/check")
    .then((r) => {
      if (r.data && r.data.updateAvailable) {
        const b = $("#btn-update");
        if (b) {
          b.style.display = "inline-flex";
          b.onclick = () => {
            location.hash = "#/ops";
          };
        }
      }
    })
    .catch(() => {});
}

function openSearchModal(initial = "") {
  openModal(
    "全局搜索",
    '<div class="search-modal"><input id="gs-input" placeholder="输入关键词：任务 / 问题 / 资源 / 会话 / 报告" value="' + esc(initial) + '" autofocus/><div id="gs-results" class="search-results"></div></div>',
    true,
  );
  const run = async (q) => {
    if (!q || !q.trim()) {
      $("#gs-results").innerHTML = '<div class="empty">输入关键词开始搜索</div>';
      return;
    }
    $("#gs-results").innerHTML = '<div class="loading">搜索中…</div>';
    try {
      const r = await api("/business/search?q=" + encodeURIComponent(q.trim()) + "&limit=6");
      const d = r.data || {};
      const sec = (title, rows, render) => (rows && rows.length ? '<div class="search-sec"><div class="search-sec-title">' + title + "（" + rows.length + '）</div>' + rows.map(render).join("") + "</div>" : "");
      const html =
        sec("任务", d.tasks, (x) => '<div class="search-item" data-go="workbench?task=' + x.id + '"><b>' + esc(x.title) + "</b><span>" + esc(x.subtitle || "") + " · " + esc(x.extra || "") + "</span></div>") +
        sec("问题", d.findings, (x) => '<div class="search-item" data-go="findings?finding=' + x.id + '"><b>' + sevBadge(x.subtitle || "info") + " " + esc(x.title) + "</b><span>任务 #" + esc(x.extra) + "</span></div>") +
        sec("资产", d.assets, (x) => '<div class="search-item" data-go="assets?q=asset_id%3D' + x.id + '"><b class="mono">' + esc(x.title) + "</b><span>" + esc(x.subtitle || "") + " · 任务 #" + esc(x.extra) + "</span></div>") +
        sec("会话", d.conversations, (x) => '<div class="search-item" data-go="chat?conv=' + x.id + '"><b>' + esc(x.title) + "</b><span>" + esc(x.extra || "") + "</span></div>") +
        sec("报告", d.reports, (x) => '<div class="search-item" data-go="reports"><b>' + esc(x.title) + "</b><span>" + esc(x.subtitle || "") + "</span></div>");
      $("#gs-results").innerHTML = html || '<div class="empty">未找到匹配结果</div>';
      $("#gs-results").onclick = (ev) => {
        const item = ev.target.closest(".search-item");
        if (!item) return;
        closeModal();
        location.hash = "#/" + item.dataset.go;
      };
    } catch (e) {
      $("#gs-results").innerHTML = '<div class="empty">' + esc(e.message) + "</div>";
    }
  };
  const inp = $("#gs-input");
  if (inp) {
    inp.oninput = () => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(() => run(inp.value), 220);
    };
    inp.onkeydown = (ev) => {
      if (ev.key === "Enter") run(inp.value);
    };
    if (initial) run(initial);
    inp.focus();
  }
}

function openProfileModal() {
  const u = state.user || {};
  openModal(
    "个人资料",
    '<div class="kv"><div><span>用户名</span><b>' + esc(u.userName) + "</b></div><div><span>昵称</span><b>" + esc(u.nickName || "") + "</b></div><div><span>角色</span><b>" + esc((state.roles || []).join(", ")) + "</b></div><div><span>权限数</span><b>" + (state.perms || []).length + "</b></div></div>",
  );
}

function openChangePasswordModal() {
  openModal(
    "修改密码",
    '<div class="form-stack"><input id="cp-old" type="password" placeholder="当前密码"/><input id="cp-new" type="password" placeholder="新密码（8-64 位，需含字母与数字）"/><input id="cp-new2" type="password" placeholder="确认新密码"/><button class="btn btn-primary" id="cp-save">保存新密码</button></div>',
  );
  $("#cp-save").onclick = async () => {
    const oldPassword = $("#cp-old").value;
    const newPassword = $("#cp-new").value;
    if (newPassword !== $("#cp-new2").value) return toast("两次输入的新密码不一致", "err");
    try {
      const r = await api("/system/user/profile/updatePwd", { method: "PUT", body: { oldPassword, newPassword } });
      toast(r.msg || "密码已修改");
      closeModal();
    } catch (e) {
      toast(e.message, "err");
    }
  };
}

async function openMfaModal() {
  let st = { enabled: false, configured: false };
  try {
    const r = await api("/business/mfa/status");
    st = r.data || st;
  } catch {}
  let rec = { remaining: 0 };
  try {
    const rr = await api("/business/mfa/recovery-codes");
    rec = rr.data || rec;
  } catch {}
  openModal(
    "MFA 与恢复码",
    '<div class="meta-row">' + badge(st.enabled ? "MFA 已启用" : st.configured ? "已配置未启用" : "未配置", st.enabled ? "st-completed" : "tier") + badge("恢复码剩余 " + (rec.remaining || 0), "tier") + "</div>" +
      '<div id="mfa-box" class="form-stack" style="margin-top:10px">' +
      (st.enabled
        ? '<input id="mfa-off-code" placeholder="6 位验证码（关闭 MFA 需要）"/><button class="btn" id="mfa-off">关闭 MFA</button>'
        : '<button class="btn btn-primary" id="mfa-setup">生成 TOTP 密钥</button><div id="mfa-setup-out"></div><input id="mfa-on-code" placeholder="验证器 6 位验证码"/><button class="btn btn-primary" id="mfa-on">启用 MFA</button>') +
      '<hr/><button class="btn" id="mfa-regen">重新生成恢复码（8 个，仅展示一次）</button><div id="mfa-regen-out"></div></div>',
  );
  const setupBtn = $("#mfa-setup");
  if (setupBtn) setupBtn.onclick = async () => {
    try {
      const r = await api("/business/mfa/setup", { method: "POST", body: {} });
      $("#mfa-setup-out").innerHTML = '<pre class="code">密钥：' + esc(r.data.secret) + "\nURI：" + esc(r.data.otpauthUrl) + "</pre>";
      toast("请用验证器录入密钥");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  const onBtn = $("#mfa-on");
  if (onBtn) onBtn.onclick = async () => {
    try {
      const r = await api("/business/mfa/enable", { method: "POST", body: { code: $("#mfa-on-code").value.trim() } });
      toast(r.msg);
      openMfaModal();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  const offBtn = $("#mfa-off");
  if (offBtn) offBtn.onclick = async () => {
    try {
      const r = await api("/business/mfa/disable", { method: "POST", body: { code: $("#mfa-off-code").value.trim() } });
      toast(r.msg);
      openMfaModal();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#mfa-regen").onclick = async () => {
    try {
      const r = await api("/business/mfa/recovery-codes/regenerate", { method: "POST", body: {} });
      $("#mfa-regen-out").innerHTML = '<pre class="code">' + esc((r.data.codes || []).join("\n")) + "</pre><p class=\"hint\">请立即保存；每个恢复码只能使用一次</p>";
    } catch (e) {
      toast(e.message, "err");
    }
  };
}

function openRevokeModal() {
  openModal(
    "吊销登录会话",
    '<p class="hint">吊销后需要重新登录。当前会话吊销会立即退出。</p><div class="meta-row"><button class="btn" id="rv-cur">吊销当前会话</button><button class="btn btn-danger" id="rv-all">吊销全部会话</button></div>',
  );
  $("#rv-cur").onclick = async () => {
    try {
      await api("/business/session/revoke-current", { method: "POST", body: {} });
      clearSession();
      closeModal();
      showLogin("当前会话已吊销，请重新登录");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#rv-all").onclick = async () => {
    try {
      const r = await api("/business/session/revoke-all", { method: "POST", body: {} });
      toast(r.msg);
      clearSession();
      closeModal();
      showLogin("全部会话已吊销，请重新登录");
    } catch (e) {
      toast(e.message, "err");
    }
  };
}

window.addEventListener("hashchange", () => {
  if (state.user) {
    const raw = (location.hash || "#/dashboard").replace(/^#\//, "") || "dashboard";
    navigate(raw);
  }
});
window.addEventListener("beforeunload", (ev) => {
  const mask = $("#modal-mask");
  if (mask && typeof mask.__dirty === "function" && mask.__dirty()) {
    ev.preventDefault();
    ev.returnValue = "";
  }
});
window.addEventListener("keydown", (ev) => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
    ev.preventDefault();
    const inp = $("#global-search");
    if (inp) inp.focus();
    else if (state.user) openSearchModal();
  }
});

function parseHash(raw) {
  const [pathPart, queryPart] = raw.split("?");
  const params = {};
  if (queryPart) {
    queryPart.split("&").forEach((kv) => {
      const [k, v] = kv.split("=");
      if (k) params[decodeURIComponent(k)] = decodeURIComponent(v || "");
    });
  }
  return { page: pathPart.replace(/^#\//, "") || "dashboard", params };
}

async function navigate(raw) {
  if (state.pageTimer) {
    clearInterval(state.pageTimer);
    state.pageTimer = null;
  }
  if (state.chatAbort) {
    try {
      state.chatAbort.abort();
    } catch {}
    state.chatAbort = null;
  }
  if (state.sseAbort) {
    try {
      state.sseAbort.abort();
    } catch {}
    state.sseAbort = null;
  }
  const { page, params } = parseHash(raw || "");
  if (page === "workbench" && params.task) state.workbenchTask = Number(params.task);
  if (page === "chat" && params.task) state.chatTask = Number(params.task);
  if (page === "chat" && params.conv) state.chatConv = Number(params.conv);
  if (page === "findings" && params.finding) state.findingDetail = Number(params.finding);
  if (page === "assets" && params.q) state.assetDsl = params.q;
  const content = $("#content");
  if (!content) return;
  const known = new Set([...NAV.flatMap((g) => g.items.map((it) => it.key)), "workbench", "chat", "commands", "logs", "notfound"]);
  if (!known.has(page)) {
    state.page = "notfound";
    if (views.notfound) await views.notfound(content, { path: "#/" + page });
    return;
  }
  state.page = page;
  $$(".nav-item").forEach((a) => {
    const active = a.dataset.key === page;
    a.classList.toggle("active", active);
    if (active) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  const item = NAV.flatMap((g) => g.items).find((it) => it.key === page);
  const crumb = $("#crumb");
  if (crumb) crumb.textContent = item ? t("nav." + page, item.title) : page;
  content.innerHTML = '<div class="loading">加载中…</div>';
  const view = views[page] || views.dashboard;
  try {
    await view(content, params);
  } catch (e) {
    if (state.token) content.innerHTML = '<div class="card error-card"><div class="card-body"><b>加载失败：</b>' + esc(e.message) + "</div></div>";
  }
}

// ---------------- 视图 ----------------
const views = {};

views.notfound = async (el, params = {}) => {
  const path = params.path || "";
  const hint = path
    ? "地址 " + path + " 没有对应页面，请检查链接或使用下方按钮返回。"
    : t("error.notfound.hint", "地址没有对应页面，请检查链接或使用下方按钮返回。");
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>' + esc(t("error.notfound.title", "页面不存在")) + '</b></div><div class="card-body">' +
    '<p class="hint">' + esc(hint) + '</p>' +
    '<div class="ops"><button class="btn btn-primary" id="nf-home">' + esc(t("error.notfound.home", "返回首页")) + '</button><button class="btn" id="nf-retry">' + esc(t("common.retry", "重试")) + '</button></div></div></div>';
  $("#nf-home").onclick = () => (location.hash = "#/dashboard");
  $("#nf-retry").onclick = () => navigate(state.page || "dashboard");
};

views.dashboard = async (el) => {
  const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");
  const fmtTok = (n) => {
    const x = Number(n || 0);
    if (x >= 1e9) return (x / 1e9).toFixed(1) + "B";
    if (x >= 1e6) return (x / 1e6).toFixed(1) + "M";
    if (x >= 1e3) return (x / 1e3).toFixed(1) + "k";
    return String(Math.round(x));
  };
  const fetchData = async () => {
    const r = await api("/business/dashboard/summary?days=" + (state.dashDays || 30));
    return r.data || {};
  };
  let data = await fetchData();

  const render = () => {
    const ov = data.overview || {};
    const tk = data.token || {};
    const f = ov.findings || {};
    const acts = data.activity || [];
    const finds = data.findings || [];
    const bus = ov.babelteleBus || ov.babeltele || {};
    const h = ov.harness || {};
    const tab = state.dashTokenTab || "all";
    const models = tk.models || [];
    const tabModels = models.filter((m) =>
      tab === "all" || tab === "activity"
        ? true
        : tab === "free"
          ? !m.paid
          : !!m.paid,
    );
    const selModel = state.dashModel || "";
    const chosen = selModel ? tabModels.filter((m) => m.model === selModel) : tabModels;
    const sum = (arr, k) => arr.reduce((a, m) => a + Number(m[k] || 0), 0);
    const input = sum(chosen, "input");
    const output = sum(chosen, "output");
    const total = input + output;
    const cacheRead = selModel ? sum(chosen, "cacheRead") : Number(tk.cacheRead || 0);
    const cacheRate = input > 0 ? Math.round((cacheRead / input) * 100) : 0;

    // 按日/模型聚合柱状图（后端已给出 dailyModels，前端按当前筛选合并）
    let dm = tk.dailyModels || [];
    if (selModel) dm = dm.filter((x) => x.model === selModel);
    else if (tab !== "all" && tab !== "activity") {
      const allowed = new Set(tabModels.map((m) => m.model));
      dm = dm.filter((x) => allowed.has(x.model));
    }
    const dayMap = {};
    dm.forEach((x) => {
      const d = x.day || "";
      dayMap[d] = (dayMap[d] || 0) + Number(x.total || 0);
    });
    const daily = Object.keys(dayMap)
      .sort()
      .map((day) => ({ day, total: dayMap[day] }))
      .slice(-Number(state.dashDays || 30));
    const maxDaily = Math.max(1, ...daily.map((d) => d.total));
    const bars = daily.length
      ? daily
          .map((d) => {
            const pct = Math.max(2, Math.round((d.total / maxDaily) * 100));
            return (
              '<div class="dash-bar-wrap" title="' + esc(d.day) + "：" + fmtTok(d.total) + '">' +
              '<div class="dash-bar" style="height:' + pct + '%"></div>' +
              "<span>" + esc(d.day.slice(5)) + "</span></div>"
            );
          })
          .join("")
      : '<div class="empty">所选时间范围内暂无 Token 记录</div>';

    const tabBtn = (label, key) =>
      '<button class="btn btn-sm' + (tab === key ? " btn-primary" : "") + '" data-dash-tab="' + key + '">' + label + "</button>";
    const dayBtn = (n) =>
      '<button class="btn btn-sm' + ((state.dashDays || 30) === n ? " btn-primary" : "") + '" data-dash-days="' + n + '">' + n + " 天</button>";
    const modelChips =
      '<button class="dash-chip' + (!selModel ? " active" : "") + '" data-dash-model="">全部</button>' +
      models
        .slice(0, 18)
        .map((m) => {
          const name = m.model || "未指定模型";
          return (
            '<button class="dash-chip' + (selModel === name ? " active" : "") + '" data-dash-model="' + esc(name) + '">' +
            esc(name.length > 16 ? name.slice(0, 15) + "…" : name) +
            "</button>"
          );
        })
        .join("");
    const barRow = (label, value, cls) => {
      const pct = total > 0 ? ((value / total) * 100).toFixed(1) : "0.0";
      return (
        '<div class="dash-metric"><div class="dash-metric-head"><span>' + label + "</span><b>" + fmtTok(value) + " <small>(" + pct + "%)</small></b></div>" +
        '<div class="dash-track"><div class="dash-fill ' + cls + '" style="width:' + pct + '%"></div></div></div>'
      );
    };

    el.innerHTML =
      '<div class="card dash-hero"><div class="dash-hero-head"><div><h2>总览</h2><div class="sub">系统全局状态 · 实时刷新</div></div>' +
      '<span class="badge st-running">● 实时</span></div>' +
      '<div class="dash-stat-grid">' +
      '<div class="stat link-card" data-go="tasks"><div class="stat-label">活跃任务</div><div class="stat-num">' + (ov.tasks?.running ?? 0) + " / " + (ov.tasks?.total ?? 0) + '</div><div class="stat-sub">探索中 · 已完成 ' + (ov.tasks?.completed ?? 0) + " · 排队 " + (ov.tasks?.queued ?? 0) + "</div></div>" +
      '<div class="stat link-card" data-go="findings"><div class="stat-label">确认发现</div><div class="stat-num">' + fmtNum(f.total ?? 0) + '</div><div class="stat-sub">严重 ' + (f.critical ?? 0) + " · 高危 " + (f.high ?? 0) + " · 中危 " + (f.medium ?? 0) + " · 低危 " + (f.low ?? 0) + "</div></div>" +
      '<div class="stat link-card" data-go="assets"><div class="stat-label">资产与节点</div><div class="stat-num">' + fmtNum(ov.assets?.active ?? 0) + '</div><div class="stat-sub">隔离 ' + (ov.assets?.quarantined ?? 0) + " · 报告 " + (ov.reports ?? 0) + " · Agent " + (ov.agents ?? 0) + "</div></div>" +
      '<div class="stat"><div class="stat-label">活跃交互</div><div class="stat-num">' + fmtNum(ov.trafficSessions ?? 0) + '</div><div class="stat-sub">流量 ' + fmtNum(ov.trafficCount ?? 0) + " 条 · 在线 " + (ov.onlineUsers ?? 0) + "</div></div>" +
      '<div class="stat"><div class="stat-label">Token 月用量</div><div class="stat-num">' + fmtTok(Number((ov.tokens?.totalTokens ?? 0)) + Number((ov.tokens?.promptTokens ?? 0))) + '</div><div class="stat-sub">调用 ' + fmtNum(ov.tokens?.calls ?? 0) + " 次 · 节省 " + fmtTok(ov.tokens?.savedTokens ?? 0) + "</div></div>" +
      "</div></div>" +
      '<div class="card"><div class="card-head"><b>LLM Token 消耗</b><div class="toolbar">' +
      tabBtn("全部", "all") + tabBtn("免费", "free") + tabBtn("收费", "paid") + tabBtn("对话活动", "activity") +
      '<span class="dash-sep"></span>' + [7, 30, 90, 180, 365].map(dayBtn).join("") +
      "</div></div><div class=\"card-body\">" +
      '<div class="dash-chips">' + modelChips + "</div>" +
      '<div class="dash-token-sum"><div><span class="dash-big">' + fmtTok(total) + '</span><div class="sub">' + fmtNum(tk.taskCount ?? 0) + " 个任务 · " + fmtNum(tk.calls ?? 0) + " 次调用</div></div>" +
      '<div class="dash-legend"><span><i class="dot dot-primary"></i>输入</span><span><i class="dot dot-warn"></i>输出</span><span><i class="dot dot-muted"></i>缓存命中</span></div></div>' +
      '<div class="dash-metrics">' + barRow("输入（命中）", input, "bar-input") + barRow("缓存命中", cacheRead, "bar-cache") + barRow("输出", output, "bar-output") + "</div>" +
      '<div class="dash-cache">缓存命中率 <b>' + cacheRate + "%</b> · Harness 节省 <b>" + fmtTok(h.savedTokens ?? 0) + "</b> · BabelTele 压缩率 <b>" + (((bus.tokenSavingRatio ?? 0) * 100).toFixed(1)) + "%</b></div>" +
      '<div class="dash-chart">' + bars + "</div>" +
      "</div></div>" +
      '<div class="split"><div class="card"><div class="card-head"><b>活动流</b><span class="sub">最近 ' + acts.length + ' 条</span></div><div class="card-body">' +
      (acts.length
        ? acts
            .slice(0, 20)
            .map(
              (a) =>
                '<div class="activity-item"><span class="mono">' + esc(fmtTime(a.createTime)) + "</span> " +
                badge(a.kind, "tier") + " <b>" + esc(a.actor || "") + "</b> " + esc(a.message || "") + "</div>",
            )
            .join("")
        : '<div class="empty">暂无活动</div>') +
      "</div></div>" +
      '<div class="card"><div class="card-head"><b>最近发现</b></div><div class="card-body">' +
      (finds.length
        ? finds
            .map(
              (x) =>
                '<div class="activity-item"><span class="mono">#' + x.findingId + "</span> " + sevBadge(x.severity) + " <b>" + esc(x.title || "") + "</b> <span class=\"sub\">" + esc(fmtTime(x.createTime)) + "</span></div>",
            )
            .join("")
        : '<div class="empty">暂无发现</div>') +
      "</div></div></div>";

    el.querySelectorAll("[data-go]").forEach((card) => {
      const go = () => (location.hash = "#/" + card.dataset.go);
      card.onclick = go;
      card.onkeydown = (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); go(); } };
    });
  };
  render();

  el.onclick = async (ev) => {
    const tabBtn = ev.target.closest("[data-dash-tab]");
    if (tabBtn) { state.dashTokenTab = tabBtn.dataset.dashTab; render(); return; }
    const dayBtn = ev.target.closest("[data-dash-days]");
    if (dayBtn) {
      state.dashDays = Number(dayBtn.dataset.dashDays);
      try { data = await fetchData(); } catch {}
      render();
      return;
    }
    const chip = ev.target.closest("[data-dash-model]");
    if (chip) { state.dashModel = chip.dataset.dashModel; render(); }
  };

  if (state.pageTimer) { clearInterval(state.pageTimer); state.pageTimer = null; }
  state.pageTimer = setInterval(async () => {
    if (state.page !== "dashboard") return;
    const active = document.activeElement;
    if (active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName)) return;
    try { data = await fetchData(); render(); } catch {}
  }, 5000);
};

// ---------------- 通用工作台辅助 ----------------
async function openWorkbench(taskId) {
  state.workbenchTask = Number(taskId);
  location.hash = "#/workbench?task=" + encodeURIComponent(taskId);
  if (state.page === "workbench") await navigate("workbench?task=" + encodeURIComponent(taskId));
}

function progressBar(pct) {
  const p = Math.max(0, Math.min(100, Number(pct) || 0));
  return '<div class="progress"><div class="progress-bar" style="width:' + p + '%"></div></div>';
}

let openTaskQuickCreate; // 由 task-wizard.js 注入（模板引导三步向导，对齐原版）

async function openTaskBatchCreate() {
  openModal(
    "批量创建任务",
    '<div class="form-stack">' +
      '<textarea id="bt-targets" rows="5" placeholder="每行一个授权目标 URL/域名"></textarea>' +
      '<textarea id="bt-goal" rows="2" placeholder="任务目标（所有任务共用）">对授权目标完成资产梳理与安全测试并输出中文报告</textarea>' +
      '<div class="form-row"><select id="bt-mode"><option value="llm">llm</option></select><input id="bt-category" placeholder="分类"/></div>' +
      '<button class="btn btn-primary" id="bt-save">批量创建（最多 50 个）</button></div>',
  );
  $("#bt-save").onclick = async () => {
    const targets = $("#bt-targets").value.split(/\n+/).map((x) => x.trim()).filter(Boolean);
    if (!targets.length) return toast("请填写至少一个目标", "err");
    try {
      const r = await api("/business/task/batch", { method: "POST", body: { targets, goal: $("#bt-goal").value.trim(), mode: $("#bt-mode").value, category: $("#bt-category").value.trim() } });
      toast("已批量创建 " + (r.data.taskIds || []).length + " 个任务");
      closeModal();
      navigate("tasks");
    } catch (e) {
      toast(e.message, "err");
    }
  };
}

// ---------------- 任务管理（列表 + 批量控制 + 工作台入口） ----------------
views.tasks = async (el, params = {}) => {
  const [res, arch, catRes] = await Promise.all([api("/business/task/list?pageSize=200"), api("/business/task/archives").catch(() => ({ data: [] })), api("/business/task/categories").catch(() => ({ data: [] }))]);
  const cats = Array.isArray(catRes.data) ? catRes.data : [];
  const activeRows = res.rows || [];
  const archRows = (arch.data || []).map((t) => ({ ...t, archived: 1, status: t.status || "archived" }));
  state.taskTab = params.tab || state.taskTab || "all";
  state.taskKeyword = params.q || state.taskKeyword || "";
  const render = () => {
    const tab = state.taskTab;
    const kw = (state.taskKeyword || "").toLowerCase();
    let rows = tab === "archived" ? archRows : activeRows;
    if (tab === "running") rows = rows.filter((t) => t.status === "running" || t.status === "paused");
    if (tab === "completed") rows = rows.filter((t) => t.status === "completed");
    if (tab === "unfinished") rows = rows.filter((t) => ["timeout", "failed", "stopped", "pending", "paused"].includes(t.status));
    if (state.taskCategory) rows = rows.filter((t) => (t.category || "") === state.taskCategory);
    if (kw) rows = rows.filter((t) => [t.taskId, t.taskName, t.target, t.goal, t.category].join(" ").toLowerCase().includes(kw));
    const sortKey = state.taskSort || "updateTime";
    rows = [...rows].sort((a, b) => {
      if (sortKey === "name") return String(a.taskName || "").localeCompare(String(b.taskName || ""));
      if (sortKey === "status") return String(a.status || "").localeCompare(String(b.status || ""));
      if (sortKey === "id") return (a.taskId || 0) - (b.taskId || 0);
      return String(b.updateTime || b.createTime || "").localeCompare(String(a.updateTime || a.createTime || ""));
    });
    const pageSize = state.taskPageSize || 20;
    const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
    state.taskPage = Math.min(Math.max(1, state.taskPage || 1), totalPages);
    const pagedRows = rows.slice((state.taskPage - 1) * pageSize, state.taskPage * pageSize);
    const tabs = [
      ["all", "全部", activeRows.length],
      ["running", "运行中/暂停", activeRows.filter((t) => t.status === "running" || t.status === "paused").length],
      ["completed", "已完成", activeRows.filter((t) => t.status === "completed").length],
      ["unfinished", "未完成", activeRows.filter((t) => ["timeout", "failed", "stopped", "pending", "paused"].includes(t.status)).length],
      ["archived", "已归档", archRows.length],
    ];
    el.innerHTML =
      '<div class="card"><div class="card-head"><div class="tabs">' +
      tabs.map(([k, label, n]) => '<button class="tab' + (tab === k ? " active" : "") + '" data-ttab="' + k + '">' + label + ' <span class="tab-count">' + n + "</span></button>").join("") +
      '</div><div class="toolbar"><input id="t-search" class="search-input" placeholder="搜索任务名称 / 目标 / 分类" value="' + esc(state.taskKeyword) + '"/>' +
      '<select id="t-sort" class="btn btn-sm" aria-label="排序方式"><option value="updateTime"' + (state.taskSort === "updateTime" ? " selected" : "") + '>按更新时间</option><option value="name"' + (state.taskSort === "name" ? " selected" : "") + '>按名称</option><option value="status"' + (state.taskSort === "status" ? " selected" : "") + '>按状态</option><option value="id"' + (state.taskSort === "id" ? " selected" : "") + '>按编号</option></select>' +
      '<select id="t-cat" class="btn btn-sm" aria-label="分类筛选"><option value="">全部分类</option>' + cats.map((c) => '<option value="' + esc(c.name) + '"' + (state.taskCategory === c.name ? " selected" : "") + '>' + esc(c.name) + " (" + (c.count ?? 0) + ")</option>").join("") + '</select>' +
      '<button class="btn btn-sm" id="t-cat-mgr">分类管理</button>' +
      '<select id="t-page-size" class="btn btn-sm" aria-label="每页条数">' + [10, 20, 50, 100].map((n) => '<option value="' + n + '"' + (pageSize === n ? " selected" : "") + '>' + n + ' 条/页</option>').join("") + '</select>' +
      '<button class="btn btn-sm" id="t-page-prev" aria-label="上一页">上一页</button><span class="hint" id="t-page-info">第 ' + state.taskPage + ' / ' + totalPages + ' 页（共 ' + rows.length + ' 条）</span><button class="btn btn-sm" id="t-page-next" aria-label="下一页">下一页</button>' +
      '<button class="btn btn-primary btn-sm" id="t-add">＋ 新建任务</button><button class="btn btn-sm" id="t-batch-add">批量创建</button><button class="btn btn-sm" id="t-refresh">刷新</button></div></div>' +
      '<div class="card-body"><div class="batch-bar"><label><input type="checkbox" id="t-check-all"/> 全选</label>' +
      '<span class="hint" id="t-selected-count">已选 0 项</span>' +
      '<button class="btn btn-sm" data-batch="start">启动</button><button class="btn btn-sm" data-batch="pause">暂停</button><button class="btn btn-sm" data-batch="resume">恢复</button><button class="btn btn-sm" data-batch="stop">停止</button>' +
      '<button class="btn btn-sm" data-batch="archive">归档</button><button class="btn btn-sm" data-batch="restore">恢复归档</button><button class="btn btn-sm btn-danger" data-batch="delete">删除</button></div>' +
      dataTable(["", "ID", "任务", "目标", "状态", "模式", "漏洞 / 资产", "进度", "Token（用/省）", "更新时间", "操作"], pagedRows, (t) =>
        '<tr><td><input type="checkbox" class="t-check" value="' + t.taskId + '"/></td>' +
        "<td>#" + t.taskId + "</td>" +
        '<td><b class="link" data-wb="' + t.taskId + '">' + esc(t.taskName) + '</b><div class="sub">' + esc(t.goal || "").slice(0, 72) + '</div><div class="sub">' + (t.category ? badge(t.category, "tier") : "") + (t.pinned ? badge("置顶", "tier") : "") + ((t.sourceTaskIds && t.sourceTaskIds.length) ? badge("关联 " + t.sourceTaskIds.map((x) => "#" + x).join(","), "tier") : "") + "</div></td>" +
        '<td class="mono">' + esc(t.target) + "</td>" +
        "<td>" + statusBadge(t.status) + (["failed", "timeout", "stopped"].includes(t.status) && t.stopReason ? '<div class="sub" title="' + esc(t.stopReason) + '">' + esc(t.stopReason).slice(0, 60) + "</div>" : "") + "</td>" +
        "<td>" + esc(t.mode) + "</td>" +
        "<td>" + (t.findingCount ?? 0) + " / " + (t.assetCount ?? 0) + "</td>" +
        "<td>" + progressBar(t.progress) + '<span class="sub">' + (t.progress ?? 0) + "%</span></td>" +
        '<td class="mono">' + (t.tokensUsed ?? 0) + " / " + (t.savedTokens ?? 0) + "</td>" +
        '<td class="mono">' + esc(fmtTime(t.updateTime || t.createTime)) + "</td>" +
        '<td class="ops"><button class="btn btn-sm btn-primary" data-wb="' + t.taskId + '">工作台</button>' +
        (t.status === "running" ? '<button class="btn btn-sm" data-act="pause" data-id="' + t.taskId + '">暂停</button>' : '<button class="btn btn-sm" data-act="start" data-id="' + t.taskId + '">启动</button>') +
        '<button class="btn btn-sm" data-act="restart" data-id="' + t.taskId + '">重启</button>' +
        '<button class="btn btn-sm" data-tprio="' + t.taskId + '">优先级</button>' +
        '<button class="btn btn-sm btn-danger" data-act="delete" data-id="' + t.taskId + '">删除</button></td></tr>',
        "暂无任务，点击右上角「新建任务」开始",
      ) +
      "</div></div>";
    el.querySelectorAll("[data-ttab]").forEach((b) => (b.onclick = () => {
      state.taskTab = b.dataset.ttab;
      render();
    }));
    const search = $("#t-search");
    if (search) {
      search.oninput = () => {
        state.taskKeyword = search.value;
        const pos = search.selectionStart;
        render();
        const s2 = $("#t-search");
        if (s2) {
          s2.focus();
          try { s2.setSelectionRange(pos, pos); } catch {}
        }
      };
    }
    const catSel = $("#t-cat");
    if (catSel) catSel.onchange = () => { state.taskCategory = catSel.value; state.taskPage = 1; render(); };
    const catMgr = $("#t-cat-mgr");
    if (catMgr) catMgr.onclick = () => {
      openModal(
        "任务分类管理",
        '<div class="form-grid" style="margin-bottom:8px"><input id="tc-name" placeholder="分类名称"/><input id="tc-sort" placeholder="排序" value="0" style="width:80px"/><input id="tc-remark" placeholder="备注"/><button class="btn btn-primary btn-sm" id="tc-add">新增分类</button></div>' +
          dataTable(["ID", "名称", "排序", "备注", "任务数", "操作"], cats, (c) =>
            "<tr><td>" + (c.categoryId || "-") + "</td><td><b>" + esc(c.name) + "</b></td><td>" + c.sort + "</td><td>" + esc(c.remark || "") + "</td><td>" + c.count + '</td><td class="ops">' + (c.categoryId ? '<button class="btn btn-sm" data-tcedit="' + c.categoryId + '" data-n="' + esc(c.name) + '" data-s="' + c.sort + '" data-r="' + esc(c.remark || "") + '">编辑</button><button class="btn btn-sm btn-danger" data-tcdel="' + c.categoryId + '">删除</button>' : "") + "</td></tr>",
            "暂无分类",
          ) +
          '<div class="ops" style="margin-top:8px"><button class="btn btn-sm" id="tc-close">关闭</button></div>',
        true,
      );
      $("#tc-close").onclick = () => closeModal();
      $("#tc-add").onclick = async () => {
        try {
          const name = $("#tc-name").value.trim();
          if (!name) return toast("请填写分类名称", "err");
          await api("/business/task/category", { method: "POST", body: { name, sort: Number($("#tc-sort").value) || 0, remark: $("#tc-remark").value.trim() } });
          toast("分类已新增");
          closeModal();
          navigate("tasks");
        } catch (e) { toast(e.message, "err"); }
      };
      const root = $("#modal-root");
      if (root) {
        root.querySelectorAll("[data-tcedit]").forEach((b) => (b.onclick = async () => {
          const name = prompt("分类名称", b.dataset.n || "");
          if (name === null) return;
          const sort = prompt("排序", b.dataset.s || "0");
          if (sort === null) return;
          const remark = prompt("备注", b.dataset.r || "");
          if (remark === null) return;
          try {
            await api("/business/task/category", { method: "PUT", body: { categoryId: Number(b.dataset.tcedit), name: name.trim(), sort: Number(sort) || 0, remark: remark.trim() } });
            toast("分类已更新");
            closeModal();
            navigate("tasks");
          } catch (e) { toast(e.message, "err"); }
        }));
        root.querySelectorAll("[data-tcdel]").forEach((b) => (b.onclick = async () => {
          if (!confirm("确认删除该分类？（不会删除已有任务）")) return;
          try {
            await api("/business/task/category/" + b.dataset.tcdel, { method: "DELETE" });
            toast("分类已删除");
            closeModal();
            navigate("tasks");
          } catch (e) { toast(e.message, "err"); }
        }));
      }
    };
    $("#t-add").onclick = openTaskQuickCreate;
    $("#t-batch-add").onclick = openTaskBatchCreate;
    $("#t-refresh").onclick = () => navigate("tasks");
    const sortSel = $("#t-sort");
    if (sortSel) sortSel.onchange = () => { state.taskSort = sortSel.value; state.taskPage = 1; render(); };
    const sizeSel = $("#t-page-size");
    if (sizeSel) sizeSel.onchange = () => { state.taskPageSize = Number(sizeSel.value) || 20; state.taskPage = 1; render(); };
    const prev = $("#t-page-prev");
    if (prev) prev.onclick = () => { if (state.taskPage > 1) { state.taskPage--; render(); } };
    const next = $("#t-page-next");
    if (next) next.onclick = () => { if (state.taskPage < totalPages) { state.taskPage++; render(); } };
    const checkAll = $("#t-check-all");
    const updateCount = () => {
      const n = el.querySelectorAll(".t-check:checked").length;
      const c = $("#t-selected-count");
      if (c) c.textContent = "已选 " + n + " 项";
    };
    if (checkAll) checkAll.onchange = () => {
      el.querySelectorAll(".t-check").forEach((cb) => (cb.checked = checkAll.checked));
      updateCount();
    };
    el.querySelectorAll(".t-check").forEach((cb) => (cb.onchange = updateCount));
    el.querySelectorAll("[data-batch]").forEach((btn) => (btn.onclick = async () => {
      const ids = Array.from(el.querySelectorAll(".t-check:checked")).map((cb) => Number(cb.value));
      if (!ids.length) return toast("请先勾选任务", "err");
      const action = btn.dataset.batch;
      if (action === "delete" && !confirm("确认删除选中的 " + ids.length + " 个任务及其关联数据？")) return;
      try {
        const r = await api("/business/task/control/batch", { method: "POST", body: { action, taskIds: ids } });
        const ok = (r.data.results || []).filter((x) => x.ok).length;
        toast("批量 " + action + "：" + ok + "/" + ids.length + " 成功");
        navigate("tasks");
      } catch (e) {
        toast(e.message, "err");
      }
    }));
    el.onclick = async (ev) => {
      const wb = ev.target.closest("[data-wb]");
      if (wb) return openWorkbench(wb.dataset.wb);
      const pbtn = ev.target.closest("button[data-tprio]");
      if (pbtn) {
        const p = prompt("任务优先级（0-100，越高越先启动）", "10");
        if (p === null) return;
        try {
          const r = await api("/business/task/" + pbtn.dataset.tprio + "/priority", { method: "PUT", body: { priority: Number(p) || 0 } });
          toast(r.msg || "优先级已更新");
        } catch (e) { toast(e.message, "err"); }
        return;
      }
      const btn = ev.target.closest("button[data-act]");
      if (!btn) return;
      const id = btn.dataset.id;
      const act = btn.dataset.act;
      try {
        if (act === "delete") {
          if (!confirm("确认删除任务 #" + id + " 及其关联数据？")) return;
          await api("/business/task/" + id, { method: "DELETE" });
          toast("删除成功");
          navigate("tasks");
        } else if (act === "restart") {
          const r = await api("/business/task/" + id + "/restart", { method: "POST", body: { autopilot: true } });
          toast(r.msg || "任务已原地重启");
          openWorkbench(id);
        } else if (act === "start") {
          await api("/business/task/" + id + "/start", { method: "POST" });
          toast("引擎已启动");
          openWorkbench(id);
        } else if (act === "pause") {
          await api("/business/task/" + id + "/engine/pause", { method: "POST" });
          toast("引擎已暂停");
          navigate("tasks");
        }
      } catch (e) {
        toast(e.message, "err");
      }
    };
  };
  render();
  // 自动刷新：列表页每 5 秒拉一次（对齐 POLL_MS），运行中任务的状态 / 进度 / Token 实时可见；
  // 正在输入搜索/下拉时不打断用户操作。
  const pollTasks = async () => {
    if (state.page !== "tasks") return;
    const active = document.activeElement;
    if (active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName)) return;
    try {
      const fresh = await api("/business/task/list?pageSize=200");
      const nextRows = fresh.rows || [];
      const sig = (rows) =>
        rows
          .map((t) => [t.taskId, t.status, t.progress, t.tokensUsed, t.savedTokens, t.updateTime, t.findingCount, t.assetCount, t.stopReason].join("|"))
          .join(";");
      if (sig(nextRows) !== sig(activeRows)) {
        activeRows.length = 0;
        activeRows.push(...nextRows);
        render();
      }
    } catch {}
  };
  if (state.pageTimer) {
    clearInterval(state.pageTimer);
    state.pageTimer = null;
  }
  state.pageTimer = setInterval(pollTasks, 5000);
};

// ---------------- 任务工作台（多 Tab） ----------------
views.workbench = async (el, params = {}) => {
  if (params.task) state.workbenchTask = Number(params.task);
  let tid = state.workbenchTask;
  if (!tid) {
    const list = await api("/business/task/list?pageSize=1");
    const first = (list.rows || [])[0];
    if (!first) {
      el.innerHTML = '<div class="card"><div class="card-body"><div class="empty">还没有任务，请先到「任务管理」创建一个。</div><button class="btn btn-primary" onclick="location.hash=\'#/tasks\'">前往任务列表</button></div></div>';
      return;
    }
    tid = first.taskId;
    state.workbenchTask = tid;
  }
  const tabs = [
    ["overview", "概览"],
    ["assets", "资产与范围"],
    ["findings", "问题"],
    ["artifacts", "证据附件"],
    ["traffic", "流量"],
    ["coverage", "覆盖图"],
    ["intercept", "拦截与审批"],
    ["reports", "报告"],
    ["chat", "对话"],
    ["settings", "设置"],
  ];
  let wb = null;
  const load = async () => {
    wb = (await api("/business/task/" + tid + "/workbench")).data;
    renderAll();
  };
  const refreshLive = async () => {
    try {
      const fresh = (await api("/business/task/" + tid + "/workbench")).data;
      wb = fresh;
      const active = document.activeElement;
      if (state.page === "workbench" && state.workbenchTab === "overview" && (!active || !["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName))) {
        const actEl = $("#wb-activity");
        if (actEl) actEl.innerHTML = activityHtml(wb);
        const headEl = $("#wb-head-live");
        if (headEl) headEl.innerHTML = headerLiveHtml(wb);
      }
    } catch {}
  };
  const activityHtml = (d) =>
    (d.activities || []).slice(0, 40).map((a) => '<div class="activity-item"><span class="mono">' + esc(fmtTime(a.createTime)) + "</span> " + badge(a.kind, "tier") + " <b>" + esc(a.actor || "") + "</b> " + esc(a.message) + "</div>").join("") || '<div class="empty">暂无活动</div>';
  const headerLiveHtml = (d) => {
    const t = d.task || {};
    const e = d.engine || {};
    const b = d.budget || {};
    return statusBadge(t.status) + badge("进度 " + (t.progress ?? 0) + "%", "tier") + badge("引擎 " + (e.running ? e.phase || "running" : "空闲"), e.running ? "st-completed" : "tier") + badge("轮次 " + (e.round ?? t.engineRounds ?? 0) + " / " + (t.maxRounds ?? 80), "tier") +
      (e.paused ? badge("已暂停", "tier") : "") +
      (t.stopReason ? badge("停止原因 " + t.stopReason, "tier") : "") +
      (b.tokenBudget > 0 ? badge("预算 " + Math.round((b.ratio || 0) * 100) + "%", (b.exceeded ? "st-failed" : "tier")) : "") +
      (d.llm && d.llm.bound ? badge("LLM " + d.llm.bound.profileName, "tier") : badge("LLM 按角色路由", "tier")) +
      ((d.sourceTasks && d.sourceTasks.length) ? badge("关联任务 " + d.sourceTasks.map((s) => "#" + s.taskId).join(","), "tier") : "");
  };
  const renderAll = () => {
    if (!wb) return;
    const t = wb.task || {};
    el.innerHTML =
      '<div class="card wb-head"><div class="wb-head-top"><div><button class="btn btn-sm" id="wb-back">← 任务列表</button> <b class="wb-title">#' + t.taskId + " " + esc(t.taskName) + '</b> <span class="sub mono">' + esc(t.target) + "</span></div>" +
      '<div class="ops"><button class="btn btn-sm btn-primary" id="wb-start">启动引擎</button><button class="btn btn-sm" id="wb-autopilot">autopilot</button><button class="btn btn-sm" id="wb-pause">暂停</button><button class="btn btn-sm" id="wb-resume">恢复</button><button class="btn btn-sm" id="wb-stop">停止</button><button class="btn btn-sm" id="wb-restart">原地重启</button>' +
      '<button class="btn btn-sm" id="wb-archive">归档</button><button class="btn btn-sm btn-danger" id="wb-delete">删除</button></div></div>' +
      '<div class="meta-row" id="wb-head-live">' + headerLiveHtml(wb) + '</div>' +
      '<div class="wb-steer"><input id="wb-steer-input" placeholder="实时纠偏 hint（注入下一轮规划/执行前）"/><button class="btn btn-sm btn-primary" id="wb-steer-btn">注入纠偏</button><button class="btn btn-sm" id="wb-bc-btn">全员广播</button><button class="btn btn-sm" id="wb-refresh">刷新</button></div>' +
      '<div class="tabs wb-tabs">' + tabs.map(([k, label]) => '<button class="tab' + (state.workbenchTab === k ? " active" : "") + '" data-wbtab="' + k + '">' + label + "</button>").join("") + "</div></div>" +
      '<div id="wb-tab" class="wb-tab"></div>';
    $("#wb-back").onclick = () => (location.hash = "#/tasks");
    const act = async (fn, okMsg) => {
      try {
        const r = await fn();
        toast((r && r.msg) || okMsg || "操作成功");
        await load();
      } catch (e) {
        toast(e.message, "err");
      }
    };
    $("#wb-start").onclick = () => act(() => api("/business/task/" + tid + "/start", { method: "POST" }), "引擎已启动");
    $("#wb-autopilot").onclick = () => act(() => api("/business/task/" + tid + "/autopilot", { method: "POST" }), "autopilot 已启动");
    $("#wb-pause").onclick = () => act(() => api("/business/task/" + tid + "/engine/pause", { method: "POST" }), "已暂停");
    $("#wb-resume").onclick = () => act(() => api("/business/task/" + tid + "/engine/resume", { method: "POST" }), "已恢复");
    $("#wb-stop").onclick = () => act(() => api("/business/task/" + tid + "/engine/stop", { method: "POST" }), "已发送停止信号");
    $("#wb-restart").onclick = () => act(() => api("/business/task/" + tid + "/restart", { method: "POST", body: { autopilot: true } }), "已原地重启");
    $("#wb-archive").onclick = () => act(() => api("/business/task/control/batch", { method: "POST", body: { action: "archive", taskIds: [tid] } }), "已归档");
    $("#wb-delete").onclick = async () => {
      if (!confirm("确认删除任务 #" + tid + " 及其关联数据？")) return;
      try {
        await api("/business/task/control/batch", { method: "POST", body: { action: "delete", taskIds: [tid] } });
        toast("已删除");
        location.hash = "#/tasks";
      } catch (e) {
        toast(e.message, "err");
      }
    };
    $("#wb-steer-btn").onclick = () => act(() => api("/business/task/" + tid + "/steer", { method: "POST", body: { content: $("#wb-steer-input").value.trim() } }), "已注入纠偏");
    $("#wb-bc-btn").onclick = () => act(() => api("/business/task/" + tid + "/broadcast", { method: "POST", body: { content: $("#wb-steer-input").value.trim() } }), "已广播");
    $("#wb-refresh").onclick = () => load();
    el.querySelectorAll("[data-wbtab]").forEach((b) => (b.onclick = () => {
      state.workbenchTab = b.dataset.wbtab;
      renderAll();
    }));
    renderTab();
  };
  const renderTab = () => {
    const box = $("#wb-tab");
    if (!box) return;
    const tab = state.workbenchTab;
    if (tab === "overview") renderWbOverview(box);
    else if (tab === "assets") renderWbAssets(box);
    else if (tab === "findings") renderWbFindings(box);
    else if (tab === "artifacts") renderWbArtifacts(box);
    else if (tab === "traffic") renderWbTraffic(box);
    else if (tab === "coverage") renderWbCoverage(box);
    else if (tab === "intercept") renderWbIntercept(box);
    else if (tab === "reports") renderWbReports(box);
    else if (tab === "chat") renderWbChat(box);
    else if (tab === "settings") renderWbSettings(box);
  };
  const reload = () => load();

  const renderWbOverview = (box) => {
    const d = wb;
    const counts = (d.engine && d.engine.intentCounts) || {};
    const goals = d.goals || [];
    const met = goals.filter((g) => g.goalMet).length;
    const cov = d.coverage || {};
    box.innerHTML =
      '<div class="stat-grid">' +
      '<div class="stat"><div class="stat-label">意图进度</div><div class="stat-num">' + (counts.done || 0) + " / " + (d.intents || []).length + '</div><div class="stat-sub">open ' + (counts.open || 0) + " · claimed " + (counts.claimed || 0) + " · blocked " + (counts.blocked || 0) + "</div></div>" +
      '<div class="stat"><div class="stat-label">验收目标</div><div class="stat-num">' + met + " / " + goals.length + '</div><div class="stat-sub">' + (met === goals.length && goals.length ? "全部达成" : "未达成不允许收官") + "</div></div>" +
      '<div class="stat"><div class="stat-label">资产 / 漏洞</div><div class="stat-num">' + (d.assets || []).length + " / " + (d.findings || []).length + '</div><div class="stat-sub">覆盖 ' + (cov.coveredAssets ?? 0) + " / " + (cov.assetTotal ?? 0) + "</div></div>" +
      '<div class="stat"><div class="stat-label">流量 / 证据</div><div class="stat-num">' + (d.trafficCount ?? 0) + " / " + (d.evidences || []).length + '</div><div class="stat-sub">报告 ' + (d.reports || []).length + " · 产物 " + (d.artifacts || []).length + "</div></div>" +
      "</div>" +
      '<div class="split"><div class="card"><div class="card-head"><b>验收目标（criteria）</b><button class="btn btn-sm btn-primary" id="wb-goal-add">＋ 新增目标</button></div><div class="card-body">' +
      dataTable(["ID", "目标", "验收标准", "状态", "操作"], goals, (g) =>
        "<tr><td>" + g.goalId + "</td><td><b>" + esc(g.title) + '</b></td><td class="mono">' + esc(g.acceptance || "-") + "</td><td>" + (g.goalMet ? badge("已达成", "st-completed") : badge(g.status || "未达成", "tier")) +
        '</td><td class="ops"><button class="btn btn-sm" data-goal-edit="' + g.goalId + '">编辑</button><button class="btn btn-sm btn-danger" data-goal-del="' + g.goalId + '">删除</button></td></tr>') +
      "</div></div>" +
      '<div class="card"><div class="card-head"><b>操作约束（纪律字段永不折叠）</b><button class="btn btn-sm btn-primary" id="wb-con-add">＋ 新增约束</button></div><div class="card-body">' +
      dataTable(["类型", "内容", "启用", "操作"], d.constraints || [], (c) =>
        "<tr><td>" + badge(c.kind, "tier") + "</td><td>" + esc(c.content) + "</td><td>" + (c.enabled ? "是" : "否") + '</td><td class="ops"><button class="btn btn-sm btn-danger" data-con-del="' + c.constraintId + '">删除</button></td></tr>') +
      "</div></div></div>" +
      '<div class="card"><div class="card-head"><b>探索意图（' + (d.intents || []).length + '）</b><button class="btn btn-sm" id="wb-rerun-blocked">重跑 blocked/stopped</button></div><div class="card-body">' +
      dataTable(["ID", "摘要", "状态", "Worker", "Token", "停止原因", "操作"], d.intents || [], (i) =>
        "<tr><td>#" + i.intentId + "</td><td>" + esc(i.summary) + "</td><td>" + badge(i.state, i.state === "done" ? "st-completed" : i.state === "blocked" ? "st-failed" : "tier") + "</td><td>" + esc(i.worker || "-") + '</td><td class="mono">' + (i.tokens ?? 0) + '</td><td class="sub">' + esc(i.stopReason || "") +
        '</td><td class="ops"><button class="btn btn-sm" data-intent-msg="' + i.intentId + '">发指令</button><button class="btn btn-sm" data-intent-rerun="' + i.intentId + '">重跑</button><button class="btn btn-sm" data-intent-cancel="' + i.intentId + '">取消</button></td></tr>') +
      "</div></div>" +
      '<div class="split"><div class="card"><div class="card-head"><b>活动流水（实时）</b></div><div class="card-body"><div id="wb-activity" class="activity-list">' + activityHtml(d) + "</div></div></div>" +
      '<div class="card"><div class="card-head"><b>任务配置与回执</b></div><div class="card-body"><div class="kv">' +
      "<div><span>目标</span><b>" + esc(t_goal(d)) + "</b></div>" +
      "<div><span>来源任务（只读继承）</span><b>" + ((d.sourceTasks || []).length
        ? d.sourceTasks.map((s) => '<button class="btn btn-sm" data-wbsrc="' + s.taskId + '" title="' + esc(s.goal || "") + '">#' + s.taskId + " " + esc(s.taskName || "") + "</button>").join(" ")
        : "无") + "</b></div>" +
      "<div><span>操作约束</span><b>" + ((d.constraints || []).length ? (d.constraints || []).map((c) => esc(c.content)).join("；") : "无") + "</b></div>" +
      "<div><span>Program Profile</span><b>" + esc(d.programProfile ? JSON.stringify({ allowed: d.programProfile.allowedHosts, denied: d.programProfile.deniedHosts, rps: d.programProfile.rps, dryRun: d.programProfile.dryRun }) : "未配置") + "</b></div>" +
      "<div><span>出口回执</span><b>" + esc(d.egressReceipt ? JSON.stringify(d.egressReceipt.receipt || d.egressReceipt) : "尚未生成（任务首次构建 Agent 时冻结）") + "</b></div>" +
      "<div><span>最新 Harness</span><b>" + esc(d.latestRun ? JSON.stringify(d.latestRun) : "暂无") + "</b></div>" +
      "</div></div></div></div>";
    $("#wb-goal-add").onclick = () => {
      openModal("新增验收目标", '<div class="form-stack"><input id="g-title" placeholder="目标标题"/><textarea id="g-acc" rows="2" placeholder="验收标准（支持 L3/高危/资产/漏洞>=1/包含:xxx，分号表示 AND）"></textarea><button class="btn btn-primary" id="g-save">保存</button></div>');
      $("#g-save").onclick = async () => {
        try {
          await api("/business/task/" + tid + "/goals", { method: "POST", body: { title: $("#g-title").value.trim(), acceptance: $("#g-acc").value.trim() } });
          closeModal();
          reload();
        } catch (e) { toast(e.message, "err"); }
      };
    };
    $("#wb-con-add").onclick = () => {
      openModal("新增操作约束", '<div class="form-stack"><select id="c-kind"><option value="forbid">forbid 禁止</option><option value="require">require 必须</option><option value="note">note 说明</option></select><textarea id="c-content" rows="2" placeholder="约束内容"></textarea><button class="btn btn-primary" id="c-save">保存</button></div>');
      $("#c-save").onclick = async () => {
        try {
          await api("/business/task/" + tid + "/constraints", { method: "POST", body: { kind: $("#c-kind").value, content: $("#c-content").value.trim() } });
          closeModal();
          reload();
        } catch (e) { toast(e.message, "err"); }
      };
    };
    $("#wb-rerun-blocked").onclick = async () => {
      try {
        const r = await api("/business/task/" + tid + "/intents/rerun-blocked", { method: "POST" });
        toast(r.msg);
        reload();
      } catch (e) { toast(e.message, "err"); }
    };
    box.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d2 = btn.dataset;
      try {
        if (d2.wbsrc) {
          await openWorkbench(Number(d2.wbsrc));
          return;
        }
        if (d2.goalEdit) {
          const g = goals.find((x) => String(x.goalId) === d2.goalEdit);
          openModal("编辑目标", '<div class="form-stack"><input id="ge-title" value="' + esc(g.title) + '"/><textarea id="ge-acc" rows="2">' + esc(g.acceptance || "") + '</textarea><button class="btn btn-primary" id="ge-save">保存</button></div>');
          $("#ge-save").onclick = async () => {
            await api("/business/task/" + tid + "/goals/" + d2.goalEdit, { method: "PUT", body: { title: $("#ge-title").value.trim(), acceptance: $("#ge-acc").value.trim() } });
            closeModal();
            reload();
          };
        } else if (d2.goalDel) {
          if (!confirm("删除该目标？")) return;
          await api("/business/task/" + tid + "/goals/" + d2.goalDel, { method: "DELETE" });
          reload();
        } else if (d2.conDel) {
          await api("/business/task/" + tid + "/constraints/" + d2.conDel, { method: "DELETE" });
          reload();
        } else if (d2.intentMsg) {
          const content = prompt("向意图 #" + d2.intentMsg + " 发送指令（下一轮注入）");
          if (!content) return;
          await api("/business/task/" + tid + "/intents/" + d2.intentMsg + "/messages", { method: "POST", body: { content } });
          toast("指令已发送");
          reload();
        } else if (d2.intentRerun) {
          await api("/business/task/" + tid + "/intents/" + d2.intentRerun + "/control", { method: "POST", body: { action: "rerun" } });
          toast("已重置为待执行");
          reload();
        } else if (d2.intentCancel) {
          await api("/business/task/" + tid + "/intents/" + d2.intentCancel + "/control", { method: "POST", body: { action: "cancel" } });
          toast("已取消");
          reload();
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };
  const t_goal = (d) => (d.task && d.task.goal) || "";

  const renderWbAssets = (box) => {
    const d = wb;
    box.innerHTML =
      '<div class="split"><div class="card"><div class="card-head"><b>测试范围（' + (d.scopes || []).length + '）</b></div><div class="card-body">' +
      '<div class="form-row" style="margin-bottom:8px"><input id="wbs-target" placeholder="目标（域名/IP/CIDR/URL）"/><select id="wbs-type"><option value="domain">domain</option><option value="host">host</option><option value="cidr">cidr</option><option value="url">url</option></select><button class="btn btn-sm btn-primary" id="wbs-add">添加范围</button></div>' +
      dataTable(["ID", "目标", "类型", "状态", "来源", "操作"], d.scopes || [], (s) =>
        '<tr><td>' + s.scopeId + '</td><td class="mono">' + esc(s.target) + "</td><td>" + esc(s.scopeType) + "</td><td>" + badge(s.state, s.state === "approved" ? "st-completed" : s.state === "rejected" ? "st-failed" : "tier") + "</td><td>" + esc(s.source) +
        '</td><td class="ops">' + (s.state === "pending" ? '<button class="btn btn-sm btn-primary" data-sdecide="' + s.scopeId + '" data-d="approve">批准</button><button class="btn btn-sm" data-sdecide="' + s.scopeId + '" data-d="reject">拒绝</button>' : "") + '<button class="btn btn-sm btn-danger" data-sdel="' + s.scopeId + '">删除</button></td></tr>') +
      "</div></div>" +
      '<div class="card"><div class="card-head"><b>资产（' + (d.assets || []).length + '）</b></div><div class="card-body">' +
      '<div class="form-row" style="margin-bottom:8px"><input id="wba-host" placeholder="host"/><input id="wba-port" placeholder="port" style="width:80px"/><input id="wba-proto" placeholder="protocol" value="http" style="width:90px"/><input id="wba-svc" placeholder="service"/><input id="wba-fp" placeholder="fingerprint"/><button class="btn btn-sm btn-primary" id="wba-add">添加资产</button></div>' +
      dataTable(["ID", "主机", "端口", "协议", "服务", "指纹", "来源", "操作"], d.assets || [], (a) =>
        "<tr><td>" + a.assetId + '</td><td class="mono">' + esc(a.host) + '</td><td class="mono">' + a.port + "</td><td>" + esc(a.protocol) + "</td><td>" + esc(a.service || "-") + '</td><td class="sub">' + esc(a.fingerprint || "-") + "</td><td>" + esc(a.source) + '</td><td class="ops"><button class="btn btn-sm btn-danger" data-adel="' + a.assetId + '">删除</button></td></tr>') +
      "</div></div></div>" +
      '<div class="split"><div class="card"><div class="card-head"><b>越界记录（' + (d.scopeViolations || []).length + '）</b></div><div class="card-body">' +
      dataTable(["时间", "主机", "原因"], d.scopeViolations || [], (v) => '<tr><td class="mono">' + esc(v.createTime) + '</td><td class="mono">' + esc(v.host) + "</td><td>" + esc(v.reason) + "</td></tr>") +
      '</div></div><div class="card"><div class="card-head"><b>隔离区（' + (d.quarantine || []).length + '）</b></div><div class="card-body">' +
      dataTable(["资产", "主机", "原因", "操作"], d.quarantine || [], (q) => '<tr><td class="mono">' + esc(q.asset) + "</td><td>" + esc(q.host) + "</td><td>" + esc(q.reason) + '</td><td class="ops"><button class="btn btn-sm" data-qdel="' + q.quarantineId + '">移出</button></td></tr>') +
      "</div></div></div>";
    $("#wbs-add").onclick = async () => {
      try {
        await api("/business/task/" + tid + "/scope", { method: "POST", body: { target: $("#wbs-target").value.trim(), scopeType: $("#wbs-type").value } });
        toast("范围已添加");
        reload();
      } catch (e) { toast(e.message, "err"); }
    };
    $("#wba-add").onclick = async () => {
      try {
        await api("/business/task/" + tid + "/assets", { method: "POST", body: { host: $("#wba-host").value.trim(), port: Number($("#wba-port").value) || 0, protocol: $("#wba-proto").value.trim(), service: $("#wba-svc").value.trim(), fingerprint: $("#wba-fp").value.trim() } });
        toast("资产已添加");
        reload();
      } catch (e) { toast(e.message, "err"); }
    };
    box.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d2 = btn.dataset;
      try {
        if (d2.sdecide) {
          await api("/business/task/" + tid + "/scope/" + d2.sdecide + "/" + d2.d, { method: "POST" });
          toast("已处理");
          reload();
        } else if (d2.sdel) {
          await api("/business/task/" + tid + "/scope/" + d2.sdel, { method: "DELETE" });
          reload();
        } else if (d2.adel) {
          await api("/business/task/" + tid + "/assets/" + d2.adel, { method: "DELETE" });
          reload();
        } else if (d2.qdel) {
          await api("/business/task/" + tid + "/quarantine/" + d2.qdel, { method: "DELETE" });
          reload();
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  const renderWbFindings = (box) => {
    const d = wb;
    box.innerHTML =
      '<div class="card"><div class="card-head"><b>任务漏洞（' + (d.findings || []).length + '）</b><span><button class="btn btn-sm" id="wbf-export">导出全部 Word zip</button><button class="btn btn-sm" id="wbf-reload">刷新</button></span></div><div class="card-body">' +
      dataTable(["ID", "标题", "等级", "证据", "状态", "CWE", "操作"], d.findings || [], (f) =>
        "<tr><td>#" + f.findingId + "</td><td><b>" + esc(f.title) + "</b></td><td>" + sevBadge(f.severity) + "</td><td>" + badge(f.evidenceLevel, "tier") + "</td><td>" + esc(f.status) + "</td><td>" + esc(f.cwe || "-") +
        '</td><td class="ops"><button class="btn btn-sm btn-primary" data-fdetail="' + f.findingId + '">详情</button><button class="btn btn-sm" data-fdeepen="' + f.findingId + '">深化验证</button></td></tr>') +
      "</div></div>" +
      ((d.inheritedFindings || []).length
        ? (() => {
            const groups = {};
            for (const f of d.inheritedFindings) {
              const k = String(f.sourceTaskId || "");
              (groups[k] = groups[k] || []).push(f);
            }
            return '<div class="card"><div class="card-head"><b>来自关联任务的历史发现（' + d.inheritedFindings.length + ' 条 · 只读）</b></div><div class="card-body">' +
              Object.keys(groups).map((k) =>
                '<div class="sub" style="margin:8px 0 4px">来自任务 #' + esc(k) + ' 的历史发现（' + groups[k].length + ' 条 · 只读）</div>' +
                dataTable(["ID", "标题", "等级", "证据", "状态", "来源"], groups[k], (f) =>
                  "<tr><td>#" + f.findingId + "</td><td><b>" + esc(f.title) + "</b></td><td>" + sevBadge(f.severity) + "</td><td>" + badge(f.evidenceLevel, "tier") + "</td><td>" + esc(f.status) +
                  '</td><td>' + badge("来源 #" + f.sourceTaskId + " · 只读", "tier") + "</td></tr>", "暂无") +
                "").join("") +
              "</div></div>";
          })()
        : "") +
      '<div class="card"><div class="card-head"><b>证据与附件</b></div><div class="card-body">' +
      dataTable(["ID", "类型", "标题", "SHA256", "时间"], d.evidences || [], (e) => "<tr><td>" + e.evidenceId + "</td><td>" + badge(e.kind, "tier") + "</td><td>" + esc(e.title) + '</td><td class="mono">' + esc((e.sha256 || "").slice(0, 16)) + '</td><td class="mono">' + esc(fmtTime(e.createTime)) + "</td></tr>") +
      "</div></div>";
    $("#wbf-export").onclick = async () => {
      try {
        await downloadWithAuth("/business/finding/export-zip?taskId=" + tid, "ruoyi-findings-" + tid + ".zip");
        toast("已导出 Word zip");
      } catch (e) { toast(e.message, "err"); }
    };
    $("#wbf-reload").onclick = reload;
    box.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d2 = btn.dataset;
      try {
        if (d2.fdetail) await openFindingDetail(d2.fdetail);
        else if (d2.fdeepen) {
          const note = prompt("补充验证要求（可选）", "");
          const r = await api("/business/finding/" + d2.fdeepen + "/deepen", { method: "POST", body: { note: note || "" } });
          toast(r.msg);
          reload();
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  const renderWbArtifacts = (box) => {
    box.innerHTML =
      '<div class="card"><div class="card-head"><b>证据附件</b><span id="wba-quota" class="hint">加载中…</span><div class="toolbar">' +
      '<button class="btn btn-sm btn-primary" id="wba-upload-btn">📎 上传附件</button><input type="file" id="wba-file" style="display:none"/>' +
      '<button class="btn btn-sm" id="wba-export">下载证据包（zip）</button><button class="btn btn-sm" id="wba-refresh">刷新</button></div></div>' +
      '<div class="card-body"><div id="wba-list"><div class="loading">加载中…</div></div></div></div>';
    const loadList = async () => {
      try {
        const r = await api("/business/task/" + tid + "/artifacts");
        const rows = (r.data && r.data.rows) || [];
        const q = (r.data && r.data.quota) || {};
        const qb = $("#wba-quota");
        if (qb) {
          qb.innerHTML =
            badge("数量 " + (q.count ?? rows.length) + " / " + ((q.maxCount ?? 0) > 0 ? q.maxCount : "不限"), "tier") + " " +
            badge("容量 " + fmtSizeBytes(q.usedBytes ?? 0) + " / " + ((q.maxBytes ?? 0) > 0 ? fmtSizeBytes(q.maxBytes) : "不限"), "tier");
        }
        const lb = $("#wba-list");
        if (!lb) return;
        lb.innerHTML = dataTable(
          ["ID", "文件名", "类型", "大小", "漏洞", "时间", "操作"],
          rows,
          (a) => {
            const name = a.filename || "";
            const img = /\.(png|jpe?g|gif|webp|bmp)$/i.test(name) || String(a.contentType || "").startsWith("image/");
            const doc = /\.(pdf|docx?|xlsx?|pptx?|rtf|odt|ods|odp)$/i.test(name);
            const data = /\.(json|jsonl|ndjson|csv|tsv|txt|log|xml|ya?ml|sql|html|gz|zip)$/i.test(name);
            return (
              "<tr><td>#" + a.artifactId + '</td><td><b>' + esc(name) + '</b><div class="sub mono">' + esc((a.sha256 || "").slice(0, 12)) + "</div></td><td>" +
              badge(a.kind || "-", "tier") + '</td><td class="mono">' + fmtSizeBytes(a.size) + "</td><td>" + (a.findingId ? "#" + a.findingId : "-") +
              '</td><td class="mono">' + esc(fmtTime(a.createTime)) + '</td><td class="ops">' +
              (img || doc ? '<button class="btn btn-sm btn-primary" data-apv="' + a.artifactId + '" data-apv-name="' + esc(name) + '">预览</button>' : "") +
              (data ? '<button class="btn btn-sm" data-adata="' + a.artifactId + '" data-adata-name="' + esc(name) + '">数据查看</button>' : "") +
              '<button class="btn btn-sm" data-adl="' + a.artifactId + '" data-adl-name="' + esc(name) + '">下载</button>' +
              '<button class="btn btn-sm btn-danger" data-adel="' + a.artifactId + '">删除</button></td></tr>'
            );
          },
          "暂无附件；点击「上传附件」添加证据文件（支持图片 / PDF / Office / JSON / CSV / 文本 / zip / gz）",
        );
      } catch (e) {
        const lb = $("#wba-list");
        if (lb) lb.innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>";
      }
    };
    loadList();
    $("#wba-refresh").onclick = loadList;
    $("#wba-export").onclick = async () => {
      try {
        await downloadWithAuth("/business/task/" + tid + "/artifacts/export", "task-" + tid + "-artifacts.zip");
        toast("证据包已开始下载");
      } catch (e) { toast(e.message, "err"); }
    };
    const fi = $("#wba-file");
    $("#wba-upload-btn").onclick = () => fi.click();
    fi.onchange = async () => {
      const f = fi.files && fi.files[0];
      if (!f) return;
      try {
        const fd = new FormData();
        fd.append("file", f, f.name);
        toast("上传中：" + f.name);
        await apiMultipart("/business/task/" + tid + "/artifacts", fd);
        toast("已上传：" + f.name);
        loadList();
      } catch (e) { toast(e.message, "err"); }
      fi.value = "";
    };
    box.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d = btn.dataset;
      try {
        if (d.apv) await openArtifactPreviewModal(Number(d.apv), d.apvName || "");
        else if (d.adata) await openArtifactDataModal(Number(d.adata), d.adataName || "");
        else if (d.adl) await downloadWithAuth("/business/artifact/" + d.adl + "/download", d.adlName || "artifact");
        else if (d.adel) {
          if (!confirm("确认删除该附件？")) return;
          await api("/business/artifact/" + d.adel, { method: "DELETE" });
          toast("已删除");
          loadList();
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  const renderWbTraffic = (box) => {
    box.innerHTML = '<div class="card"><div class="card-head"><b>任务流量（' + (wb.trafficCount ?? 0) + '）</b><span><button class="btn btn-sm" id="wbt-open">打开流量工作台</button><button class="btn btn-sm" id="wbt-export">导出 JSON</button></span></div><div class="card-body"><div id="wbt-list"><div class="loading">加载中…</div></div></div></div>';
    $("#wbt-open").onclick = () => (location.hash = "#/traffic?task=" + tid);
    $("#wbt-export").onclick = async () => {
      try {
        await downloadWithAuth("/business/traffic/export?taskId=" + tid, "ruoyi-traffic-" + tid + ".json");
      } catch (e) { toast(e.message, "err"); }
    };
    api("/business/traffic/list?taskId=" + tid + "&limit=200").then((r) => {
      const rows = r.data || [];
      const box2 = $("#wbt-list");
      if (!box2) return;
      box2.innerHTML = dataTable(["ID", "方法", "URL", "状态", "角色", "来源", "耗时", "操作"], rows, (x) =>
        "<tr><td>" + x.trafficId + '</td><td>' + badge(x.method, "tier") + '</td><td class="mono">' + esc(x.url) + "</td><td>" + badge(String(x.statusCode), x.statusCode < 400 ? "st-completed" : "st-failed") + "</td><td>" + esc(x.evidenceRole || "-") + "</td><td>" + esc(x.source) + '</td><td class="mono">' + x.elapsedMs + 'ms</td><td class="ops"><button class="btn btn-sm" data-tx="' + x.trafficId + '">查看</button></td></tr>');
      box2.onclick = (ev) => {
        const b = ev.target.closest("button[data-tx]");
        if (b) openTrafficExchangeModal(b.dataset.tx);
      };
    }).catch((e) => {
      const box2 = $("#wbt-list");
      if (box2) box2.innerHTML = '<div class="empty">' + esc(e.message) + "</div>";
    });
  };

  const renderWbCoverage = (box) => {
    box.innerHTML = '<div class="loading">加载覆盖图…</div>';
    api("/business/task/" + tid + "/coverage-graph").then((r) => {
      const d = r.data;
      box.innerHTML =
        '<div class="stat-grid"><div class="stat"><div class="stat-label">资产总数</div><div class="stat-num">' + d.stats.assets + '</div></div><div class="stat"><div class="stat-label">已覆盖</div><div class="stat-num">' + d.stats.covered + '</div></div><div class="stat"><div class="stat-label">未测试</div><div class="stat-num">' + d.stats.untested + '</div></div><div class="stat"><div class="stat-label">意图 / 漏洞</div><div class="stat-num">' + d.stats.intents + " / " + d.stats.findings + "</div></div></div>" +
        '<div class="card"><div class="card-head"><b>覆盖图谱</b><span class="hint">资产 × 意图 × 漏洞（yields / covers）</span></div><div class="card-body">' + coverageGraphSvg(d) + "</div></div>" +
        '<div class="card"><div class="card-head"><b>覆盖矩阵</b></div><div class="card-body">' +
        dataTable(["资产", "端口", "协议", "服务", "覆盖状态", "已覆盖意图", "漏洞"], (d.nodes || []).filter((n) => n.kind === "asset"), (n) =>
          "<tr><td class=\"mono\">" + esc(n.host) + '</td><td>' + n.port + "</td><td>" + esc(n.protocol) + "</td><td>" + esc(n.service || "-") + "</td><td>" + badge(n.coverage, n.coverage === "finding" ? "st-failed" : n.coverage === "done" ? "st-completed" : "tier") + '</td><td>' + (n.doneIntents ?? 0) + "</td><td>" + (n.findings ?? 0) + "</td></tr>") +
        "</div></div>";
    }).catch((e) => (box.innerHTML = '<div class="empty">' + esc(e.message) + "</div>"));
  };

  const renderWbIntercept = (box) => {
    const d = wb;
    const rules = d.interceptRules || [];
    box.innerHTML =
      '<div class="card"><div class="card-head"><b>拦截规则（内置 + 任务级）</b></div><div class="card-body">' +
      '<div class="form-row" style="margin-bottom:8px"><input id="wbr-name" placeholder="规则名称"/><select id="wbr-kind"><option value="command">command</option><option value="http">http</option><option value="asset">asset</option></select><input id="wbr-pattern" placeholder="匹配模式（支持 * 通配）"/><select id="wbr-action"><option value="ask">ask</option><option value="block">block</option><option value="log">log</option><option value="allow">allow</option></select><button class="btn btn-sm btn-primary" id="wbr-add">新增任务级规则</button></div>' +
      dataTable(["ID", "名称", "类型", "模式", "动作", "启用", "范围", "操作"], rules, (r) =>
        "<tr><td>" + r.ruleId + "</td><td>" + esc(r.ruleName) + "</td><td>" + esc(r.ruleKind) + '</td><td class="mono">' + esc(r.pattern) + "</td><td>" + badge(r.action, r.action === "block" ? "st-failed" : r.action === "ask" ? "tier" : "badge") + "</td><td>" + (r.enabled ? "是" : "否") + "</td><td>" + (r.taskId ? "任务级" : "内置/全局") +
        '</td><td class="ops"><button class="btn btn-sm" data-rtoggle="' + r.ruleId + '">启停</button>' + (r.taskId === tid && !r.builtin ? '<button class="btn btn-sm btn-danger" data-rdel="' + r.ruleId + '">删除</button>' : "") + "</td></tr>") +
      "</div></div>" +
      '<div class="card"><div class="card-head"><b>待审批队列（' + (d.pendingApprovals || []).length + '）</b></div><div class="card-body">' +
      dataTable(["ID", "类型", "动作", "载荷", "规则", "发起人", "时间", "操作"], d.pendingApprovals || [], (p) =>
        "<tr><td>" + p.pendingId + "</td><td>" + esc(p.kind) + '</td><td class="mono">' + esc(p.payload).slice(0, 120) + "</td><td>" + esc(p.ruleName || p.layer) + "</td><td>" + esc(p.requestedBy) + '</td><td class="mono">' + esc(fmtTime(p.createTime)) + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-pdecide="' + p.pendingId + '" data-approve="1">批准</button><button class="btn btn-sm btn-danger" data-pdecide="' + p.pendingId + '" data-approve="0">拒绝</button></td></tr>') +
      "</div></div>";
    $("#wbr-add").onclick = async () => {
      try {
        await api("/business/task/" + tid + "/intercept-rules", { method: "POST", body: { ruleName: $("#wbr-name").value.trim(), ruleKind: $("#wbr-kind").value, pattern: $("#wbr-pattern").value.trim(), action: $("#wbr-action").value } });
        toast("规则已添加");
        reload();
      } catch (e) { toast(e.message, "err"); }
    };
    box.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d2 = btn.dataset;
      try {
        if (d2.rtoggle) {
          await api("/business/task/" + tid + "/intercept-rules/" + d2.rtoggle + "/toggle", { method: "POST" });
          reload();
        } else if (d2.rdel) {
          await api("/business/task/" + tid + "/intercept-rules/" + d2.rdel, { method: "DELETE" });
          reload();
        } else if (d2.pdecide) {
          await api("/business/intercept/pending/" + d2.pdecide + "/decide", { method: "POST", body: { approve: d2.approve === "1", remark: "工作台审批" } });
          toast("审批已处理");
          reload();
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  const renderWbReports = (box) => {
    const d = wb;
    box.innerHTML =
      '<div class="card"><div class="card-head"><b>报告（' + (d.reports || []).length + '）</b><button class="btn btn-sm btn-primary" id="wbrp-gen">生成中文报告</button></div><div class="card-body">' +
      dataTable(["ID", "标题", "风险", "漏洞数", "状态", "时间", "操作"], d.reports || [], (r) =>
        "<tr><td>#" + r.reportId + "</td><td><b>" + esc(r.title) + "</b></td><td>" + badge(r.riskLevel, r.riskLevel === "高危" || r.riskLevel === "严重" ? "sev-high" : "tier") + "</td><td>" + r.findingCount + "</td><td>" + esc(r.status) + '</td><td class="mono">' + esc(fmtTime(r.createTime)) + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-rpview="' + r.reportId + '">查看</button><button class="btn btn-sm" data-rpmd="' + r.reportId + '">Markdown</button><button class="btn btn-sm" data-rpdocx="' + r.reportId + '" title="导出 Word 报告（每步含 HTTP 数据包与 Burp 风格截图）">Word 报告</button><button class="btn btn-sm" data-rpzip="' + r.reportId + '">一漏洞一 docx</button><button class="btn btn-sm" data-rpver="' + r.reportId + '">版本</button></td></tr>') +
      "</div></div>";
    $("#wbrp-gen").onclick = async () => {
      try {
        const r = await api("/business/report/generate", { method: "POST", body: { taskId: tid } });
        toast("报告已生成 #" + r.data.reportId);
        reload();
      } catch (e) { toast(e.message, "err"); }
    };
    box.onclick = async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn) return;
      const d2 = btn.dataset;
      try {
        if (d2.rpview) {
          const r = await api("/business/report/" + d2.rpview);
          openModal(r.data.title, '<div class="meta-row">' + badge("风险 " + r.data.riskLevel, "sev-high") + badge("漏洞 " + r.data.findingCount, "tier") + '</div><div class="md-body">' + mdLite(r.data.content) + "</div>", true);
        } else if (d2.rpmd) {
          await downloadWithAuth("/business/report/export/" + d2.rpmd, "ruoyi-report-" + d2.rpmd + ".md");
          toast("已导出 Markdown");
        } else if (d2.rpdocx) {
          await downloadWithAuth("/business/report/export/" + d2.rpdocx + "?format=docx", "ruoyi-report-" + d2.rpdocx + ".docx");
          toast("已导出 Word 报告（含数据包与 Burp 风格截图）");
        } else if (d2.rpzip) {
          await downloadWithAuth("/business/report/" + d2.rpzip + "/docx-zip", "ruoyi-report-" + d2.rpzip + "-docx.zip");
          toast("已导出 zip");
        } else if (d2.rpver) {
          const r = await api("/business/report/" + d2.rpver + "/versions");
          openModal("报告版本", dataTable(["版本", "标题", "风险", "漏洞", "时间"], r.data || [], (v) => "<tr><td>v" + v.version + "</td><td>" + esc(v.title) + "</td><td>" + esc(v.riskLevel) + "</td><td>" + v.findingCount + '</td><td class="mono">' + esc(v.createTime) + "</td></tr>"));
        }
      } catch (e) { toast(e.message, "err"); }
    };
  };

  const renderWbChat = (box) => {
    box.innerHTML = '<div class="card"><div class="card-head"><b>主智能体对话（任务 #' + tid + '）</b><span><button class="btn btn-sm btn-primary" id="wbc-open">打开完整对话工作台</button><button class="btn btn-sm" id="wbc-sq">侧问</button></span></div><div class="card-body"><div id="wbc-chat"></div></div></div>';
    $("#wbc-open").onclick = () => (location.hash = "#/chat?task=" + tid);
    $("#wbc-sq").onclick = async () => {
      const q = prompt("侧问（不打断主流程）");
      if (!q) return;
      try {
        const r = await api("/business/task/" + tid + "/side-question", { method: "POST", body: { question: q } });
        openModal("侧问回复", '<div class="md-body">' + mdLite(r.data.answer) + "</div>");
      } catch (e) { toast(e.message, "err"); }
    };
    const holder = $("#wbc-chat");
    if (holder && typeof mountChatPanel === "function") mountChatPanel(holder, tid, { compact: true });
    else if (holder) holder.innerHTML = '<div class="empty">对话组件加载中…</div>';
  };

  const renderWbSettings = (box) => {
    const d = wb;
    const pp = d.programProfile || {};
    const llm = d.llm || {};
    const profiles = llm.profiles || [];
    box.innerHTML =
      '<div class="split"><div class="card"><div class="card-head"><b>Program Profile（范围与速率硬约束）</b></div><div class="card-body">' +
      '<div class="form-stack">' +
      '<div class="form-row"><input id="pp-name" placeholder="Program 名称" value="' + esc(pp.programName || "") + '"/><input id="pp-platform" placeholder="平台（如 SRC）" value="' + esc(pp.platform || "") + '"/><input id="pp-bb" placeholder="X-Bug-Bounty 头" value="' + esc(pp.bugBounty || "") + '"/></div>' +
      '<div class="form-row"><input id="pp-allowed" placeholder="allowedHosts（JSON 数组或逗号分隔）" value="' + esc(JSON.stringify(pp.allowedHosts || [])) + '"/><input id="pp-denied" placeholder="deniedHosts（JSON 数组）" value="' + esc(JSON.stringify(pp.deniedHosts || [])) + '"/></div>' +
      '<div class="form-row"><input id="pp-rps" placeholder="rps 限速" value="' + (pp.rps ?? 0) + '"/><input id="pp-conc" placeholder="maxConcurrent" value="' + (pp.maxConcurrent ?? 2) + '"/><input id="pp-ws" placeholder="windowStart" value="' + esc(pp.windowStart || "") + '"/><input id="pp-we" placeholder="windowEnd" value="' + esc(pp.windowEnd || "") + '"/><label><input type="checkbox" id="pp-dry"' + (pp.dryRun ? " checked" : "") + '/> dryRun</label></div>' +
      '<button class="btn btn-primary btn-sm" id="pp-save">保存 Program Profile</button></div></div></div>' +
      '<div class="card"><div class="card-head"><b>任务级 LLM 配置链</b><span class="hint">多选并排序；按列表顺序故障转移，第一项为当前配置，仅在明确额度不足时切换下一项</span></div><div class="card-body">' +
      '<div class="form-stack"><div id="wb-llm-chain"></div>' +
      '<div class="ops"><button class="btn btn-primary btn-sm" id="wb-llm-save">保存配置链</button><button class="btn btn-sm" id="wb-to-llm-2">前往 LLM 通道池</button></div>' +
      '<pre class="code">' + esc(JSON.stringify(llm.resolution || {}, null, 2)) + "</pre></div></div></div></div>" +
      '<div class="card"><div class="card-head"><b>任务元数据</b></div><div class="card-body"><div class="form-row"><input id="wb-meta-cat" placeholder="分类" value="' + esc(d.task.category || "") + '"/><input id="wb-meta-tags" placeholder="标签（逗号分隔）" value="' + esc(d.task.tags || "") + '"/><input id="wb-meta-remark" placeholder="备注" value="' + esc(d.task.remark || "") + '"/><button class="btn btn-sm btn-primary" id="wb-meta-save">保存</button></div></div></div>' +
      '<div class="card"><div class="card-head"><b>任务级 LLM 绑定</b></div><div class="card-body"><button class="btn btn-sm" id="wb-to-llm">前往 LLM 通道池</button></div></div>';
    const parseArr = (s) => {
      const t = s.trim();
      if (!t) return [];
      try {
        const v = JSON.parse(t);
        if (Array.isArray(v)) return v;
      } catch {}
      return t.split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
    };
    $("#pp-save").onclick = async () => {
      try {
        const body = {
          programName: $("#pp-name").value.trim(),
          platform: $("#pp-platform").value.trim(),
          bugBounty: $("#pp-bb").value.trim(),
          allowedHosts: parseArr($("#pp-allowed").value),
          deniedHosts: parseArr($("#pp-denied").value),
          rps: Number($("#pp-rps").value) || 0,
          maxConcurrent: Number($("#pp-conc").value) || 2,
          windowStart: $("#pp-ws").value.trim(),
          windowEnd: $("#pp-we").value.trim(),
          dryRun: $("#pp-dry").checked,
        };
        await api("/business/task/" + tid + "/program-profile", { method: "PUT", body });
        toast("Program Profile 已保存");
        reload();
      } catch (e) { toast(e.message, "err"); }
    };
    let wbChainCtl = null;
    const wbChainHost = $("#wb-llm-chain");
    if (wbChainHost && typeof llmChain !== "undefined" && llmChain) {
      wbChainCtl = llmChain.mount(wbChainHost, {
        profiles: profiles.map((p) => ({ profileId: p.profileId, profileName: p.profileName, model: p.model, isDefault: !!p.isDefault, status: p.status, missing: !!p.missing })),
        value: Array.isArray(llm.profileIds) && llm.profileIds.length ? llm.profileIds : (llm.boundProfileId ? [llm.boundProfileId] : []),
        activeId: llm.activeProfileId || llm.boundProfileId || 0,
        inputId: "wb-llm-chain-input",
      });
    }
    $("#wb-llm-save").onclick = async () => {
      try {
        const cv = wbChainCtl ? wbChainCtl.getValue() : { profileIds: [], activeProfileId: 0 };
        await api("/business/task/" + tid + "/llm", { method: "PUT", body: { profileIds: cv.profileIds, activeProfileId: cv.activeProfileId } });
        toast("LLM 配置链已保存");
        reload();
      } catch (e) { toast(e.message, "err"); }
    };
    $("#wb-meta-save").onclick = async () => {
      try {
        await api("/business/task/" + tid + "/meta", { method: "PUT", body: { category: $("#wb-meta-cat").value.trim(), tags: $("#wb-meta-tags").value.trim(), remark: $("#wb-meta-remark").value.trim() } });
        toast("元数据已保存");
        reload();
      } catch (e) { toast(e.message, "err"); }
    };
    const toLlm = $("#wb-to-llm") || $("#wb-to-llm-2");
    if (toLlm) toLlm.onclick = () => (location.hash = "#/llm");
  };

  await load();
  state.pageTimer = setInterval(() => {
    if (state.page === "workbench" && wb && ["running", "paused"].includes((wb.task || {}).status)) refreshLive();
  }, 3500);
};

function coverageGraphSvg(d) {
  const nodes = d.nodes || [];
  const edges = d.edges || [];
  const assets = nodes.filter((n) => n.kind === "asset");
  const intents = nodes.filter((n) => n.kind === "intent").slice(0, 24);
  const findings = nodes.filter((n) => n.kind === "finding").slice(0, 40);
  if (!nodes.length) return '<div class="empty">暂无图谱数据</div>';
  const W = 960;
  const pos = {};
  const colX = [60, 420, 800];
  assets.forEach((n, i) => (pos[n.id] = { x: colX[0], y: 40 + i * 58, kind: "asset" }));
  intents.forEach((n, i) => (pos[n.id] = { x: colX[1], y: 40 + i * 48, kind: "intent" }));
  findings.forEach((n, i) => (pos[n.id] = { x: colX[2], y: 40 + i * 42, kind: "finding" }));
  const maxY = Math.max(...Object.values(pos).map((p) => p.y), 200);
  const H = Math.min(1400, maxY + 90);
  let svg = '<div class="graph-wrap"><svg viewBox="0 0 ' + W + " " + H + '" width="100%" height="' + Math.min(720, H) + '" class="graph-svg">';
  for (const e of edges) {
    const a = pos[e.from];
    const b = pos[e.to];
    if (!a || !b) continue;
    svg += '<line x1="' + (a.x + 110) + '" y1="' + (a.y + 14) + '" x2="' + b.x + '" y2="' + (b.y + 14) + '" stroke="rgba(120,140,180,.45)" stroke-width="1.2"/>';
  }
  for (const n of nodes) {
    const p = pos[n.id];
    if (!p) continue;
    const fill = n.kind === "finding" ? "rgba(239,68,68,.16)" : n.kind === "intent" ? "rgba(99,102,241,.16)" : n.coverage === "done" ? "rgba(16,185,129,.16)" : n.coverage === "running" ? "rgba(245,158,11,.16)" : "rgba(148,163,184,.14)";
    const stroke = n.kind === "finding" ? "#ef4444" : n.kind === "intent" ? "#6366f1" : n.coverage === "done" ? "#10b981" : n.coverage === "running" ? "#f59e0b" : "#94a3b8";
    const label = (n.kind === "asset" ? (n.host + ":" + n.port) : n.label || n.id).slice(0, 18);
    svg += '<g><rect x="' + p.x + '" y="' + p.y + '" rx="8" width="150" height="28" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.2"/><text x="' + (p.x + 8) + '" y="' + (p.y + 18) + '" font-size="11" fill="currentColor">' + esc(label) + "</text></g>";
  }
  svg += "</svg></div>";
  return svg;
}

// ---------------- 漏洞详情工作台（共享：列表 / 任务工作台 / 全局搜索） ----------------
async function openFindingDetail(findingId) {
  const id = Number(findingId);
  let detail = {}, traffic = [], retests = [], lineage = {}, reg = null;
  try { detail = (await api("/business/finding/" + id + "/detail")).data || {}; } catch (e) { detail = { markdown: "加载详情失败：" + e.message }; }
  try { traffic = (await api("/business/finding/" + id + "/traffic")).data || []; } catch {}
  try { retests = (await api("/business/finding/" + id + "/retests")).data || []; } catch {}
  try { lineage = (await api("/business/finding/" + id + "/lineage")).data || {}; } catch {}
  try { reg = (await api("/business/finding/" + id + "/regression")).data || {}; } catch {}
  const f = lineage.finding || {};
  const tabs = [["detail", "中文详情"], ["traffic", "流量证据（" + traffic.length + "）"], ["retest", "复测（" + retests.length + "）"], ["verify", "回归与自检"], ["lineage", "谱系"]];
  const html =
    '<div class="fd-head"><div class="meta-row">' + sevBadge(f.severity || detail.severity || "info") + badge("证据 " + (f.evidenceLevel || "-"), "tier") + badge("状态 " + (f.status || "-"), "tier") + (f.cwe ? badge(f.cwe, "tier") : "") + (f.fingerprint ? badge("指纹 " + f.fingerprint.slice(0, 10), "tier") : "") + "</div>" +
    '<div class="ops"><button class="btn btn-sm btn-primary" id="fd-deepen">深化验证</button><button class="btn btn-sm" id="fd-autoretest">自动复测（回放流量）</button><button class="btn btn-sm" id="fd-md">导出 Markdown</button><button class="btn btn-sm" id="fd-docx">导出 Word</button></div></div>' +
    '<div class="tabs" id="fd-tabs">' + tabs.map(([k, l], i) => '<button class="tab' + (i === 0 ? " active" : "") + '" data-fdtab="' + k + '">' + l + "</button>").join("") + "</div>" +
    '<div id="fd-body" class="fd-body"></div>';
  openModal("漏洞 #" + id + " · " + (f.title || ""), html, true);
  const renderTab = (tab) => {
    const box = $("#fd-body");
    if (tab === "detail") box.innerHTML = '<div class="md-body">' + mdLite(detail.markdown || "") + "</div>";
    else if (tab === "traffic") {
      box.innerHTML =
        dataTable(["绑定", "角色", "版本", "方法", "URL", "状态", "快照 SHA", "操作"], traffic, (t) =>
          "<tr><td>#" + t.bindingId + "</td><td>" + badge(t.role || t.evidenceRole || "supporting", "tier") + "</td><td>v" + (t.version || 1) + "</td><td>" + esc(t.method) + '</td><td class="mono">' + esc(t.url) + "</td><td>" + badge(String(t.statusCode), t.statusCode < 400 ? "st-completed" : "st-failed") + '</td><td class="mono">' + esc((t.snapshotSha256 || t.respSha256 || "").slice(0, 12)) + '</td><td class="ops"><button class="btn btn-sm" data-tx="' + t.trafficId + '">查看流量</button></td></tr>') +
        '<div class="form-row" style="margin-top:8px"><input id="fd-bind-tid" placeholder="流量 ID"/><select id="fd-bind-role"><option value="proof">proof</option><option value="baseline">baseline</option><option value="verification">verification</option><option value="supporting">supporting</option></select><input id="fd-bind-note" placeholder="备注"/><button class="btn btn-sm btn-primary" id="fd-bind">绑定流量</button></div>';
      const b = $("#fd-bind");
      if (b) b.onclick = async () => {
        try {
          await api("/business/finding/" + id + "/traffic", { method: "POST", body: { trafficId: Number($("#fd-bind-tid").value), role: $("#fd-bind-role").value, note: $("#fd-bind-note").value } });
          toast("流量已绑定");
          openFindingDetail(id);
        } catch (e) { toast(e.message, "err"); }
      };
    } else if (tab === "retest") {
      box.innerHTML =
        dataTable(["ID", "状态", "证据", "备注", "登记人", "时间"], retests, (r) => "<tr><td>#" + r.retestId + "</td><td>" + badge(r.status, "tier") + "</td><td>" + esc(r.evidenceLevel || "-") + "</td><td>" + esc(r.note || "") + "</td><td>" + esc(r.createBy) + '</td><td class="mono">' + esc(fmtTime(r.createTime)) + "</td></tr>") +
        '<div class="form-row" style="margin-top:8px"><select id="fd-rt-status"><option value="retested">retested（仍存在）</option><option value="confirmed">confirmed</option><option value="false_positive">false_positive（误报）</option><option value="draft">draft</option></select><select id="fd-rt-level"><option value="L3">L3</option><option value="L4">L4</option><option value="L2">L2</option></select><input id="fd-rt-note" placeholder="复测说明"/><button class="btn btn-sm btn-primary" id="fd-rt-add">登记复测</button></div>';
      const add = $("#fd-rt-add");
      if (add) add.onclick = async () => {
        try {
          await api("/business/finding/" + id + "/retests", { method: "POST", body: { status: $("#fd-rt-status").value, evidenceLevel: $("#fd-rt-level").value, note: $("#fd-rt-note").value } });
          toast("复测已登记");
          openFindingDetail(id);
        } catch (e) { toast(e.message, "err"); }
      };
    } else if (tab === "verify") {
      box.innerHTML =
        '<div class="meta-row">' + (reg && reg.passed ? badge("确定性回归检查通过", "st-completed") : badge("回归检查未通过/未完成", "tier")) + "</div>" +
        '<pre class="code" id="fd-verify-out">' + esc(JSON.stringify(reg || {}, null, 2)) + "</pre>" +
        '<div class="ops"><button class="btn btn-sm" id="fd-reg">重新检查</button><button class="btn btn-sm btn-primary" id="fd-replay">回归回放（只读）</button><button class="btn btn-sm" id="fd-replay-w">回放（允许写方法）</button><button class="btn btn-sm" id="fd-self">对抗式自检</button></div>';
      const show = (label, v) => { const out = $("#fd-verify-out"); if (out) out.textContent = label + "\n" + JSON.stringify(v, null, 2); };
      $("#fd-reg").onclick = async () => { try { const r = await api("/business/finding/" + id + "/regression"); show("回归检查", r.data); } catch (e) { toast(e.message, "err"); } };
      $("#fd-replay").onclick = async () => { try { const r = await api("/business/finding/" + id + "/regression/replay", { method: "POST", body: {} }); show("回归回放", r.data); toast("回放状态：" + r.data.status); } catch (e) { show("回放失败", { error: e.message }); toast(e.message, "err"); } };
      $("#fd-replay-w").onclick = async () => {
        if (!confirm("允许回放写方法（POST/PUT/PATCH/DELETE）？请确认已获授权且可接受副作用。")) return;
        try { const r = await api("/business/finding/" + id + "/regression/replay", { method: "POST", body: { allowWrite: true } }); show("回归回放（allowWrite）", r.data); toast("回放状态：" + r.data.status); } catch (e) { show("回放失败", { error: e.message }); toast(e.message, "err"); }
      };
      $("#fd-self").onclick = async () => { try { const r = await api("/business/finding/" + id + "/self-check", { method: "POST", body: {} }); show("对抗式自检", r.data); } catch (e) { toast(e.message, "err"); } };
    } else {
      box.innerHTML = '<pre class="code">' + esc(JSON.stringify(lineage, null, 2)) + "</pre>";
    }
  };
  renderTab("detail");
  $("#fd-tabs").onclick = (ev) => {
    const b = ev.target.closest("button[data-fdtab]");
    if (!b) return;
    $$("#fd-tabs .tab").forEach((x) => x.classList.toggle("active", x === b));
    renderTab(b.dataset.fdtab);
  };
  $("#fd-deepen").onclick = async () => {
    const note = prompt("补充验证要求（可选）", "");
    try {
      const r = await api("/business/finding/" + id + "/deepen", { method: "POST", body: { note: note || "" } });
      toast(r.msg);
    } catch (e) { toast(e.message, "err"); }
  };
  $("#fd-autoretest").onclick = async () => {
    try {
      const r = await api("/business/finding/" + id + "/auto-retest", { method: "POST", body: {} });
      const dd = r.data || {};
      toast("自动复测：" + (dd.status || "") + "（HTTP " + (dd.httpStatus ?? "-") + "）");
      openFindingDetail(id);
    } catch (e) { toast(e.message, "err"); }
  };
  $("#fd-md").onclick = async () => {
    try { await downloadWithAuth("/business/finding/" + id + "/export", "ruoyi-finding-" + id + ".md"); } catch (e) { toast(e.message, "err"); }
  };
  $("#fd-docx").onclick = async () => {
    try { await downloadWithAuth("/business/finding/" + id + "/export?format=docx", "ruoyi-finding-" + id + ".docx"); } catch (e) { toast(e.message, "err"); }
  };
  const bodyEl = $("#fd-body");
  if (bodyEl) bodyEl.onclick = (ev) => {
    const b = ev.target.closest("button[data-tx]");
    if (b) openTrafficExchangeModal(b.dataset.tx);
  };
}

// ---------------- 漏洞管理（列表 / 分组 / 资产树 / 导出） ----------------
function prettyBody(body, headers) {
  const t = String(body || "");
  const h = JSON.stringify(headers || "").toLowerCase();
  if (t.trim().startsWith("{") || t.trim().startsWith("[") || h.includes("json")) {
    try { return JSON.stringify(JSON.parse(t), null, 2); } catch {}
  }
  return t;
}

function headersTable(h) {
  let pairs = [];
  if (Array.isArray(h)) pairs = h.map((x) => (Array.isArray(x) ? [x[0], x[1]] : [x.key || x.name || "", x.value || ""]));
  else if (h && typeof h === "object") pairs = Object.entries(h);
  if (!pairs.length) return '<div class="empty">无请求头</div>';
  return '<table class="data compact"><tbody>' + pairs.map(([k, v]) => '<tr><td class="mono" style="width:200px">' + esc(k) + '</td><td class="mono">' + esc(typeof v === "string" ? v : JSON.stringify(v)) + "</td></tr>").join("") + "</tbody></table>";
}

function exchangeHtml(ex, bindings) {
  const roles = ["", "baseline", "proof", "verification", "supporting"];
  return (
    '<div class="ex-head"><div class="meta-row">' +
    badge(ex.method, "tier") + badge("HTTP " + ex.statusCode, ex.statusCode < 400 ? "st-completed" : "st-failed") + badge("耗时 " + ex.elapsedMs + "ms", "tier") + badge(ex.source || "native_http", "tier") + (ex.session ? badge("会话 " + ex.session, "tier") : "") +
    '</div><div class="ops"><button class="btn btn-sm btn-primary" data-ex-replay="' + ex.trafficId + '">重放</button><button class="btn btn-sm" data-ex-blob="' + ex.trafficId + '" data-side="req">下载请求</button><button class="btn btn-sm" data-ex-blob="' + ex.trafficId + '" data-side="resp">下载响应</button><button class="btn btn-sm btn-danger" data-ex-del="' + ex.trafficId + '">删除</button></div></div>' +
    '<div class="mono ex-url">' + esc(ex.url) + "</div>" +
    '<div class="form-row" style="margin:8px 0"><label class="hint">证据角色</label><select data-ex-role="' + ex.trafficId + '">' + roles.map((r) => '<option value="' + r + '"' + ((ex.evidenceRole || "") === r ? " selected" : "") + ">" + (r || "未设置") + "</option>").join("") + '</select><span class="hint">SHA256 ' + esc((ex.respSha256 || "").slice(0, 24)) + "…</span></div>" +
    (bindings && bindings.length ? '<div class="meta-row">绑定漏洞：' + bindings.map((b) => badge("#" + b.findingId + " " + (b.role || "") + " " + (b.findingTitle || ""), "tier")).join(" ") + "</div>" : "") +
    '<div class="tabs" id="ex-tabs"><button class="tab active" data-extab="req">请求</button><button class="tab" data-extab="resp">响应</button><button class="tab" data-extab="raw">原文</button></div>' +
    '<div id="ex-body" class="ex-body"></div>'
  );
}

function bindExchangeActions(root, ex, bindings) {
  const exTabs = root.querySelector("#ex-tabs");
  const exBody = root.querySelector("#ex-body");
  if (exTabs && exBody) {
    const renderExTab = (tab) => {
      if (tab === "req") exBody.innerHTML = '<div class="ex-section"><b>请求头</b>' + headersTable(ex.reqHeaders) + '</div><div class="ex-section"><b>请求体</b><pre class="code">' + esc(prettyBody(ex.reqBody, ex.reqHeaders)) + "</pre></div>";
      else if (tab === "resp") exBody.innerHTML = '<div class="ex-section"><b>响应头</b>' + headersTable(ex.respHeaders) + '</div><div class="ex-section"><b>响应体</b><pre class="code">' + esc(prettyBody(ex.respBody, ex.respHeaders)) + "</pre></div>";
      else exBody.innerHTML = '<pre class="code">' + esc(JSON.stringify({ exchange: ex, bindings }, null, 2)) + "</pre>";
    };
    renderExTab("req");
    exTabs.onclick = (ev) => {
      const b = ev.target.closest("button[data-extab]");
      if (!b) return;
      exTabs.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === b));
      renderExTab(b.dataset.extab);
    };
  }
  root.querySelectorAll("[data-ex-replay]").forEach((btn) => (btn.onclick = async () => {
    try {
      btn.disabled = true;
      const r = await api("/business/traffic/" + btn.dataset.exReplay + "/replay", { method: "POST", body: {} });
      toast("重放完成：HTTP " + r.data.statusCode + "（新流量 #" + r.data.trafficId + "）");
      btn.disabled = false;
      if (state.page === "traffic") navigate("traffic");
      else openTrafficExchangeModal(r.data.trafficId);
    } catch (e) {
      btn.disabled = false;
      toast(e.message, "err");
    }
  }));
  root.querySelectorAll("[data-ex-blob]").forEach((btn) => (btn.onclick = async () => {
    try {
      await downloadWithAuth("/business/traffic/blob?trafficId=" + btn.dataset.exBlob + "&side=" + btn.dataset.side, "traffic-" + btn.dataset.exBlob + "-" + btn.dataset.side + ".txt");
    } catch (e) { toast(e.message, "err"); }
  }));
  root.querySelectorAll("[data-ex-del]").forEach((btn) => (btn.onclick = async () => {
    if (!confirm("确认删除这条流量？")) return;
    try {
      await api("/business/traffic/" + btn.dataset.exDel, { method: "DELETE" });
      toast("已删除");
      if (state.page === "traffic") navigate("traffic");
      else closeModal();
    } catch (e) { toast(e.message, "err"); }
  }));
  root.querySelectorAll("[data-ex-role]").forEach((sel) => (sel.onchange = async () => {
    try {
      await api("/business/traffic/" + sel.dataset.exRole + "/role", { method: "POST", body: { role: sel.value } });
      toast("证据角色已更新");
    } catch (e) { toast(e.message, "err"); }
  }));
}

async function openTrafficExchangeModal(trafficId) {
  try {
    const r = await api("/business/traffic/exchange?trafficId=" + trafficId);
    const d = r.data;
    openModal("流量 #" + trafficId, exchangeHtml(d.exchange, d.bindings), true);
    const modal = $("#modal-root");
    bindExchangeActions(modal, d.exchange, d.bindings);
  } catch (e) {
    toast(e.message, "err");
  }
}

views.commands = async (el) => {
  const [audit, logs] = await Promise.all([api("/business/audit/tools?limit=200"), api("/business/logs/recent?limit=50")]);
  const rows = audit.data || [];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>命令审计（tool_use / tool_result，最近 ' + rows.length + ' 条）</b><span class="hint">Agent 每次工具调用（含 bash 与领域工具）都会成对记录参数、结果、状态与耗时</span></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="cmd-filter" placeholder="按工具/参数关键词过滤"/><button class="btn btn-sm" id="cmd-refresh">刷新</button></div>' +
    '<div id="cmd-table">' + renderAudit(rows) + "</div></div></div>" +
    '<div class="card"><div class="card-head"><b>服务日志（最近 50 条）</b></div><div class="card-body"><pre class="code">' + esc((logs.data.logs || []).map((l) => l.time + " [" + l.level + "] " + l.message).join("\n")) + "</pre></div></div>";
  function renderAudit(list) {
    return dataTable(["ID", "任务", "Agent", "工具", "状态", "耗时(ms)", "参数", "结果", "时间"], list, (a) =>
      "<tr><td>" + a.auditId + "</td><td>" + a.taskId + "</td><td>" + esc(a.agent) + "</td><td><b>" + esc(a.tool) + "</b></td><td>" + (a.status === "ok" ? badge("ok", "st-completed") : badge(a.status, "st-failed")) + '</td><td class="mono">' + (a.latencyMs ?? 0) + '</td><td class="mono">' + esc((a.arguments || "").slice(0, 120)) + '</td><td class="mono">' + esc((a.result || "").slice(0, 160)) + '</td><td class="mono">' + esc(a.createTime) + "</td></tr>");
  }
  $("#cmd-refresh").onclick = () => navigate("commands");
  $("#cmd-filter").oninput = () => {
    const kw = $("#cmd-filter").value.trim().toLowerCase();
    const filtered = kw ? rows.filter((a) => ((a.tool || "") + " " + (a.arguments || "") + " " + (a.result || "")).toLowerCase().includes(kw)) : rows;
    $("#cmd-table").innerHTML = renderAudit(filtered);
  };
};

views.logs = async (el) => {
  // 系统日志（对齐 /system/logs）：后端实时日志流 + 过滤/级别/暂停/清空/加载更早日志；
  // 额外保留「任务活动」SSE 视图（原 ruoyi 新增能力）。
  const levelLabel = { info: "info", warn: "warn", error: "error" };
  const S = {
    lines: [],
    seen: new Set(),
    q: "",
    level: "all",
    paused: false,
    hasMore: false,
    loadingHistory: false,
    mode: "logs",
    taskId: state.logsTask || 1,
  };
  state.logs = S;
  const fmtTs = (v) => {
    if (!v) return "";
    const s = String(v).replace("T", " ").replace(/\.\d+Z?$/, "").replace(/Z$/, "");
    return s.length >= 19 ? s.slice(0, 19) : s;
  };
  const normLog = (x) => {
    const level = String(x.level || "info").toLowerCase() === "warning" ? "warn" : String(x.level || "info").toLowerCase();
    const text = x.text ?? x.message ?? "";
    let tag = x.tag || "";
    if (!tag) {
      const target = x.target || "";
      tag = target ? String(target).replace(/:/g, "-") : "";
    }
    return {
      key: "l" + (x.dbId || x.seq || Math.random()),
      seq: Number(x.seq || 0),
      dbId: Number(x.dbId || 0),
      level: ["info", "warn", "error"].includes(level) ? level : "info",
      tag: String(tag).slice(0, 24),
      text: String(text),
      time: fmtTs(x.ts || x.time || x.createTime || ""),
    };
  };
  const normAct = (x) => {
    let isErr = false;
    try {
      const p = typeof x.payload === "string" ? JSON.parse(x.payload || "{}") : (x.payload || {});
      isErr = !!(p && (p.isError || p.is_error || p.error));
    } catch {}
    const kind = String(x.kind || "activity");
    return {
      key: "a" + (x.activityId || x.seq || Math.random()),
      seq: Number(x.seq || 0),
      dbId: 0,
      level: isErr || /error|fail|blocked/i.test(kind) ? "error" : /warn|ask|blocked/i.test(kind) ? "warn" : "info",
      tag: kind.slice(0, 24),
      text: (x.actor ? "@" + x.actor + " " : "") + String(x.message || ""),
      time: fmtTs(x.createTime || x.time || ""),
    };
  };
  const rowHtml = (l) =>
    '<div class="log-row log-' + l.level + '"><span class="log-dot dot-' + l.level + '"></span>' +
    '<span class="log-time">' + esc(l.time) + "</span>" +
    (l.tag ? '<span class="log-tag">' + esc(l.tag) + "</span>" : "") +
    '<span class="log-text">' + esc(l.text) + "</span></div>";
  const match = (l) => {
    if (S.level !== "all" && l.level !== S.level) return false;
    if (!S.q) return true;
    const n = S.q.toLowerCase();
    return l.text.toLowerCase().includes(n) || l.tag.toLowerCase().includes(n);
  };
  el.innerHTML =
    '<div class="pg-head"><h1 class="pg-title">' + t("logs.title", "系统日志") + '</h1><p class="pg-sub">' + t("logs.subtitle", "后端实时日志流(planner / worker / 数据库 / 流量 …)") + "</p></div>" +
    '<div class="log-toolbar">' +
    '<input id="lg-q" class="log-filter" placeholder="' + t("logs.filterPh", "过滤(文本 / tag)…") + '"/>' +
    '<div class="log-levels">' +
    ["all", "info", "warn", "error"].map((lv) => '<button type="button" class="btn btn-sm lg-level' + (lv === "all" ? " btn-primary active" : "") + '" data-level="' + lv + '">' + (lv === "all" ? t("logs.all", "全部") : levelLabel[lv]) + "</button>").join("") +
    "</div>" +
    '<button type="button" class="btn btn-sm" id="lg-pause">' + t("logs.pause", "暂停") + "</button>" +
    '<button type="button" class="btn btn-sm" id="lg-clear">' + t("logs.clear", "清空") + "</button>" +
    '<select id="lg-mode" class="log-mode" title="' + t("logs.source", "数据源") + '"><option value="logs">' + t("logs.modeLogs", "后端日志") + '</option><option value="activity">' + t("logs.modeActivity", "任务活动") + "</option></select>" +
    '<input id="lg-task" class="log-task" value="' + esc(String(S.taskId)) + '" placeholder="' + t("logs.taskId", "任务 ID") + '" style="display:none"/>' +
    '<span class="log-counts" id="lg-counts"></span>' +
    "</div>" +
    '<div class="log-panel" id="lg-panel">' +
    '<div class="log-more" id="lg-more-wrap" style="display:none"><button type="button" class="btn btn-sm" id="lg-more">' + t("logs.loadOlder", "加载更早日志") + "</button></div>" +
    '<div class="log-list" id="lg-list"></div>' +
    "</div>";
  const listEl = $("#lg-list");
  const panelEl = $("#lg-panel");
  const countsEl = $("#lg-counts");
  const moreWrap = $("#lg-more-wrap");
  const emptyHtml = '<p class="log-empty">' + t("logs.empty", "暂无日志。") + "</p>";
  const updateCounts = () => {
    let warn = 0, error = 0;
    for (const l of S.lines) { if (l.level === "warn") warn++; else if (l.level === "error") error++; }
    countsEl.innerHTML = S.lines.length + " 行 · <span class=\"log-c-warn\">" + warn + " 警告</span> · <span class=\"log-c-err\">" + error + " 错误</span>";
  };
  const updateMore = () => {
    let minDb = 0;
    for (const l of S.lines) if (l.dbId && (minDb === 0 || l.dbId < minDb)) minDb = l.dbId;
    S.hasMore = S.mode === "logs" && minDb > 1;
    moreWrap.style.display = S.hasMore ? "flex" : "none";
    const btn = $("#lg-more");
    if (btn) { btn.disabled = S.loadingHistory; btn.textContent = S.loadingHistory ? t("logs.loading", "加载中…") : t("logs.loadOlder", "加载更早日志"); }
  };
  const renderAll = () => {
    const rows = S.lines.filter(match);
    listEl.innerHTML = rows.length ? rows.map(rowHtml).join("") : emptyHtml;
    updateCounts();
    updateMore();
    if (stick) panelEl.scrollTop = panelEl.scrollHeight;
  };
  const appendLines = (items) => {
    if (!items.length) return;
    let added = false;
    const frag = [];
    for (const l of items) {
      if (S.seen.has(l.key)) continue;
      S.seen.add(l.key);
      S.lines.push(l);
      added = true;
      if (match(l)) frag.push(l);
    }
    while (S.lines.length > 5000) {
      const drop = S.lines.shift();
      if (drop) S.seen.delete(drop.key);
    }
    if (!added) return;
    if (!listEl.querySelector(".log-row") && frag.length) listEl.innerHTML = "";
    if (frag.length) {
      listEl.insertAdjacentHTML("beforeend", frag.map(rowHtml).join(""));
      if (listEl.querySelector(".log-empty")) {
        const e = listEl.querySelector(".log-empty");
        if (e && listEl.querySelector(".log-row")) e.remove();
      }
    }
    updateCounts();
    updateMore();
    if (stick) panelEl.scrollTop = panelEl.scrollHeight;
  };
  let stick = true;
  panelEl.onscroll = () => {
    stick = panelEl.scrollHeight - panelEl.scrollTop - panelEl.clientHeight < 48;
  };
  // 工具栏事件
  $("#lg-q").oninput = (ev) => { S.q = ev.target.value.trim(); renderAll(); };
  el.querySelectorAll(".lg-level").forEach((b) => {
    b.onclick = () => {
      S.level = b.dataset.level;
      el.querySelectorAll(".lg-level").forEach((x) => x.classList.toggle("btn-primary", x === b));
      renderAll();
    };
  });
  $("#lg-pause").onclick = () => {
    S.paused = !S.paused;
    const b = $("#lg-pause");
    b.textContent = S.paused ? t("logs.paused", "已暂停") : t("logs.pause", "暂停");
    b.classList.toggle("btn-primary", S.paused);
  };
  $("#lg-clear").onclick = () => { S.lines = []; S.seen.clear(); renderAll(); };
  const loadOlder = async () => {
    if (S.loadingHistory || S.mode !== "logs") return;
    let minDb = 0;
    for (const l of S.lines) if (l.dbId && (minDb === 0 || l.dbId < minDb)) minDb = l.dbId;
    if (!minDb) return;
    S.loadingHistory = true;
    updateMore();
    try {
      const r = await api("/business/logs/history?before=" + minDb + "&limit=200");
      const items = ((r.data && r.data.items) || []).map(normLog);
      const older = [];
      for (const l of items) {
        if (S.seen.has(l.key)) continue;
        S.seen.add(l.key);
        older.push(l);
      }
      S.lines = older.concat(S.lines);
      S.hasMore = !!(r.data && r.data.hasMore);
      S.loadingHistory = false;
      const prevTop = panelEl.scrollTop;
      const prevHeight = panelEl.scrollHeight;
      renderAll();
      panelEl.scrollTop = prevTop + (panelEl.scrollHeight - prevHeight);
      stick = false;
    } catch (e) {
      S.loadingHistory = false;
      toast("加载历史日志失败：" + e.message, "err");
      updateMore();
    }
  };
  $("#lg-more").onclick = loadOlder;
  $("#lg-mode").onchange = (ev) => {
    S.mode = ev.target.value;
    $("#lg-task").style.display = S.mode === "activity" ? "" : "none";
    if (S.mode === "logs") { S.lines = []; S.seen.clear(); renderAll(); connect(); }
    else { S.lines = []; S.seen.clear(); renderAll(); connect(); }
  };
  $("#lg-task").onchange = (ev) => { S.taskId = Number(ev.target.value) || 1; state.logsTask = S.taskId; if (S.mode === "activity") { S.lines = []; S.seen.clear(); renderAll(); connect(); } };
  // 实时日志：轮询环形缓冲（1s 一次；部分隧道/代理会缓冲 SSE，轮询保证任意网络环境下都能实时看到日志）
  let connect = () => {};
  let pollTimer = null;
  const startStream = () => {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    if (state.sseAbort) { try { state.sseAbort.abort(); } catch {} state.sseAbort = null; }
    const ctrl = { aborted: false, abort: () => { ctrl.aborted = true; if (pollTimer) { clearInterval(pollTimer); pollTimer = null; } } };
    state.sseAbort = ctrl;
    let actSeq = 0;
    let lastSeq = 0;
    const mode = S.mode;
    const tick = async () => {
      if (ctrl.aborted || S.paused || S.mode !== mode) return;
      try {
        if (mode === "logs") {
          const r = await api("/business/logs/recent?since=" + lastSeq + "&limit=500");
          const d = r.data || {};
          if (typeof d.lastSeq === "number" && d.lastSeq < lastSeq) lastSeq = 0;
          const arr = Array.isArray(d.logs) ? d.logs : [];
          if (arr.length) {
            for (const x of arr) lastSeq = Math.max(lastSeq, Number(x.seq || 0));
            appendLines(arr.map(normLog));
          }
        } else {
          const r = await api("/business/activity/list?taskId=" + (Number(S.taskId) || 1) + "&since=" + actSeq + "&limit=200");
          const arr = Array.isArray(r.data) ? r.data : ((r.data && r.data.rows) || []);
          const items = [];
          for (const x of arr) {
            const seq = Number(x.seq || 0);
            if (seq && seq <= actSeq) continue;
            if (seq) actSeq = seq;
            items.push(normAct(x));
          }
          if (items.length) appendLines(items);
        }
      } catch (e) {}
    };
    tick();
    pollTimer = setInterval(tick, 1000);
  };
  connect = startStream;
  renderAll();
  startStream();
};


// ---------------- 系统设置（可编辑：安全加固 / 搜索与视觉 / 范围与流量 / 峰谷 / LLM / 能力 / 诊断） ----------------
views.workspace = async (el) => {
  let taskId = Number(state.wsTask) || 1;
  state.wsTask = taskId;
  let curPath = "";
  let edit = null;
  let termWs = null;

  const fmtWsTime = (ms) => {
    const n = Number(ms) || 0;
    if (!n) return "-";
    const d = new Date(n);
    const p = (x) => String(x).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + " " + p(d.getHours()) + ":" + p(d.getMinutes());
  };
  const joinPath = (dir, name) => (dir ? dir + "/" + name : name);

  el.innerHTML =
    '<div class="card"><div class="card-head"><b>工作空间</b><span class="hint">任务隔离工作目录（与终端、Agent 产物同根）：浏览 / 在线编辑 / 上传 / 下载 / 新建文件夹 / 删除</span></div><div class="card-body">' +
    '<div class="toolbar" style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:8px">' +
    '<span>任务 <input id="ws-task" type="number" min="1" value="' + taskId + '" style="width:90px"/></span>' +
    '<button class="btn btn-sm" id="ws-open">切换</button>' +
    '<span id="ws-crumbs" style="display:flex;flex-wrap:wrap;align-items:center;gap:4px"></span>' +
    '<span style="flex:1"></span>' +
    '<button class="btn btn-sm" id="ws-mkdir">新建文件夹</button>' +
    '<button class="btn btn-sm btn-primary" id="ws-upload">上传</button>' +
    '<button class="btn btn-sm" id="ws-refresh">刷新</button>' +
    '<input type="file" id="ws-file-input" multiple style="display:none"/>' +
    "</div>" +
    '<div id="ws-list"><div class="empty">加载中…</div></div>' +
    "</div></div>" +
    '<div class="card" id="ws-editor" style="display:none"><div class="card-head"><b id="ws-editor-title">编辑文件</b><span class="hint" id="ws-editor-meta"></span><div class="toolbar"><button class="btn btn-sm" id="ws-editor-dl">下载</button><button class="btn btn-sm btn-primary" id="ws-editor-save">保存</button><button class="btn btn-sm" id="ws-editor-close">关闭</button></div></div><div class="card-body">' +
    '<textarea id="ws-content" rows="18" spellcheck="false" style="width:100%;font-family:monospace" placeholder="文件内容…"></textarea>' +
    '<div id="ws-editor-note" class="hint" style="margin-top:6px"></div>' +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>任务终端（WebSocket 行模式）</b><span class="hint">在任务隔离目录内执行 shell 命令；非 PTY，不支持全屏交互程序</span><div class="toolbar"><button class="btn btn-sm btn-primary" id="ws-term-conn">连接</button><button class="btn btn-sm" id="ws-term-close">断开</button></div></div><div class="card-body">' +
    '<pre id="ws-term-out" class="code" style="height:220px;overflow:auto;white-space:pre-wrap"></pre>' +
    '<div class="form-row"><input id="ws-term-in" placeholder="输入命令后回车，例如 whoami / ls / dir" style="flex:1"/><button class="btn btn-sm" id="ws-term-send">发送</button></div>' +
    "</div></div>";

  const renderCrumbs = () => {
    const parts = curPath ? curPath.split("/") : [];
    let html = '<button class="btn btn-sm" data-ws-crumb="">工作空间</button>';
    let acc = "";
    for (const part of parts) {
      acc = joinPath(acc, part);
      html += '<span>/</span><button class="btn btn-sm" data-ws-crumb="' + esc(acc) + '">' + esc(part) + "</button>";
    }
    const box = $("#ws-crumbs");
    if (box) box.innerHTML = html;
  };

  const renderList = (entries) => {
    const box = $("#ws-list");
    if (!box) return;
    if (!entries || !entries.length) {
      box.innerHTML = '<div class="empty">空目录</div>';
      return;
    }
    const rows = entries.map((e) => {
      const isDir = !!(e.dir ?? e.isDir);
      const kind = isDir ? '<span class="badge tier">目录</span>' : '<span class="badge">文件</span>';
      const openAttr = isDir
        ? 'data-ws-dir="' + esc(e.path) + '"'
        : 'data-ws-file="' + esc(e.path) + '"';
      return (
        "<tr><td>" +
        '<button ' + openAttr + ' style="background:none;border:none;color:inherit;cursor:pointer;padding:0;text-align:left;display:inline-flex;align-items:center;gap:8px">' +
        kind + '<span class="mono">' + esc(e.name) + "</span></button></td>" +
        '<td class="mono" style="text-align:right">' + (isDir ? "—" : esc(fmtSizeBytes(e.size))) + "</td>" +
        '<td class="mono">' + esc(fmtWsTime(e.mtime)) + "</td>" +
        '<td class="ops">' +
        (!isDir ? '<button class="btn btn-sm" data-ws-dl="' + esc(e.path) + '" data-ws-name="' + esc(e.name) + '">下载</button>' : "") +
        '<button class="btn btn-sm btn-danger" data-ws-del="' + esc(e.path) + '" data-ws-dirflag="' + (isDir ? "1" : "0") + '">删除</button>' +
        "</td></tr>"
      );
    }).join("");
    box.innerHTML =
      '<div class="table-wrap"><table class="data"><thead><tr><th>名称</th><th style="width:110px;text-align:right">大小</th><th style="width:160px">修改时间</th><th style="width:170px;text-align:right">操作</th></tr></thead><tbody>' +
      rows + "</tbody></table></div>";
  };

  const closeEditor = () => {
    edit = null;
    const card = $("#ws-editor");
    if (card) card.style.display = "none";
  };

  const showEditor = () => {
    if (!edit) return;
    const card = $("#ws-editor");
    const ta = $("#ws-content");
    const saveBtn = $("#ws-editor-save");
    const note = $("#ws-editor-note");
    card.style.display = "";
    $("#ws-editor-title").textContent = edit.path;
    $("#ws-editor-meta").textContent = fmtSizeBytes(edit.size);
    if (edit.binary || edit.tooLarge) {
      ta.style.display = "none";
      saveBtn.style.display = "none";
      note.textContent = edit.tooLarge
        ? "文件过大（超过 2 MB），不支持在线预览/编辑，请下载查看。"
        : "二进制文件，不支持在线预览/编辑，请下载查看。";
    } else {
      ta.style.display = "";
      saveBtn.style.display = "";
      ta.value = edit.content;
      ta.disabled = false;
      note.textContent = "未修改";
    }
    try { card.scrollIntoView({ behavior: "smooth", block: "nearest" }); } catch (e) {}
  };

  const load = async (p) => {
    try {
      const r = await api("/business/workspace/list?taskId=" + taskId + "&path=" + encodeURIComponent(p || ""));
      curPath = (r.data && r.data.path) || "";
      renderCrumbs();
      renderList((r.data && r.data.entries) || []);
    } catch (e) {
      const box = $("#ws-list");
      if (box) box.innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>";
    }
  };

  const openFile = async (p) => {
    try {
      const r = await api("/business/workspace/read?taskId=" + taskId + "&path=" + encodeURIComponent(p));
      const f = r.data || {};
      edit = {
        path: f.path || p,
        content: f.content || "",
        dirty: false,
        binary: !!f.binary,
        tooLarge: !!f.too_large,
        size: f.size || 0,
        saving: false,
      };
      showEditor();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  const saveEdit = async () => {
    if (!edit || edit.binary || edit.tooLarge || edit.saving) return;
    edit.saving = true;
    try {
      const content = $("#ws-content").value;
      await api("/business/workspace/write", { method: "POST", body: { taskId, path: edit.path, content } });
      edit.content = content;
      edit.dirty = false;
      toast("已保存");
      const note = $("#ws-editor-note");
      if (note) note.textContent = "已保存";
      load(curPath);
    } catch (e) {
      toast(e.message, "err");
    }
    edit.saving = false;
  };

  const downloadFile = async (p, name) => {
    try {
      await downloadWithAuth(
        "/business/workspace/download?taskId=" + taskId + "&path=" + encodeURIComponent(p),
        name || p.split("/").pop() || "download"
      );
    } catch (e) {
      toast(e.message, "err");
    }
  };

  $("#ws-open").onclick = () => {
    taskId = Number($("#ws-task").value) || 1;
    state.wsTask = taskId;
    curPath = "";
    closeEditor();
    load("");
  };
  $("#ws-refresh").onclick = () => load(curPath);

  $("#ws-mkdir").onclick = () => {
    openModal(
      "新建文件夹",
      '<div class="form-stack"><input id="ws-new-dir" placeholder="文件夹名称"/><div class="form-row" style="justify-content:flex-end;gap:8px;margin-top:8px"><button class="btn btn-sm" id="ws-new-dir-cancel">取消</button><button class="btn btn-sm btn-primary" id="ws-new-dir-ok">创建</button></div></div>'
    );
    const inp = $("#ws-new-dir");
    const doMk = async () => {
      const name = inp.value.trim();
      if (!name) { toast("请输入文件夹名称", "err"); return; }
      try {
        await api("/business/workspace/mkdir", { method: "POST", body: { taskId, path: joinPath(curPath, name) } });
        closeModal();
        toast("已创建文件夹");
        load(curPath);
      } catch (e) { toast(e.message, "err"); }
    };
    $("#ws-new-dir-cancel").onclick = () => closeModal();
    $("#ws-new-dir-ok").onclick = doMk;
    inp.onkeydown = (ev) => { if (ev.key === "Enter") doMk(); };
  };

  const fi = $("#ws-file-input");
  $("#ws-upload").onclick = () => fi.click();
  fi.onchange = async () => {
    const files = Array.from(fi.files || []);
    if (!files.length) return;
    try {
      const fd = new FormData();
      for (const f of files) fd.append("file", f, f.name);
      toast("上传中：" + files.length + " 个文件…");
      const r = await apiMultipart("/business/workspace/upload?taskId=" + taskId + "&path=" + encodeURIComponent(curPath), fd);
      toast("已上传 " + ((r.data && r.data.uploaded) || files.length) + " 个文件");
      load(curPath);
    } catch (e) {
      toast(e.message, "err");
    }
    fi.value = "";
  };

  $("#ws-editor-close").onclick = closeEditor;
  $("#ws-editor-save").onclick = saveEdit;
  $("#ws-editor-dl").onclick = () => { if (edit) downloadFile(edit.path, edit.path.split("/").pop()); };
  $("#ws-content").oninput = () => {
    if (!edit) return;
    edit.dirty = true;
    const note = $("#ws-editor-note");
    if (note) note.textContent = "未保存的修改";
  };
  $("#ws-content").onkeydown = (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") {
      ev.preventDefault();
      saveEdit();
    }
  };

  const termOut = $("#ws-term-out");
  const termSend = () => {
    const inp = $("#ws-term-in");
    if (termWs && termWs.readyState === 1) {
      termWs.send(inp.value);
      inp.value = "";
    } else {
      toast("请先连接终端", "err");
    }
  };
  $("#ws-term-conn").onclick = () => {
    try { if (termWs) termWs.close(); } catch (e) {}
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const wsBase = API_BASE.startsWith("http")
      ? API_BASE.replace(/^http/, "ws")
      : proto + "//" + location.host + API_BASE;
    termOut.textContent = "";
    termWs = new WebSocket(wsBase + "/business/task/" + taskId + "/terminal/ws?token=" + encodeURIComponent(state.token));
    termWs.onopen = () => { termOut.textContent += "[connected]\n"; };
    termWs.onmessage = (e) => { termOut.textContent += e.data; termOut.scrollTop = termOut.scrollHeight; };
    termWs.onclose = () => { termOut.textContent += "\n[closed]\n"; };
    termWs.onerror = () => { termOut.textContent += "\n[ws error]\n"; };
  };
  $("#ws-term-send").onclick = termSend;
  $("#ws-term-in").onkeydown = (ev) => { if (ev.key === "Enter") termSend(); };
  $("#ws-term-close").onclick = () => { if (termWs) { termWs.close(); termWs = null; } };

  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d = btn.dataset;
    try {
      if (d.wsCrumb !== undefined) {
        await load(d.wsCrumb);
      } else if (d.wsDir) {
        await load(d.wsDir);
      } else if (d.wsFile) {
        await openFile(d.wsFile);
      } else if (d.wsDl) {
        await downloadFile(d.wsDl, d.wsName);
      } else if (d.wsDel) {
        const isDir = d.wsDirflag === "1";
        const msg = "确认删除" + (isDir ? "目录" : "文件") + " " + d.wsDel + "？" + (isDir ? "\n目录下的所有内容会一并删除，无法恢复。" : "\n删除后无法恢复。");
        if (!confirm(msg)) return;
        await api("/business/workspace/delete?taskId=" + taskId + "&path=" + encodeURIComponent(d.wsDel), { method: "DELETE" });
        toast("已删除");
        if (edit && (edit.path === d.wsDel || edit.path.startsWith(d.wsDel + "/"))) closeEditor();
        load(curPath);
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };

  renderCrumbs();
  await load("");
};

views.webshells = async (el) => {
  const r = await api("/business/webshells");
  const rows = r.data || [];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>WebShell 台账（' + rows.length + '）</b><span class="hint">探测连通性 / 受审计交互 / 登记为任务资产 / 审计时间线（biz_webshell_audit）</span><button class="btn btn-sm btn-primary" id="wss-probe-all">批量探测</button></div><div class="card-body">' +
    '<div class="form-grid" style="margin-bottom:8px"><input id="wsn-name" placeholder="名称"/><input id="wsn-url" placeholder="URL"/><input id="wsn-kind" placeholder="类型（php/jsp/aspx）"/><input id="wsn-task" placeholder="任务 ID（可空）" style="width:100px"/><input id="wsn-note" placeholder="备注/归属"/><button class="btn btn-primary" id="wsn-add">登记</button></div>' +
    dataTable(["ID", "名称", "URL", "类型", "任务", "状态", "备注", "登记人", "时间", "操作"], rows, (w) =>
      "<tr><td>" + w.webshellId + "</td><td><b>" + esc(w.name) + '</b></td><td class="mono">' + esc(w.url) + "</td><td>" + esc(w.kind) + "</td><td>" + (w.taskId || "-") + "</td><td>" + (w.status === "alive" ? badge("存活", "st-completed") : w.status === "dead" ? badge("不可达", "st-failed") : badge(w.status || "active", "tier")) + "</td><td>" + esc(w.note || "") + "</td><td>" + esc(w.createBy || "") + '</td><td class="mono">' + esc(w.createTime) + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-wsprobe="' + w.webshellId + '">探测</button><button class="btn btn-sm" data-wsexec="' + w.webshellId + '">交互</button><button class="btn btn-sm" data-wsreg="' + w.webshellId + '">登记资产</button><button class="btn btn-sm" data-wsaudit="' + w.webshellId + '">审计时间线</button><button class="btn btn-sm" data-wsnote="' + w.webshellId + '">备注</button><button class="btn btn-sm btn-danger" data-wsdel="' + w.webshellId + '">删除</button></td></tr>') +
    '<div id="wss-out" style="margin-top:8px"></div>' +
    "</div></div>";
  $("#wsn-add").onclick = async () => {
    try {
      const taskId = Number($("#wsn-task").value) || 0;
      await api("/business/webshells", { method: "POST", body: { name: $("#wsn-name").value.trim(), url: $("#wsn-url").value.trim(), kind: $("#wsn-kind").value.trim(), note: $("#wsn-note").value.trim(), taskId } });
      toast("已登记");
      navigate("webshells");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  $("#wss-probe-all").onclick = async () => {
    try {
      toast("正在批量探测…");
      const rr = await api("/business/webshells/probe-all", { method: "POST" });
      const d = rr.data || {};
      $("#wss-out").innerHTML = '<div class="meta-row">' + badge("可用 " + (d.alive ?? 0) + " / 共 " + (d.total ?? 0), (d.alive ?? 0) > 0 ? "st-completed" : "tier") + "</div>" +
        dataTable(["ID", "名称", "状态", "HTTP", "耗时ms", "详情"], d.results || [], (x) => "<tr><td>" + x.webshellId + "</td><td>" + esc(x.name) + "</td><td>" + (x.ok ? badge("存活", "st-completed") : badge("不可达", "st-failed")) + "</td><td>" + (x.statusCode || "-") + "</td><td>" + x.latencyMs + '</td><td class="mono">' + esc((x.detail || "").slice(0, 80)) + "</td></tr>");
      toast(rr.msg || "批量探测完成");
    } catch (e) {
      toast(e.message, "err");
    }
  };
  const openExec = (id, name) => {
    openModal(
      "WebShell 受审计交互 · #" + id + " " + name,
      '<div class="form-grid"><input id="wse-cmd" placeholder="命令（如 id / whoami）"/><select id="wse-method"><option value="POST">POST</option><option value="GET">GET</option></select><input id="wse-param" value="cmd" placeholder="参数名"/><button class="btn btn-primary" id="wse-run">执行</button></div>' +
        '<div class="hint" style="margin-top:6px">每次交互写入审计时间线（biz_webshell_audit），并关联任务活动</div>' +
        '<pre class="code" id="wse-out" style="margin-top:8px;min-height:80px"></pre>',
      true,
    );
    $("#wse-run").onclick = async () => {
      try {
        $("#wse-out").textContent = "执行中…";
        const rr = await api("/business/webshells/" + id + "/exec", { method: "POST", body: { command: $("#wse-cmd").value, method: $("#wse-method").value, param: $("#wse-param").value.trim() || "cmd" } });
        const d = rr.data || {};
        $("#wse-out").textContent = (d.ok ? "HTTP " + d.statusCode + " · " + d.elapsedMs + "ms\n" : "失败：" + (d.error || "") + "\n") + (d.output || "");
        toast(d.audit || (d.ok ? "执行完成" : "执行失败"), d.ok ? "ok" : "err");
      } catch (e) {
        $("#wse-out").textContent = "错误：" + e.message;
      }
    };
  };
  el.onclick = async (ev) => {
    const btn = ev.target.closest("button");
    if (!btn) return;
    const d = btn.dataset;
    try {
      if (d.wsprobe) {
        const rr = await api("/business/webshells/" + d.wsprobe + "/probe", { method: "POST" });
        const x = rr.data || {};
        openModal("WebShell 探测 · #" + d.wsprobe, '<div class="meta-row">' + badge(x.ok ? "存活" : "不可达", x.ok ? "st-completed" : "st-failed") + badge("HTTP " + (x.statusCode || "-"), "tier") + badge("耗时 " + (x.latencyMs ?? 0) + "ms", "tier") + "</div><p class=\"hint\">" + esc(x.detail || "") + '</p><pre class="code">' + esc(x.preview || "") + "</pre>", true);
        navigate("webshells");
      } else if (d.wsexec) {
        const row = rows.find((x) => String(x.webshellId) === d.wsexec) || {};
        openExec(d.wsexec, row.name || "");
      } else if (d.wsreg) {
        const row = rows.find((x) => String(x.webshellId) === d.wsreg) || {};
        let tid = row.taskId || 0;
        if (!tid) {
          const v = prompt("登记到任务 ID");
          if (!v) return;
          tid = Number(v) || 0;
        }
        const rr = await api("/business/webshells/" + d.wsreg + "/register-asset", { method: "POST", body: { taskId: tid } });
        toast(rr.msg || ("已登记资产 #" + (rr.data && rr.data.assetId)));
        navigate("webshells");
      } else if (d.wsaudit) {
        const rr = await api("/business/webshells/" + d.wsaudit + "/audit");
        openModal(
          "WebShell 审计时间线 · #" + d.wsaudit,
          dataTable(["ID", "动作", "详情", "操作人", "时间"], rr.data || [], (a) => "<tr><td>" + a.auditId + "</td><td>" + badge(a.action, "tier") + '</td><td class="mono">' + esc((a.detail || "").slice(0, 120)) + "</td><td>" + esc(a.actor || "") + '</td><td class="mono">' + esc(a.createTime) + "</td></tr>", "暂无审计记录"),
          true,
        );
      } else if (d.wsnote) {
        const note = prompt("审计记录（归属/复核/清理计划）");
        if (note === null) return;
        const rr = await api("/business/webshell/" + d.wsnote + "/audit", { method: "POST", body: { note } });
        toast(rr.msg);
        navigate("webshells");
      } else if (d.wsdel) {
        if (!confirm("确认删除台账记录？")) return;
        await api("/business/webshells/" + d.wsdel, { method: "DELETE" });
        toast("已删除");
        navigate("webshells");
      }
    } catch (e) {
      toast(e.message, "err");
    }
  };
};

views.tools = async (el) => {
  const KIND_LABEL = { apt: "系统源", github: "GitHub Release", pip: "pip", script: "安装脚本", manual: "手工安装" };
  const TERMINAL = new Set(["done", "failed", "cancelled"]);
  const PRESETS = [["", "系统默认"], ["tencent", "腾讯云镜像"], ["tuna", "清华大学 TUNA 镜像"]];
  let cat = null;
  let caps = [];
  let proxyInput = "";
  let proxyCheck = null;
  let testingProxy = false;
  let savingProxy = false;
  let sourcesDraft = { apt: "", pypi: "" };
  let savingSources = false;
  let collapsed = new Set();
  let jobs = {};
  let selectedTool = null;
  let pollTimer = null;
  let gitSource = "github";
  let repoInput = "";
  let fixBusy = false;

  async function load(refresh) {
    const [c, cap] = await Promise.all([
      api("/business/hostenv/catalog" + (refresh ? "?refresh=1" : "")),
      api("/business/capabilities/status").catch(() => ({ data: {} })),
    ]);
    cat = c.data || {};
    caps = (cap.data && cap.data.capabilities) || cat.capabilities || [];
    const inst = cat.installer || {};
    sourcesDraft = { apt: (inst.sources && inst.sources.apt) || "", pypi: (inst.sources && inst.sources.pypi) || "" };
    proxyInput = inst.proxy || "";
  }

  const activeJobs = () => Object.values(jobs).filter((j) => !TERMINAL.has(j.status));
  const jobLabel = (j) =>
    j.status === "queued" ? "排队中" : j.status === "running" ? "安装中" : j.status === "done" ? "已完成" : j.status === "failed" ? "失败" : "已取消";
  const statusBadgeOf = (j) =>
    badge(jobLabel(j), j.status === "done" ? "st-completed" : j.status === "failed" ? "st-failed" : j.status === "running" ? "st-running" : "st-paused");

  async function pollJobs() {
    const act = activeJobs();
    if (!act.length) {
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      return;
    }
    let changed = false;
    let sawTerminal = false;
    for (const j of act) {
      try {
        const r = await api("/business/hostenv/jobs/" + j.jobId);
        const d = r.data || {};
        const st = d.status || j.status;
        const log = d.log || "";
        if (st !== j.status || log !== (j.log || "")) {
          j.status = st;
          j.log = log;
          changed = true;
          if (TERMINAL.has(st)) {
            sawTerminal = true;
            if (st === "done") toast((d.tool || j.tool) + " 安装完成");
            else if (st === "failed") toast((d.tool || j.tool) + " 安装失败", "err");
            else toast((d.tool || j.tool) + " 安装已取消");
          }
        }
      } catch (e) {
        /* 轮询失败不打断，下一轮再试 */
      }
    }
    if (changed) {
      if (sawTerminal) {
        try { await load(true); } catch (e) {}
      }
      render();
    }
    if (!activeJobs().length && pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }
  function ensurePoll() {
    if (!pollTimer) pollTimer = setInterval(pollJobs, 1200);
  }

  async function installOne(toolId) {
    try {
      const r = await api("/business/hostenv/install", { method: "POST", body: { tool: toolId } });
      const d = r.data || {};
      jobs[toolId] = { jobId: d.jobId, tool: toolId, status: d.status || "queued", log: "" };
      selectedTool = toolId;
      ensurePoll();
      render();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function installMany(toolIds) {
    if (!toolIds || !toolIds.length) return;
    try {
      const r = await api("/business/hostenv/install-batch", { method: "POST", body: { tools: toolIds } });
      const d = r.data || {};
      const started = d.started || [];
      for (const s of started) {
        const tid = s.tool_id || s.toolId;
        jobs[tid] = { jobId: s.job_id || s.jobId, tool: tid, status: "queued", log: "" };
      }
      if (started.length) {
        selectedTool = started[0].tool_id || started[0].toolId;
        toast(started.length + " 项已加入安装队列，将依次执行");
      }
      if ((d.skipped || []).length) toast((d.skipped || []).length + " 项跳过", "err");
      ensurePoll();
      render();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  function updateClone() {
    const wrap = $("#he-clone-wrap");
    if (!wrap) return;
    const repo = repoInput.trim().replace(/\/$/, "");
    if (!repoInput.trim()) { wrap.innerHTML = ""; return; }
    const m = /^https:\/\/github\.com\/[A-Za-z0-9-]+\/([A-Za-z0-9._-]+)$/.exec(repo);
    const name = m && m[1];
    if (!name || name === "." || name === "..") {
      wrap.innerHTML = '<p class="hint">请输入公开仓库的 GitHub HTTPS 地址。</p>';
      return;
    }
    const prefix = gitSource === "gh-proxy" ? "https://gh-proxy.cn/github/" : "";
    const url = prefix + repo + (repo.endsWith(".git") ? "" : ".git");
    wrap.innerHTML = '<input id="he-clone" class="mono" readonly value="' + esc(url) + '"/>';
    const inp = $("#he-clone");
    if (inp) inp.onfocus = () => inp.select();
  }

  async function openFixModal() {
    let d = {};
    try {
      const r = await api("/business/hostenv/fix");
      d = r.data || {};
    } catch (e) {
      toast(e.message, "err");
      return;
    }
    const missing = d.missing || [];
    openModal(
      "AI 诊断修复",
      '<div class="banner ' + (missing.length ? "banner-warn" : "banner-ok") + '">' + esc(d.suggestion || (missing.length ? "检测到缺失工具，可生成修复作业" : "宿主工具齐全")) + "</div>" +
        '<div class="meta-row" style="margin:8px 0">' + badge("缺失 " + missing.length + " 项", missing.length ? "st-failed" : "st-completed") +
        badge(d.autoInstallEnabled ? "自动安装已开启" : "自动安装未开启", d.autoInstallEnabled ? "st-completed" : "st-paused") + "</div>" +
        '<p class="hint">修复助手读取体检结果、按安装配方生成作业并确认结果（apt / pip / GitHub Release / 安装脚本），安装日志实时可见。' + (d.installCmdTemplate ? "当前命令模板：" + esc(d.installCmdTemplate) : "") + "</p>" +
        (missing.length ? '<div class="meta-row" style="margin:8px 0">' + missing.map((m) => '<span class="badge st-failed">' + esc(m) + "</span>").join(" ") + "</div>" : "") +
        '<div class="ops"><button class="btn btn-primary" id="hf-go"' + (!missing.length || fixBusy ? " disabled" : "") + ">生成修复作业</button>" +
        (missing.length ? '<button class="btn" id="hf-install-all">一键安装缺失</button>' : "") + "</div>" +
        '<div id="hf-jobs" style="margin-top:8px"></div>' +
        '<pre id="hf-log" class="code mono" style="margin-top:8px;max-height:240px;overflow:auto;white-space:pre-wrap"></pre>',
      true,
    );
    const go = $("#hf-go");
    if (go)
      go.onclick = async () => {
        try {
          fixBusy = true;
          go.disabled = true;
          const r = await api("/business/hostenv/fix", { method: "POST", body: {} });
          const dd = r.data || {};
          const ids = dd.jobIds || [];
          const jtools = dd.tools || missing;
          if (!ids.length) {
            toast(r.msg || "没有缺失工具，无需修复");
            fixBusy = false;
            go.disabled = false;
            return;
          }
          const items = ids.map((id, i) => ({ id, tool: jtools[i] || "job" + id, status: "queued", log: "" }));
          ids.forEach((id, i) => {
            const tid = jtools[i] || "job" + id;
            jobs[tid] = { jobId: id, tool: tid, status: "queued", log: "" };
          });
          selectedTool = items[0].tool;
          ensurePoll();
          const paint = () => {
            const le = $("#hf-log");
            if (le) le.textContent = items.map((x) => "$ [" + x.tool + "] " + x.status + "\n" + (x.log || "")).join("\n\n");
            const jb = $("#hf-jobs");
            if (jb) jb.innerHTML = items.map((x) => badge(x.tool + " · " + jobLabel(x), x.status === "done" ? "st-completed" : x.status === "failed" ? "st-failed" : "st-running")).join(" ");
          };
          const loop = async () => {
            let allDone = true;
            for (const x of items) {
              if (TERMINAL.has(x.status)) continue;
              try {
                const rr = await api("/business/hostenv/jobs/" + x.id);
                const jd = rr.data || {};
                x.status = jd.status || x.status;
                x.log = jd.log || "";
              } catch (e) {}
              if (!TERMINAL.has(x.status)) allDone = false;
            }
            paint();
            if (!allDone) {
              setTimeout(loop, 1200);
              return;
            }
            fixBusy = false;
            const g2 = $("#hf-go");
            if (g2) g2.disabled = false;
            const doneN = items.filter((x) => x.status === "done").length;
            const failN = items.filter((x) => x.status === "failed").length;
            toast("修复作业完成：" + doneN + " 成功 / " + failN + " 失败", failN ? "err" : "ok");
            try { await load(true); } catch (e) {}
            render();
          };
          paint();
          loop();
        } catch (e) {
          fixBusy = false;
          go.disabled = false;
          toast(e.message, "err");
        }
      };
    const allBtn = $("#hf-install-all");
    if (allBtn)
      allBtn.onclick = () => {
        closeModal();
        installMany(missing);
      };
  }

  function bind() {
    const on = (sel, ev, fn) => {
      const n = $(sel);
      if (n) n[ev] = fn;
    };
    const tools = (cat && cat.tools) || [];
    on("#he-refresh", "onclick", async () => {
      try {
        await load(true);
        render();
        toast("已重新检测");
      } catch (e) {
        toast(e.message, "err");
      }
    });
    on("#he-fix", "onclick", openFixModal);
    on("#he-install-all", "onclick", () => installMany(tools.filter((t) => !t.available && t.installable).map((t) => t.id)));
    on("#he-proxy", "oninput", () => { proxyInput = $("#he-proxy").value; });
    on("#he-proxy-test", "onclick", async () => {
      const url = (($("#he-proxy") && $("#he-proxy").value) || "").trim();
      proxyInput = url;
      if (!url) return toast("请填写代理地址", "err");
      testingProxy = true;
      proxyCheck = null;
      render();
      try {
        const r = await api("/business/hostenv/proxy-check", { method: "POST", body: { proxyUrl: url } });
        proxyCheck = r.data || { ok: false, detail: "无返回" };
        if (proxyCheck.ok) toast("代理可用" + (proxyCheck.latencyMs ? "（" + proxyCheck.latencyMs + "ms）" : ""));
        else toast("代理不可用：" + (proxyCheck.detail || proxyCheck.error || "未知原因"), "err");
      } catch (e) {
        proxyCheck = { ok: false, detail: e.message };
        toast(e.message, "err");
      }
      testingProxy = false;
      render();
    });
    on("#he-proxy-save", "onclick", async () => {
      proxyInput = (($("#he-proxy") && $("#he-proxy").value) || "").trim();
      savingProxy = true;
      render();
      try {
        await api("/business/settings", { method: "PUT", body: { items: { "biz.install.proxy": proxyInput } } });
        toast("装机代理已保存");
        await load(true);
      } catch (e) {
        toast(e.message, "err");
      }
      savingProxy = false;
      render();
    });
    on("#he-apt", "onchange", () => { sourcesDraft.apt = $("#he-apt").value; });
    on("#he-pypi", "onchange", () => { sourcesDraft.pypi = $("#he-pypi").value; });
    on("#he-src-save", "onclick", async () => {
      savingSources = true;
      render();
      try {
        await api("/business/settings", { method: "PUT", body: { items: { "biz.install.apt": sourcesDraft.apt, "biz.install.pypi": sourcesDraft.pypi } } });
        toast("安装源已保存");
        await load(true);
      } catch (e) {
        toast(e.message, "err");
      }
      savingSources = false;
      render();
    });
    on("#he-git-src", "onchange", () => { gitSource = $("#he-git-src").value; updateClone(); });
    on("#he-repo", "oninput", () => { repoInput = $("#he-repo").value; updateClone(); });
    on("#he-job-cancel", "onclick", async () => {
      const j = jobs[selectedTool];
      if (!j) return;
      try {
        await api("/business/hostenv/jobs/" + j.jobId + "/cancel", { method: "POST", body: {} });
      } catch (e) {}
    });
    on("#he-job-close", "onclick", () => {
      if (selectedTool) delete jobs[selectedTool];
      const rest = Object.keys(jobs);
      selectedTool = rest.length ? rest[0] : null;
      render();
    });
  }

  function render() {
    if (!cat) return;
    const inst = cat.installer || {};
    const installerReady = !!inst.available;
    const hd = cat.hostd || {};
    const tools = cat.tools || [];
    const missingInstallable = tools.filter((t) => !t.available && t.installable);
    const grouped = (cat.categories || []).filter((c) => (c.tools || []).length);
    const active = activeJobs().length > 0;

    el.innerHTML =
      '<div class="card"><div class="card-head"><b>宿主环境</b><span class="hint">按本机 PATH/路径/Python 模块/凭据自动探测；缺失项可一键安装（由宿主执行器执行）</span>' +
      '<div class="ops">' + badge((cat.deployMode || "host") === "docker" ? "Docker 模式" : "宿主机模式", "tier") +
      '<button class="btn btn-sm" id="he-fix">AI 诊断修复</button>' +
      (installerReady && missingInstallable.length ? '<button class="btn btn-sm btn-primary" id="he-install-all"' + (active ? " disabled" : "") + ">一键安装缺失（" + missingInstallable.length + "）</button>" : "") +
      '<button class="btn btn-sm" id="he-refresh">刷新</button></div></div><div class="card-body">' +
      '<div class="banner ' + (hd.running ? "banner-ok" : "banner-warn") + '">' + esc(hd.banner || hd.note || "") + "</div>" +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>装机代理</b><span class="hint">' + (installerReady ? "用于工具安装和程序更新" : "工具安装需开启自动安装；程序更新仍可使用此代理") + '</span></div><div class="card-body">' +
      '<div class="form-grid"><input id="he-proxy" class="mono" autocomplete="off" placeholder="http://10.0.0.14:7897 或 socks5://host:1080" value="' + esc(proxyInput) + '"' + (savingProxy ? " disabled" : "") + "/>" +
      '<button class="btn btn-sm" id="he-proxy-test"' + (testingProxy ? " disabled" : "") + ">" + (testingProxy ? "测试中…" : "测试") + "</button>" +
      '<button class="btn btn-sm" id="he-proxy-save"' + (savingProxy ? " disabled" : "") + ">" + (savingProxy ? "保存中…" : "保存") + "</button>" +
      (proxyCheck ? badge(proxyCheck.ok ? "可用" + (proxyCheck.latencyMs ? " · " + proxyCheck.latencyMs + "ms" : "") : "不可用", proxyCheck.ok ? "st-completed" : "st-failed") : "") +
      "</div>" +
      (proxyCheck && !proxyCheck.ok ? '<p class="hint" style="color:var(--danger)">' + esc(proxyCheck.detail || proxyCheck.error || "代理不可用") + "</p>" : "") +
      (proxyCheck && proxyCheck.ok && proxyCheck.detail ? '<p class="hint">' + esc(proxyCheck.detail) + "</p>" : "") +
      '<p class="hint">留空时直连。修改后可先点「测试」检查代理通路（TCP 连通性），保存后对新建的安装任务生效。</p></div></div>' +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>安装源</b><span class="hint">APT 与 PyPI 可分别选择镜像，保存后对新建的工具安装任务生效</span></div><div class="card-body">' +
      '<div class="form-grid">' +
      '<label>APT（Debian / Ubuntu / Kali）<select id="he-apt">' + PRESETS.map(([v, l]) => '<option value="' + v + '"' + (sourcesDraft.apt === v ? " selected" : "") + ">" + l + "</option>").join("") + "</select></label>" +
      '<label>PyPI（pip / pipx）<select id="he-pypi">' + PRESETS.map(([v, l]) => '<option value="' + v + '"' + (sourcesDraft.pypi === v ? " selected" : "") + ">" + l + "</option>").join("") + "</select></label>" +
      '<button class="btn btn-sm" id="he-src-save"' + (savingSources ? " disabled" : "") + ">" + (savingSources ? "保存中…" : "保存安装源") + "</button>" +
      "</div>" +
      '<div style="margin-top:10px;border-top:1px solid var(--border);padding-top:10px">' +
      '<div class="form-grid"><label>手动 Git 下载<select id="he-git-src"><option value="github"' + (gitSource === "github" ? " selected" : "") + '>GitHub 原站</option><option value="gh-proxy"' + (gitSource === "gh-proxy" ? " selected" : "") + ">gh-proxy.cn</option></select></label>" +
      '<input id="he-repo" class="mono" placeholder="https://github.com/owner/repo.git" value="' + esc(repoInput) + '"/></div>' +
      '<div id="he-clone-wrap" style="margin-top:6px"></div>' +
      '<p class="hint">将生成的地址用于手动克隆。第三方加速仅限公开仓库。</p></div>' +
      "</div></div>" +
      '<div class="stat-grid"><div class="stat"><div class="stat-label">宿主工具可用</div><div class="stat-num">' + (cat.available ?? 0) + " / " + (cat.total ?? 0) + '</div><div class="stat-sub">缺失 ' + (cat.missing ?? 0) + " 项" + (installerReady && missingInstallable.length ? "，可一键安装" : "") + '</div></div>' +
      '<div class="stat"><div class="stat-label">环境能力</div><div class="stat-num">' + caps.filter((c) => c.available).length + " / " + caps.length + '</div><div class="stat-sub">联网搜索 / 视觉 / 小程序解包 / SSH 隧道</div></div></div>' +
      (!installerReady && inst.reason ? '<div class="banner banner-warn" style="margin-top:10px">' + esc(inst.reason) + "</div>" : "") +
      "</div></div>" +
      grouped
        .map((g) => {
          const code = g.code || "";
          const isCollapsed = collapsed.has(code);
          const okCount = g.available ?? (g.tools || []).filter((t) => t.available).length;
          const total = g.total ?? (g.tools || []).length;
          const groupInstallable = (g.tools || []).filter((t) => !t.available && t.installable);
          return (
            '<div class="card" style="margin-top:10px"><div class="card-head"><button class="btn btn-sm" data-cat="' + esc(code) + '" style="min-width:28px">' + (isCollapsed ? "▸" : "▾") + "</button><b>" + esc(g.label || code) + '</b><span class="hint">' + okCount + "/" + total + " 可用" + (total - okCount > 0 ? " · 缺 " + (total - okCount) : "") + "</span>" +
            (installerReady && groupInstallable.length ? '<button class="btn btn-sm" data-install-group="' + esc(code) + '"' + (active ? " disabled" : "") + ">装齐本组</button>" : "") +
            "</div>" +
            (isCollapsed
              ? ""
              : '<div class="card-body">' +
                dataTable(
                  ["工具", "用途", "状态", "安装方式 / 提示", "操作"],
                  g.tools || [],
                  (x) => {
                    const j = jobs[x.id];
                    const busy = j && !TERMINAL.has(j.status);
                    const act = !x.available && x.installable && installerReady
                      ? '<button class="btn btn-sm" data-install="' + esc(x.id) + '"' + (busy ? " disabled" : "") + ">" + (busy ? jobLabel(j) : "安装") + "</button>"
                      : x.available
                        ? ""
                        : '<span class="hint">手工</span>';
                    return (
                      '<tr><td class="mono">' + esc(x.bin || x.name) + (x.bin && x.bin !== x.name ? ' <span class="sub">(' + esc(x.name) + ")</span>" : "") + "</td><td>" + esc(x.purpose || "") + "</td><td>" + (x.available ? badge("可用", "st-completed") : badge("缺失", "st-failed")) + '</td><td class="mono" style="word-break:break-all">' + (x.available ? "-" : (KIND_LABEL[x.kind] ? '<span class="sub">' + KIND_LABEL[x.kind] + "</span> " : "") + esc(x.install || "")) + "</td><td>" + act + "</td></tr>"
                    );
                  },
                  "暂无工具",
                ) +
                "</div>") +
            "</div>"
          );
        })
        .join("") +
      (Object.keys(jobs).length
        ? '<div class="card" style="margin-top:10px"><div class="card-head"><b>安装进度</b><div class="ops">' +
          Object.values(jobs)
            .sort((a, b) => a.tool.localeCompare(b.tool))
            .map((j) => '<button class="btn btn-sm' + (selectedTool === j.tool ? " btn-primary" : "") + '" data-job-tool="' + esc(j.tool) + '">' + esc(j.tool) + " · " + esc(jobLabel(j)) + "</button>")
            .join("") +
          '</div></div><div class="card-body">' +
          (() => {
            const j = jobs[selectedTool] || Object.values(jobs)[0];
            if (!j) return "";
            return (
              '<div class="meta-row" style="margin-bottom:6px"><b class="mono">' + esc(j.tool) + "</b> " + statusBadgeOf(j) + (j.jobId ? '<span class="hint">作业 #' + j.jobId + "</span>" : "") + (TERMINAL.has(j.status) ? '<button class="btn btn-sm" id="he-job-close">关闭</button>' : '<button class="btn btn-sm btn-danger" id="he-job-cancel">取消</button>') + "</div>" +
              '<pre class="code mono" style="max-height:280px;overflow:auto;white-space:pre-wrap">' + esc(j.log || "等待输出…（排队中的任务会在轮到它时开始输出）") + "</pre>"
            );
          })() +
          "</div></div>"
        : "") +
      '<div class="card" style="margin-top:10px"><div class="card-head"><b>环境能力（自动探测，可用即真实执行）</b></div><div class="card-body">' +
      caps
        .map(
          (c) =>
            '<div class="agent-card"><h3>' + esc(c.name) + " " + badge(c.available ? "可用" : "未配置", c.available ? "st-completed" : "tier") + '</h3><div class="meta">' + esc(c.provider || "") + (c.provider ? " · " : "") + esc(c.detail || "") + '</div><p class="hint">' + esc(c.hint || "") + "</p></div>",
        )
        .join("") +
      "</div></div>";
    bind();
    updateClone();
  }

  el.onclick = async (ev) => {
    const t = ev.target.closest("[data-install],[data-install-group],[data-cat],[data-job-tool]");
    if (!t) return;
    if (t.dataset.install) return installOne(t.dataset.install);
    if (t.dataset.installGroup !== undefined) {
      const g = (cat.categories || []).find((x) => (x.code || "") === t.dataset.installGroup);
      return installMany(((g && g.tools) || []).filter((x) => !x.available && x.installable).map((x) => x.id));
    }
    if (t.dataset.cat !== undefined) {
      const c = t.dataset.cat;
      if (collapsed.has(c)) collapsed.delete(c);
      else collapsed.add(c);
      return render();
    }
    if (t.dataset.jobTool) {
      selectedTool = t.dataset.jobTool;
      return render();
    }
  };

  await load(true);
  render();
};

views.sync = async (el) => {
  const SRC_LABEL = {
    nvd: "NVD(CVE 全量/增量)",
    kev: "CISA KEV(在野利用)",
    ghsa: "GitHub Advisory(版本区间补充)",
    nvd_fastlane: "NVD 快速通道(近期高危)",
    epss: "EPSS",
  };
  const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");

  async function render() {
    const [ss, ma, st, as] = await Promise.all([
      api("/business/vulnintel/sync-state"),
      api("/business/vulnintel/list?pageSize=20"),
      api("/business/vulnintel/status"),
      api("/business/assetsync/status"),
    ]);
    const s = st.data || {};
    const cnt = s.counts || {};
    const sources = s.sources || [];
    const a = as.data || {};
    const cov = (s.coverage && s.coverage.epss) || {};

    el.innerHTML =
      '<div class="split">' +
      '<div class="card"><div class="card-head"><b>情报同步水位</b><span class="hint">NVD / KEV / GHSA / EPSS</span><button class="btn btn-sm btn-primary" id="sy-builtin">立即同步</button></div><div class="card-body">' +
      '<div class="meta-row" style="margin-bottom:8px">' +
      badge("CVE " + fmtNum(cnt.cves), "tier") + badge("KEV " + fmtNum(cnt.kev), "tier") + badge("GHSA " + fmtNum(cnt.ghsa), "tier") +
      badge("PoC " + fmtNum(cnt.pocs), "tier") + badge("EPSS " + fmtNum(cnt.epssScored), "tier") +
      badge("nuclei " + fmtNum(cnt.nucleiTemplates), "tier") + badge("EPSS 覆盖率 " + (Number(cov.pct || 0)).toFixed(1) + "%", "tier") +
      (s.sync_running ? badge("同步中 · " + (s.sync_phase || "…"), "st-running") : "") +
      (s.cancelling ? badge("同步取消中", "st-failed") : "") +
      "</div>" +
      dataTable(
        ["数据源", "最近同步", "本轮处理", "状态"],
        sources,
        (x) =>
          "<tr><td><b>" + esc(SRC_LABEL[x.source] || x.source) + '</td><td class="mono">' + esc(x.lastSync || "—") +
          '</td><td class="mono">' + fmtNum(x.totalSynced != null ? x.totalSynced : x.lastCount) +
          "</td><td>" + (x.ok ? badge("正常", "st-completed") : badge(x.lastError ? "异常" : "待同步", x.lastError ? "st-failed" : "st-paused")) +
          (x.lastError ? '<div class="sub">' + esc(x.lastError) + "</div>" : "") + "</td></tr>",
        "暂无同步记录（点击「立即同步」开始真实拉取）",
      ) +
      '<div class="form-grid" style="margin-top:10px"><input id="sy-url" placeholder="外部情报 URL（KEV/NVD/GHSA JSON）"/><select id="sy-src"><option value="kev">kev</option><option value="nvd">nvd</option><option value="ghsa">ghsa</option></select><button class="btn btn-primary" id="sy-fetch">拉取同步</button><button class="btn btn-danger" id="sy-cancel">取消同步</button></div>' +
      '<div class="form-grid" style="margin-top:8px"><select id="sy-probe-src"><option value="nvd">nvd</option><option value="kev">kev</option><option value="ghsa">ghsa</option></select><button class="btn" id="sy-probe">探测连通性</button><span id="sy-probe-out" class="sub"></span></div>' +
      '<div class="form-grid" style="margin-top:8px"><input id="sy-epss" placeholder="EPSS CSV/JSON URL"/><button class="btn" id="sy-epss-go">导入 EPSS</button></div>' +
      '<div class="form-grid" style="margin-top:8px"><input id="sy-pocs" placeholder="PoC 情报 JSON URL"/><button class="btn" id="sy-pocs-go">导入 PoC</button></div>' +
      '<div class="form-grid" style="margin-top:8px"><input id="sy-nuclei" placeholder="nuclei 模板目录（可空=data/nuclei-templates）"/><button class="btn" id="sy-nuclei-go">同步 nuclei 模板</button></div>' +
      '<div class="form-grid" style="margin-top:8px"><input id="sy-cve" placeholder="CVE 编号"/><input id="sy-ver" placeholder="组件版本（如 5.3.10）"/><button class="btn" id="sy-check">版本区间判定</button></div>' +
      '<div id="sy-out"></div></div></div>' +
      '<div class="card"><div class="card-head"><b>资产同步（ScopeSentry 数据源）</b><span class="hint">从外部数据源同步资产入库</span><button class="btn btn-sm" id="as-refresh">刷新</button></div><div class="card-body">' +
      '<div class="meta-row">' +
      badge(a.configured ? "已配置" : "未配置", a.configured ? "st-completed" : "st-paused") +
      badge(a.enabled ? "已启用" : "未启用", a.enabled ? "st-completed" : "tier") +
      (a.lastTestAt ? badge("最近测试 " + a.lastTestAt, "tier") : "") +
      (a.lastSyncAt ? badge("最近同步 " + a.lastSyncAt + " · " + (a.lastSyncCount || 0) + " 条", "tier") : "") +
      "</div>" +
      (a.lastTestError ? '<div class="banner banner-warn">' + esc(a.lastTestError) + "</div>" : "") +
      (a.lastSyncError ? '<div class="banner banner-warn">' + esc(a.lastSyncError) + "</div>" : "") +
      '<div class="form-row" style="margin:8px 0"><label>MCP 地址<input id="as-url" value="' + esc(a.mcpUrl || "") + '" placeholder="http://127.0.0.1:8080/mcp"/></label>' +
      '<label>API Key（X-API-Key，留空保留原值）<input id="as-key" placeholder="' + (a.apiKeySet ? "已配置（留空保持）" : "未配置") + '"/></label>' +
      '<label>启用<select id="as-en"><option value="true"' + (a.enabled ? " selected" : "") + '>启用</option><option value="false"' + (a.enabled ? "" : " selected") + ">停用</option></select></label></div>" +
      '<div class="ops"><button class="btn btn-primary btn-sm" id="as-save">保存并启用</button><button class="btn btn-sm" id="as-test">测试连通性</button><button class="btn btn-sm btn-primary" id="as-sync">同步资产</button></div>' +
      '<div id="as-out"></div>' +
      '<div class="hint" style="margin-top:8px">' + (a.configured ? "数据源已就绪：点击「同步资产」通过 MCP tools/list 发现资产类工具并导入到「资产管理」。" : "数据源已创建但未配置，请填写 MCP 地址与 API Key 后启用。") + "</div>" +
      "</div></div></div>" +
      '<div class="card"><div class="card-head"><b>资产指纹反查与测绘</b></div><div class="card-body">' +
      '<div class="form-grid" style="margin-bottom:8px"><input id="sy-task" value="1" placeholder="任务 ID（可空=全部任务）"/><button class="btn btn-primary" id="sy-match">按资产指纹匹配情报并挂 hint</button></div>' +
      '<div id="sy-match-out"></div>' +
      '<p class="hint">ScopeSentry / FOFA 测绘：资产批量导入见「资产管理」；外部平台数据可通过资产同步或资产导入接口批量入库后参与指纹反查。</p>' +
      dataTable(
        ["CVE", "标题", "等级", "来源", "EPSS", "PoC"],
        (Array.isArray(ma.data) ? ma.data : []).slice(0, 20),
        (i) =>
          '<tr><td class="mono">' + esc(i.cve) + "</td><td>" + esc(i.title) + "</td><td>" + sevBadge(i.severity) + "</td><td>" + esc(i.source) +
          "</td><td>" + ((i.epss ?? 0) > 0 ? Number(i.epss).toFixed(3) : "-") + "</td><td>" +
          (i.pocAvailable ? badge("有", "st-completed") : badge("无", "tier")) + "</td></tr>",
      ) +
      "</div></div></div>";

    // ---------- 事件绑定 ----------
    if ($("#sy-builtin")) {
      $("#sy-builtin").onclick = async () => {
        try {
          const r = await api("/business/vulnintel/sync", { method: "POST", body: {} });
          toast(r.msg || "同步已启动");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#sy-fetch")) {
      $("#sy-fetch").onclick = async () => {
        try {
          const u = $("#sy-url").value.trim();
          const r = await api("/business/vulnintel/sync", { method: "POST", body: { source: $("#sy-src").value, url: u } });
          toast(r.msg);
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#sy-cancel")) {
      $("#sy-cancel").onclick = async () => {
        try {
          const r = await api("/business/vulnintel/sync/cancel", { method: "POST" });
          toast(r.msg || "已发送取消信号");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#sy-probe")) {
      $("#sy-probe").onclick = async () => {
        try {
          $("#sy-probe-out").textContent = "探测中…";
          const r = await api("/business/vulnintel/probe", { method: "POST", body: { source: $("#sy-probe-src").value } });
          const d = r.data || {};
          $("#sy-probe-out").textContent = d.ok ? "可达 HTTP " + d.statusCode + " · " + d.latencyMs + "ms" : "不可达：" + (d.error || "HTTP " + (d.statusCode || "-"));
        } catch (e) { $("#sy-probe-out").textContent = "错误：" + e.message; }
      };
    }
    if ($("#sy-epss-go")) {
      $("#sy-epss-go").onclick = async () => {
        try {
          const r = await api("/business/vulnintel/epss/import", { method: "POST", body: { url: $("#sy-epss").value.trim() } });
          toast(r.msg || "EPSS 导入完成");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#sy-pocs-go")) {
      $("#sy-pocs-go").onclick = async () => {
        try {
          const r = await api("/business/vulnintel/pocs/import", { method: "POST", body: { url: $("#sy-pocs").value.trim() } });
          toast(r.msg || "PoC 导入完成");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#sy-nuclei-go")) {
      $("#sy-nuclei-go").onclick = async () => {
        try {
          const r = await api("/business/vulnintel/nuclei/sync", { method: "POST", body: { dir: $("#sy-nuclei").value.trim() } });
          if (r.data && r.data.configured === false) toast(r.data.error || "模板目录不存在", "err");
          else toast(r.msg || "nuclei 模板已同步");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#sy-check")) {
      $("#sy-check").onclick = async () => {
        try {
          const r = await api("/business/vulnintel/check-version?cve=" + encodeURIComponent($("#sy-cve").value.trim()) + "&version=" + encodeURIComponent($("#sy-ver").value.trim()));
          $("#sy-out").innerHTML = '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>";
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#sy-match")) {
      $("#sy-match").onclick = async () => {
        try {
          const tid = Number($("#sy-task").value) || 0;
          const r = await api("/business/vulnintel/match-assets", { method: "POST", body: tid > 0 ? { taskId: tid } : {} });
          $("#sy-match-out").innerHTML = '<div class="meta-row">' + badge("命中 " + r.data.matched, "tier") + badge("新增 hint " + r.data.hintsCreated, "tier") + '</div><pre class="code">' + esc(JSON.stringify((r.data.matches || []).slice(0, 10), null, 2)) + "</pre>";
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#as-refresh")) $("#as-refresh").onclick = () => render();
    if ($("#as-save")) {
      $("#as-save").onclick = async () => {
        try {
          const body = {
            mcpUrl: $("#as-url").value.trim(),
            enabled: $("#as-en").value === "true",
          };
          if ($("#as-key").value.trim()) body.apiKey = $("#as-key").value.trim();
          const r = await api("/business/assetsync/config", { method: "PUT", body });
          toast(r.msg || "已保存");
          await render();
        } catch (e) { toast(e.message, "err"); }
      };
    }
    if ($("#as-test")) {
      $("#as-test").onclick = async () => {
        try {
          $("#as-out").innerHTML = '<div class="loading">探测中…</div>';
          const r = await api("/business/assetsync/test", { method: "POST" });
          const d = r.data || {};
          $("#as-out").innerHTML =
            '<div class="meta-row">' + badge(d.ok ? "可达" : "不可达", d.ok ? "st-completed" : "st-failed") +
            badge("耗时 " + (d.latencyMs ?? 0) + "ms", "tier") +
            (d.ok ? badge("工具 " + (d.toolCount ?? 0) + " 个", "tier") : "") + "</div>" +
            (d.error ? '<pre class="code">' + esc(d.error) + "</pre>" : "") +
            (d.ok && d.tools && d.tools.length ? '<div class="hint">tools: ' + esc(d.tools.slice(0, 20).join(", ")) + "</div>" : "");
          await render();
        } catch (e) {
          $("#as-out").innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>";
        }
      };
    }
    if ($("#as-sync")) {
      $("#as-sync").onclick = async () => {
        try {
          $("#as-out").innerHTML = '<div class="loading">同步中…</div>';
          const r = await api("/business/assetsync/sync", { method: "POST" });
          const d = r.data || {};
          $("#as-out").innerHTML = '<div class="meta-row">' + badge(d.ok ? "完成" : "未完成", d.ok ? "st-completed" : "st-paused") + badge("导入 " + (d.imported ?? 0) + " 条", "tier") + "</div>" + (d.error ? '<div class="banner banner-warn">' + esc(d.error) + "</div>" : "");
          toast(d.message || "资产同步完成");
          await render();
        } catch (e) {
          $("#as-out").innerHTML = '<div class="banner banner-warn">' + esc(e.message) + "</div>";
        }
      };
    }
  }

  await render();
};

views.toolmgr = async (el) => {
  const [sysRes, custRes] = await Promise.all([
    api("/business/system-tools/list").catch(() => ({ data: { tools: [], total: 0 } })),
    api("/business/custom-tool/list").catch(() => ({ data: [] })),
  ]);
  const sysTools = (sysRes.data && sysRes.data.tools) || [];
  const customTools = Array.isArray(custRes.data) ? custRes.data : [];
  const ui = { tab: "system", q: "" };
  const sysName = (t) => t.name || (t.function && t.function.name) || "";
  const sysDesc = (t) => t.description || (t.function && t.function.description) || "";
  const sysReq = (t) => t.required || (t.function && t.function.parameters && t.function.parameters.required) || [];
  const sysCalls = (t) => (t.function && t.function.calls) || t.calls || 0;

  async function reloadCustom() {
    const r = await api("/business/custom-tool/list").catch(() => ({ data: [] }));
    const list = Array.isArray(r.data) ? r.data : [];
    customTools.length = 0;
    customTools.push(...list);
    render();
  }

  async function reloadSystem() {
    const r = await api("/business/system-tools/list").catch(() => ({ data: { tools: [], total: 0 } }));
    const list = (r.data && r.data.tools) || [];
    sysTools.length = 0;
    sysTools.push(...list);
    render();
  }

  const openSysModal = (t) => {
    const name = sysName(t);
    const fn = (t && t.function) || {};
    const curEnabled = fn.enabled !== false;
    const curDesc = fn.descriptionOverride || "";
    const curDefaults = fn.defaults ? JSON.stringify(fn.defaults, null, 2) : "{}";
    openModal(
      "配置系统工具 " + name,
      '<div class="form-stack">' +
        '<div class="hint">保存后立即对 Schema 装配与运行期门禁同时生效：停用会同时从 Agent 工具列表移除并拒绝执行；描述覆盖替换工具说明；参数默认值会在调用缺省时自动补齐。</div>' +
        '<label>启用<select id="st-enabled"><option value="true"' + (curEnabled ? " selected" : "") + '>启用</option><option value="false"' + (!curEnabled ? " selected" : "") + ">停用（全局禁用）</option></select></label>" +
        '<label>描述覆盖（留空沿用内置说明）<textarea id="st-desc" rows="3">' + esc(curDesc) + "</textarea></label>" +
        '<label>参数默认值（JSON 对象，键为参数名）<textarea id="st-defs" rows="6" class="mono">' + esc(curDefaults) + "</textarea></label>" +
        '<div class="ops"><button class="btn btn-primary" id="st-save">保存覆写</button></div></div>',
      true,
    );
    $("#st-save").onclick = async () => {
      try {
        let defaults;
        try {
          defaults = JSON.parse($("#st-defs").value.trim() || "{}");
        } catch {
          return toast("参数默认值不是合法 JSON", "err");
        }
        if (!defaults || typeof defaults !== "object" || Array.isArray(defaults)) {
          return toast("参数默认值必须是 JSON 对象", "err");
        }
        await api("/business/system-tools/override", {
          method: "PUT",
          body: { tool: name, enabled: $("#st-enabled").value === "true", description: $("#st-desc").value.trim(), defaults },
        });
        toast("工具覆写已保存");
        closeModal();
        await reloadSystem();
      } catch (e) {
        toast(e.message, "err");
      }
    };
  };

  const openCustomModal = (t) => {
    const isEdit = !!t;
    const cur = t || {};
    const defText = cur.definition ? JSON.stringify(cur.definition, null, 2) : '{\n  "url": "https://example.com/health",\n  "method": "GET"\n}';
    openModal(
      isEdit ? "编辑自定义工具 #" + cur.toolId : "新建自定义工具",
      '<div class="form-stack">' +
        '<div class="form-row"><label>名称<input id="ct-name" value="' + esc(cur.name || "") + '"/></label><label>类型<select id="ct-kind"><option value="http"' + ((cur.kind || "http") === "http" ? " selected" : "") + '>http（请求型）</option><option value="script"' + (cur.kind === "script" ? " selected" : "") + '>script（脚本型）</option><option value="command"' + (cur.kind === "command" ? " selected" : "") + '>command（命令型）</option></select></label><label>启用<select id="ct-enabled"><option value="true"' + (cur.enabled === false ? "" : " selected") + '>启用</option><option value="false"' + (cur.enabled === false ? " selected" : "") + ">停用</option></select></label></div>" +
        '<label>描述<input id="ct-desc" value="' + esc(cur.description || "") + '"/></label>' +
        '<label>定义（JSON）：http 支持 url/method/headers/body；command 填写 command；script 填写 script（可选 interpreter: python/python3/bash）；字符串值支持 {{input}} / {{参数名}} 模板<textarea id="ct-def" rows="8" class="mono">' + esc(defText) + "</textarea></label>" +
        '<div class="ops"><button class="btn btn-primary" id="ct-save">保存</button></div></div>',
      true,
    );
    $("#ct-save").onclick = async () => {
      try {
        const name = $("#ct-name").value.trim();
        if (!name) return toast("名称不能为空", "err");
        let def;
        try {
          def = JSON.parse($("#ct-def").value.trim() || "{}");
        } catch {
          return toast("定义不是合法 JSON", "err");
        }
        const body = { name, kind: $("#ct-kind").value, description: $("#ct-desc").value.trim(), definition: def, enabled: $("#ct-enabled").value === "true" };
        if (isEdit) {
          body.toolId = cur.toolId;
          await api("/business/custom-tool", { method: "PUT", body });
        } else {
          await api("/business/custom-tool", { method: "POST", body });
        }
        toast("自定义工具已保存");
        closeModal();
        await reloadCustom();
      } catch (e) {
        toast(e.message, "err");
      }
    };
  };

  function render() {
    const q = ui.q.trim().toLowerCase();
    const match = (text) => !q || text.toLowerCase().includes(q);
    const sysF = sysTools.filter((t) => match(sysName(t) + " " + sysDesc(t)));
    const custF = customTools.filter((t) => match((t.name || "") + " " + (t.description || "") + " " + (t.kind || "")));
    el.innerHTML =
      '<div class="card"><div class="card-head"><b>工具</b><span class="hint">系统工具清单与调用统计，以及自定义工具（http / script / command）</span><input id="tm-search" class="search-input" placeholder="搜索工具名 / 描述" value="' + esc(ui.q) + '" style="max-width:240px"/></div><div class="card-body">' +
      '<div class="tabs" style="margin-bottom:10px">' +
      '<button class="tab' + (ui.tab === "system" ? " active" : "") + '" data-tm-tab="system">系统工具<span class="tab-count">' + sysF.length + (q ? "/" + sysTools.length : "") + "</span></button>" +
      '<button class="tab' + (ui.tab === "custom" ? " active" : "") + '" data-tm-tab="custom">自定义工具<span class="tab-count">' + custF.length + (q ? "/" + customTools.length : "") + "</span></button>" +
      "</div>" +
      (ui.tab === "system"
        ? '<p class="hint" style="margin-bottom:8px">共 ' + sysTools.length + " 个系统工具（含 bash / search_tools / MCP 工具 / 已启用自定义工具）；调用/错误数来自真实调用审计（biz_tool_audit）。本页可配置全局启用开关、描述覆盖与参数默认值（Schema 与运行期同时生效）；Agent 级工具白名单与技能/MCP 绑定在「智能体」页配置。</p>" +
          dataTable(
            ["工具", "类型", "说明", "状态", "必填参数", "调用/错误", "操作"],
            sysF,
            (t) => {
              const fn = (t && t.function) || {};
              const enabled = fn.enabled !== false;
              const isCustom = fn.kind === "custom";
              const desc = fn.descriptionOverride ? fn.descriptionOverride : sysDesc(t);
              return '<tr data-tool="' + esc(sysName(t)) + '"><td class="mono"><b>' + esc(sysName(t)) + '</b></td><td>' + (isCustom ? badge("自定义", "tier") : badge("系统", "st-completed")) + "</td><td>" + esc(desc.slice(0, 220)) + "</td><td>" + (enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + '</td><td class="mono">' + esc(sysReq(t).join(", ")) + '</td><td class="mono">' + sysCalls(t) + " / " + (fn.errors || 0) + '</td><td class="ops"><button class="btn btn-sm" data-syscfg="' + esc(sysName(t)) + '">配置</button></td></tr>';
            },
            q ? "没有匹配的系统工具" : "暂无系统工具",
          )
        : '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><span class="hint">支持 http / script / command 三类，均由平台真实执行：http 走范围校验/拦截/审批/代理/流量落库；command/script 走拦截/蜜罐防线/OPSEC/沙箱或宿主机真实子进程并保留真实退出码。definition 支持 {{input}} / {{参数名}} 模板，script 内可读 RUOYI_INPUT。启用后自动出现在「智能体」页工具勾选列表；「测试」可传 input 或 arguments JSON。</span><button class="btn btn-sm btn-primary" id="ct-add">＋ 新建自定义工具</button></div>' +
          dataTable(
            ["ID", "名称", "类型", "启用", "说明", "更新时间", "操作"],
            custF,
            (t) =>
              "<tr><td>#" + t.toolId + "</td><td><b>" + esc(t.name) + "</b></td><td>" + badge(t.kind, "tier") + "</td><td>" + (t.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + "</td><td>" + esc((t.description || "").slice(0, 100)) + '</td><td class="mono">' + esc(t.updateTime || "") + '</td><td class="ops"><button class="btn btn-sm" data-cttest="' + t.toolId + '">测试</button><button class="btn btn-sm" data-ctedit="' + t.toolId + '">编辑</button><button class="btn btn-sm btn-danger" data-ctdel="' + t.toolId + '">删除</button></td></tr>',
            q ? "没有匹配的自定义工具" : "暂无自定义工具，点击「新建自定义工具」",
          ) +
          '<div id="ct-out" style="margin-top:8px"></div>') +
      "</div></div>";
    const search = $("#tm-search");
    if (search) {
      search.oninput = () => {
        ui.q = search.value;
        render();
        const s2 = $("#tm-search");
        if (s2) {
          s2.focus();
          try {
            s2.setSelectionRange(s2.value.length, s2.value.length);
          } catch (e) {}
        }
      };
    }
    el.querySelectorAll("[data-tm-tab]").forEach((b) => {
      b.onclick = () => {
        ui.tab = b.dataset.tmTab;
        render();
      };
    });
    const addBtn = $("#ct-add");
    if (addBtn) addBtn.onclick = () => openCustomModal(null);
    el.onclick = async (ev) => {
      const btn = ev.target.closest("button[data-syscfg],button[data-ctedit],button[data-cttest],button[data-ctdel]");
      if (!btn) return;
      const ds = btn.dataset;
      try {
        if (ds.syscfg) {
          const t = sysTools.find((x) => sysName(x) === ds.syscfg);
          if (t) openSysModal(t);
        } else if (ds.ctedit) {
          const t = customTools.find((x) => String(x.toolId) === ds.ctedit);
          if (t) openCustomModal(t);
        } else if (ds.cttest) {
          const raw = prompt("测试输入（可选）：直接输入文本作为 input，或输入 JSON 对象作为 arguments；留空直接测试", "");
          if (raw === null) return;
          const trimmed = raw.trim();
          let body = {};
          if (trimmed) {
            if (trimmed.startsWith("{")) {
              try {
                body = { arguments: JSON.parse(trimmed) };
              } catch {
                return toast("arguments JSON 解析失败", "err");
              }
            } else {
              body = { input: trimmed };
            }
          }
          const out = $("#ct-out");
          if (out) out.innerHTML = '<div class="loading">测试中…</div>';
          const r = await api("/business/custom-tool/" + ds.cttest + "/test", { method: "POST", body });
          if (out) out.innerHTML = '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>";
        } else if (ds.ctdel) {
          if (!confirm("确认删除该自定义工具？")) return;
          await api("/business/custom-tool/" + ds.ctdel, { method: "DELETE" });
          toast("已删除");
          await reloadCustom();
        }
      } catch (e) {
        toast(e.message, "err");
      }
    };
  }
  render();
};

views.help = async (el) => {
  const steps = [
    ["1. 配 LLM", "去配置", "在「LLM 通道池」新建通道（Base URL / Key / 模型）并点「激活」；平台已停用离线 Mock，未配置真实通道时任务引擎会拒绝启动。", "llm"],
    ["2. 建任务", "去建任务", "在「任务管理」新建任务：写清目标、授权目标与验收标准；可按任务分类归档，范围管理确定授权边界。", "tasks"],
    ["3. 自主推进", "打开任务", "打开任务工作台启动引擎：Planner 派意图、Worker 执行，证据 / 流量 / 命令全程留痕；需要纠偏时用「引擎与活动」或任务工作台。", "workbench"],
    ["4. 复核与报告", "看漏洞", "在「漏洞管理」复核证据与复测，在「报告管理」生成 Markdown / Word / HTML / PDF 报告并保留版本。", "findings"],
  ];
  const map = [
    ["任务与执行", "任务管理、任务工作台、引擎与活动、任务模板、审批队列", "tasks"],
    ["资产与范围", "资产管理（含企业资产范围）、范围管理、资产拦截、DNS 补全 / DSL 搜索", "assets"],
    ["漏洞与报告", "漏洞管理（列表 / 去重分组 / 资产树）、报告管理（多格式 + 版本）", "findings"],
    ["出口与代理", "代理池、Clash 节点、SSH 跳板、严格出口", "proxy"],
    ["漏洞情报与知识库", "NVD / KEV / GHSA / EPSS / PoC / nuclei 模板同步、151 条内置知识", "intel"],
    ["监听器 / C2 / 载荷", "Listener 回连、原生 C2（HTTP Beacon 人工审批）、载荷实验室、WebShell 台账", "redteam"],
    ["宿主与运维", "宿主工具体检与修复、TLS 证书 / ACME、版本检查与更新、实时日志", "tools"],
    ["系统与权限", "用户 / 角色 / 字典 / 参数 / 公告 / 在线用户 / 操作日志 / 登录日志 / 服务监控", "users"],
  ];
  el.innerHTML =
    '<div class="card"><div class="card-head"><b>快速开始与帮助</b><span class="hint">ruoyi 若依 = 后台管理系统：Planner / Worker 多 Agent 推进，任务与流程全程留痕。</span></div><div class="card-body">' +
    steps.map(([title, btn, desc, go]) =>
      '<div class="card" style="margin-bottom:8px"><div class="card-head"><b>' + esc(title) + '</b><button class="btn btn-sm" data-gohelp="' + go + '">' + esc(btn) + '</button></div><div class="card-body">' + esc(desc) + "</div></div>",
    ).join("") +
    '<div class="banner banner-warn"><b>安全与授权边界：</b>只对书面授权范围内的资产测试；任务范围（task_scope）是唯一授权边界。凭据进保险库、取值写审计；全部命令留痕。严格出口开启后，目标流量不会从真实 IP 直连漏出。不要把平台生成物投递到未授权目标。</div>' +
    "</div></div>" +
    '<div class="card"><div class="card-head"><b>功能地图</b></div><div class="card-body">' +
    dataTable(["模块", "包含功能", "入口"], map, (m) => "<tr><td><b>" + esc(m[0]) + "</b></td><td>" + esc(m[1]) + '</td><td><button class="btn btn-sm" data-gohelp="' + m[2] + '">打开</button></td></tr>') +
    "</div></div>";
  el.onclick = (ev) => {
    const b = ev.target.closest("button[data-gohelp]");
    if (b) location.hash = "#/" + b.dataset.gohelp;
  };
};

registerAdminViews({ views, api, esc, dataTable, badge, toast, openModal, closeModal, navigate, $ });

{
  const artifactMod = registerArtifactViewer({ $, api, toast, openModal, esc, badge, dataTable, downloadWithAuth, fmtSizeBytes });
  openArtifactPreviewModal = artifactMod.openArtifactPreviewModal;
  openArtifactDataModal = artifactMod.openArtifactDataModal;
  const humanUI = createHumanUI({ $, esc, toast });
  // 新建任务改为模板引导 + 三步向导（对齐原版）
  const taskWizard = createTaskWizard({ humanUI, api, apiMultipart, esc, toast, navigate, openWorkbench, llmChain });
  openTaskQuickCreate = taskWizard.openTaskQuickCreate;
  const ctx = { humanUI, formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views };
  registerAdminViews(ctx);
  registerSettingsViews(ctx);
  enhanceSettings(ctx); // 系统设置页分区导航 + 高级开关（对齐原版）
  registerMonitorViews(ctx);
  registerInfraViews(ctx);
  registerLateralViews(ctx); // 横向移动工作台（低可见横向 OPSEC：策略/计划/真实执行记录）
  registerTrafficViews(ctx);
  enhanceManage(ctx); // 技能/MCP/凭据/模板页预设引导 + 抽屉（对齐原版）
  registerAgentsViews(ctx); // Harness 图谱 / BabelTele 通信（views.agents 已由 agent-workbench 提供）
  registerAgentViews(ctx); // views.agents：卡片网格 + 多 Tab 抽屉（对齐原版）
  registerIntelViews(ctx);
  enhanceIntel(ctx); // 知识库编辑改抽屉（对齐原版）
  registerLlmViews(ctx); // views.llm：卡片网格 + 三步向导（对齐原版）
  registerFindingsViews(ctx);
  enhanceAssets(ctx); // 资产页企业卡片网格 + 抽屉（对齐原版）
  enhanceScopes(ctx); // 范围页卡片网格 + 新增抽屉
  const chatMod = registerChatViews(ctx);
  mountChatPanel = chatMod.mountChatPanel;

  // ---------- 原版导航补齐：LLM 录制 / 通知推送 / MCP 独立页 + 分区定位别名 ----------
  const pgHead = (title, sub) => '<div class="pg-head"><h1 class="pg-title">' + esc(title) + '</h1><p class="pg-sub">' + esc(sub) + "</p></div>";

  views.llmrecords = async (el) => {
    const st = state.llmRec || (state.llmRec = { taskId: "", failed: false, kw: "" });
    const load = async () => {
      const [tasksRes, recRes] = await Promise.all([
        api("/business/task/list?pageSize=200").catch(() => ({ rows: [] })),
        api("/business/llm/records?limit=200&raw=1" + (st.taskId ? "&taskId=" + encodeURIComponent(st.taskId) : "")).catch(() => ({ data: [] })),
      ]);
      const tasks = tasksRes.rows || [];
      let rows = Array.isArray(recRes.data) ? recRes.data : [];
      if (st.failed) rows = rows.filter((r) => r.status !== "success");
      const kw = (st.kw || "").toLowerCase();
      if (kw) rows = rows.filter((r) => [r.agent, r.profileName, r.model, r.error, r.taskId].join(" ").toLowerCase().includes(kw));
      const total = rows.length;
      el.innerHTML =
        pgHead("LLM 录制", "每次模型调用的请求 / 响应录制（按任务筛选，可查看原始请求与响应）") +
        '<div class="card"><div class="card-body">' +
        '<div class="toolbar" style="margin-bottom:10px;flex-wrap:wrap;gap:8px">' +
        '<select id="lr-task" style="min-width:200px"><option value="">选择任务…</option>' + tasks.map((t) => '<option value="' + t.taskId + '"' + (String(st.taskId) === String(t.taskId) ? " selected" : "") + ">#" + t.taskId + " " + esc((t.taskName || "").slice(0, 26)) + "</option>").join("") + "</select>" +
        '<input id="lr-kw" placeholder="搜索 Agent / Profile / Model / 错误…" value="' + esc(st.kw) + '" style="flex:1;min-width:200px"/>' +
        '<label class="sub" style="display:inline-flex;align-items:center;gap:6px"><input type="checkbox" id="lr-failed"' + (st.failed ? " checked" : "") + "/> 仅失败</label>" +
        '<button class="btn btn-sm btn-primary" id="lr-refresh">刷新</button>' +
        '<span class="sub" style="margin-left:auto">共 ' + total + " 条</span></div>" +
        dataTable(["时间", "任务", "Agent", "Profile", "Model", "延迟", "Tokens", "状态", "操作"], rows, (r) =>
          '<tr><td class="mono">' + esc(fmtTime(r.createTime)) + "</td><td>" + (r.taskId ? "#" + r.taskId : "-") + "</td><td>" + esc(r.agent || "-") + "</td><td>" + esc(r.profileName || "-") + '</td><td class="mono">' + esc(r.model || "-") + "</td><td>" + (r.latencyMs ?? 0) + "ms</td><td>" + (r.totalTokens ?? 0) + "</td><td>" + badge(r.status || "-", r.status === "success" ? "st-completed" : "st-failed") +
          '</td><td class="ops"><button class="btn btn-sm" data-lrview="' + r.callId + '">查看</button></td></tr>', "暂无 LLM 调用记录") +
        "</div></div>";
      const byId = new Map(rows.map((r) => [String(r.callId), r]));
      $("#lr-refresh").onclick = () => { st.kw = $("#lr-kw").value.trim(); st.failed = $("#lr-failed").checked; st.taskId = $("#lr-task").value; load(); };
      $("#lr-task").onchange = () => { st.kw = $("#lr-kw").value.trim(); st.failed = $("#lr-failed").checked; st.taskId = $("#lr-task").value; load(); };
      $("#lr-failed").onchange = () => { st.kw = $("#lr-kw").value.trim(); st.failed = $("#lr-failed").checked; st.taskId = $("#lr-task").value; load(); };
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
    };
    await load();
  };

  views.notify = async (el) => {
    const load = async () => {
      const [metaR, setR, chR, delR] = await Promise.all([
        api("/business/notify/meta").catch(() => ({ data: {} })),
        api("/business/notify/settings").catch(() => ({ data: {} })),
        api("/business/notify/channel/list").catch(() => ({ data: [] })),
        api("/business/notify/delivery/list?limit=50").catch(() => ({ data: [] })),
      ]);
      const meta = metaR.data || {};
      const st = setR.data || {};
      const kinds = meta.kinds || [];
      const chs = chR.data || [];
      const dels = Array.isArray(delR.data) ? delR.data : [];
      const stats = meta.stats || {};
      el.innerHTML =
        pgHead("通知推送", "发现漏洞时推送到钉钉 / 飞书 / 企业微信等渠道 · 每个渠道可独立设推送时机与过滤规则") +
        '<div class="stat-grid">' +
        '<div class="stat"><div class="stat-label">渠道</div><div class="stat-num">' + (stats.enabled ?? 0) + " / " + (stats.channels ?? chs.length) + '</div><div class="stat-sub">启用 / 总数</div></div>' +
        '<div class="stat"><div class="stat-label">投递记录</div><div class="stat-num">' + (stats.deliveries ?? dels.length) + '</div><div class="stat-sub">累计</div></div>' +
        '<div class="stat"><div class="stat-label">失败</div><div class="stat-num">' + (stats.failed ?? 0) + '</div><div class="stat-sub">可重试</div></div>' +
        '<div class="stat"><div class="stat-label">总开关</div><div class="stat-num">' + (st.enabled === false ? "关" : "开") + '</div><div class="stat-sub">全局通知派发</div></div>' +
        "</div>" +
        '<div class="card"><div class="card-head"><b>全局设置</b><span class="hint">回链地址与汇总周期；关闭总开关后不再派发新通知</span></div><div class="card-body">' +
        '<div class="form-grid"><label>推送总开关<select id="nt-en"><option value="true"' + (st.enabled !== false ? " selected" : "") + '>开启</option><option value="false"' + (st.enabled === false ? " selected" : "") + '>关闭</option></select></label>' +
        '<label>回链地址<input id="nt-base" value="' + esc(st.publicBaseUrl || "") + '" placeholder="https://ruoyi.example.com"/></label>' +
        '<label>汇总周期（分钟）<input id="nt-digest" value="' + esc(String(st.digestIntervalMin ?? 30)) + '"/></label>' +
        '<button class="btn btn-primary btn-sm" id="nt-save">保存全局设置</button></div></div></div>' +
        '<div class="card"><div class="card-head"><b>渠道（' + chs.length + '）</b><span class="hint">' + esc(meta.rateLimitNote || "") + "</span></div><div class='card-body'>" +
        '<div class="form-grid" style="margin-bottom:10px"><input id="nt-name" placeholder="渠道名称"/><select id="nt-kind">' + kinds.map((k) => '<option value="' + esc(k.kind) + '">' + esc((k.label || k.kind) + "（" + (k.fields || []).join(", ") + "）") + "</option>").join("") + '</select><input id="nt-cfg" placeholder="配置 JSON，如 {&quot;url&quot;:&quot;https://...&quot;}" style="min-width:220px"/><input id="nt-interval" value="0" placeholder="最小间隔(秒)" style="width:110px"/><button class="btn btn-primary btn-sm" id="nt-add">添加渠道</button></div>' +
        dataTable(["ID", "名称", "类型", "最小间隔(s)", "启用", "时间", "操作"], chs, (c) =>
          "<tr><td>" + c.channelId + "</td><td><b>" + esc(c.name) + "</b></td><td>" + badge(c.kind, "tier") + '</td><td class="mono">' + (c.minIntervalS ?? 0) + "</td><td>" + (c.enabled ? badge("启用", "st-completed") : badge("停用", "tier")) + '</td><td class="mono">' + esc(c.createTime || "") + '</td><td class="ops"><button class="btn btn-sm" data-nttest="' + c.channelId + '">测试</button><button class="btn btn-sm btn-danger" data-ntdel="' + c.channelId + '">删除</button></td></tr>', "暂无通知渠道") +
        "</div></div>" +
        '<div class="card"><div class="card-head"><b>投递记录（最近 ' + dels.length + " 条）</b></div><div class='card-body'>" +
        dataTable(["ID", "渠道", "任务", "标题", "状态", "错误", "时间", "操作"], dels, (x) =>
          "<tr><td>#" + x.deliveryId + "</td><td>#" + x.channelId + "</td><td>#" + (x.taskId ?? 0) + "</td><td>" + esc((x.title || "").slice(0, 40)) + "</td><td>" + badge(x.status || "", String(x.status || "").indexOf("fail") >= 0 ? "st-failed" : "st-completed") + '</td><td class="sub">' + esc((x.error || "").slice(0, 60)) + '</td><td class="mono">' + esc(x.createTime || "") + '</td><td class="ops"><button class="btn btn-sm" data-ntretry="' + x.deliveryId + '">重试</button></td></tr>', "暂无投递记录") +
        "</div></div>";
      $("#nt-save").onclick = async () => {
        try {
          await api("/business/notify/settings", { method: "PUT", body: { enabled: $("#nt-en").value === "true", publicBaseUrl: $("#nt-base").value.trim(), digestIntervalMin: Number($("#nt-digest").value) || 30 } });
          toast("通知推送设置已保存");
          load();
        } catch (e) { toast(e.message, "err"); }
      };
      $("#nt-add").onclick = async () => {
        try {
          let cfg = {};
          try { cfg = JSON.parse($("#nt-cfg").value.trim() || "{}"); } catch { return toast("配置 JSON 格式错误", "err"); }
          await api("/business/notify/channel", { method: "POST", body: { name: $("#nt-name").value.trim() || $("#nt-kind").value, kind: $("#nt-kind").value, config: cfg, minIntervalS: Number($("#nt-interval").value) || 0 } });
          toast("渠道已添加");
          load();
        } catch (e) { toast(e.message, "err"); }
      };
      el.onclick = async (ev) => {
        const b = ev.target.closest("button");
        if (!b) return;
        try {
          if (b.dataset.ntdel) { await api("/business/notify/channel/" + b.dataset.ntdel, { method: "DELETE" }); toast("删除成功"); return load(); }
          if (b.dataset.nttest) { const r = await api("/business/notify/channel/" + b.dataset.nttest + "/test", { method: "POST", body: {} }); toast("测试结果：" + (r.data && (r.data.status || r.msg) || "已发送")); return; }
          if (b.dataset.ntretry) { await api("/business/notify/delivery/" + b.dataset.ntretry + "/retry", { method: "POST", body: {} }); toast("已重试"); return load(); }
        } catch (e) { toast(e.message, "err"); }
      };
    };
    await load();
  };

  views.mcp = async (el) => {
    const load = async () => {
      const [mcpR, preR] = await Promise.all([api("/business/mcp/list").catch(() => ({ data: [] })), api("/business/mcp/presets").catch(() => ({ data: [] }))]);
      const rows = mcpR.data || [];
      const presets = preR.data || [];
      el.innerHTML =
        pgHead("MCP", "外部 MCP 工具服务器 · 按 Agent 授权可见（stdio / http 传输，支持刷新 tools/list 与真实调用 tools/call）") +
        '<div class="card"><div class="card-head"><b>常用 MCP 预设</b><span class="hint">点击即填充配置，确认后再保存</span></div><div class="card-body"><div class="hu-grid">' +
        presets.map((p, i) => '<button type="button" class="hu-card mcp-preset" data-mcp-preset="' + i + '" style="text-align:left"><div class="hu-card-title">' + esc(p.name || "") + '</div><div class="hu-card-note">' + esc(p.description || "") + '</div><div class="hu-card-meta">' + esc(p.transport || "stdio") + (p.command ? " · " + esc(p.command) : "") + "</div></button>").join("") +
        (presets.length ? "" : '<p class="hu-hint">暂无预设</p>') +
        "</div></div></div>" +
        '<div class="card"><div class="card-head"><b>MCP 服务（' + rows.length + '）</b></div><div class="card-body">' +
        '<div class="form-grid" style="margin-bottom:10px"><input id="mc-name" placeholder="名称"/><select id="mc-transport"><option value="stdio">stdio</option><option value="http">http</option></select><input id="mc-cmd" placeholder="command（stdio）"/><input id="mc-url" placeholder="url（http）"/><input id="mc-headers" placeholder="headers JSON（http）"/><button class="btn btn-primary" id="mc-add">添加 MCP</button></div>' +
        dataTable(["ID", "名称", "传输", "命令/URL", "状态", "工具数", "操作"], rows, (m) =>
          "<tr><td>" + m.serverId + "</td><td><b>" + esc(m.name) + "</b></td><td>" + badge(m.transport, "tier") + '</td><td class="mono">' + esc(m.command || m.url) + "</td><td>" + badge(m.status || "-", "badge") + "</td><td>" + (m.toolCount ?? (m.tools || []).length) + '</td><td class="ops"><button class="btn btn-sm btn-primary" data-mrefresh="' + m.serverId + '">刷新</button><button class="btn btn-sm" data-mcall="' + m.serverId + '">调用</button><button class="btn btn-sm" data-mtest="' + m.serverId + '">测试</button><button class="btn btn-sm btn-danger" data-mdel="' + m.serverId + '">删除</button></td></tr>', "暂无 MCP 服务") +
        "</div></div>";
      el.querySelectorAll("[data-mcp-preset]").forEach((b) => {
        b.onclick = () => {
          const p = presets[Number(b.dataset.mcpPreset)] || {};
          $("#mc-name").value = p.name || "";
          $("#mc-transport").value = p.transport || "stdio";
          $("#mc-cmd").value = p.command || "";
          $("#mc-url").value = p.url || "";
          $("#mc-headers").value = JSON.stringify(p.headers || p.env || {});
          toast("已填充预设：" + (p.name || ""));
        };
      });
      $("#mc-add").onclick = async () => {
        try {
          await api("/business/mcp", { method: "POST", body: { name: $("#mc-name").value.trim(), transport: $("#mc-transport").value, command: $("#mc-cmd").value.trim(), url: $("#mc-url").value.trim(), headers: $("#mc-headers").value.trim() || "{}" } });
          toast("MCP 服务已添加");
          load();
        } catch (e) { toast(e.message, "err"); }
      };
      el.onclick = async (ev) => {
        const b = ev.target.closest("button");
        if (!b) return;
        const d = b.dataset;
        try {
          if (d.mrefresh) { const r = await api("/business/mcp/" + d.mrefresh + "/refresh", { method: "POST" }); const x = r.data || {}; toast("刷新：" + (x.status || (x.ok ? "ok" : "failed")) + "（工具 " + (x.toolCount ?? 0) + "）"); return load(); }
          if (d.mcall) {
            const tool = prompt("工具名");
            if (!tool) return;
            const argsTxt = prompt("arguments JSON", "{}");
            if (argsTxt === null) return;
            let args = {};
            try { args = JSON.parse(argsTxt || "{}"); } catch { return toast("arguments 不是合法 JSON", "err"); }
            const r = await api("/business/mcp/" + d.mcall + "/call", { method: "POST", body: { tool: tool.trim(), arguments: args } });
            openModal("MCP 调用结果 · " + tool, '<div class="meta-row">' + badge((r.data && r.data.ok) ? "成功" : "失败", (r.data && r.data.ok) ? "st-completed" : "st-failed") + badge("耗时 " + ((r.data && r.data.latencyMs) ?? 0) + "ms", "tier") + '</div><pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>", true);
            return;
          }
          if (d.mtest) { const r = await api("/business/mcp/" + d.mtest + "/test", { method: "POST" }); toast("MCP 测试：" + r.data.status + "（tools " + r.data.toolsCount + "）"); return load(); }
          if (d.mdel) { await api("/business/mcp/" + d.mdel, { method: "DELETE" }); toast("删除成功"); return load(); }
        } catch (e) { toast(e.message, "err"); }
      };
    };
    await load();
  };

  // 分区定位别名：原版导航项直达对应页面的分区（功能只多不少，样式保持原版信息架构）
  const aliasView = (target, sel) => async (el, params = {}) => {
    const base = views[target];
    if (!base) return;
    await base(el, params);
    if (sel) {
      const node = el.querySelector(sel);
      if (node && node.scrollIntoView) node.scrollIntoView({ block: "start" });
    }
  };
  views.vulnintel = aliasView("intel", "#vi-section");
  if (!views.knowledge) views.knowledge = aliasView("intel", "#kb-section");
  views.clash = aliasView("proxy", "#clash-section");
  views.ssh = aliasView("proxy", "#ssh-section");
  views.c2 = aliasView("redteam", "#c2-section");
  views.payload = aliasView("redteam", "#payload-section");
  views["asset-intercept"] = aliasView("intercept", "#asset-intercept-section");

  // 原版页面补齐：发现 / LLM 录制 / 通知推送 / 系统配置版本更新 / Agent 全链路
  registerRuoyiViews(ctx);
  registerGatewayViews(ctx);
}

// ---------------- 启动 ----------------
(function boot() {
  try {
    const sp = new URLSearchParams(location.search);
    const ot = sp.get("oidc_token");
    if (ot) {
      state.token = ot;
      localStorage.setItem("ruoyi_token", ot);
      sp.delete("oidc_token");
      const qs = sp.toString();
      history.replaceState(null, "", location.pathname + (qs ? "?" + qs : "") + location.hash);
    }
  } catch (e) {}
  if (state.token) {
    enterApp();
  } else {
    showLogin();
  }
})();
