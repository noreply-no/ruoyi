// 人性化交互组件（对齐 原版）：右侧抽屉、分步向导、卡片网格、筛选 chips、徽章、确认层。
// 纯原生 ES Module，依赖通过工厂注入，避免与 app.js 循环引用。
// @ts-check

/**
 * @param {{
 *   $: (s: string, r?: any) => any,
 *   esc: (v: unknown) => string,
 *   toast: (m: string, t?: string) => void,
 *   onKey?: (cb: (ev: KeyboardEvent) => void, off?: boolean) => void,
 * }} deps
 */
export function createHumanUI(deps) {
  const { $, esc, toast } = deps;
  const SHEET_ID = "human-sheet-root";
  let sheetState = null;

  /* ---------------- 徽章 / 步骤 / 卡片 片段 ---------------- */

  /** 状态徽章：tone = ok|warn|danger|info|muted */
  const pill = (text, tone = "muted", title = "") =>
    '<span class="hu-pill hu-' + tone + '"' + (title ? ' title="' + esc(title) + '"' : "") + ">" + esc(text) + "</span>";

  /** 协议徽章配色 */
  const FORMAT_TONE = { anthropic: "warn", openai: "ok", "openai-responses": "info" };
  const formatPill = (f) => pill(f, FORMAT_TONE[f] || "muted", f === "anthropic" ? "Anthropic 协议 · x-api-key" : "OpenAI 兼容协议");

  /** 步骤指示器：<div class="hu-steps">… */
  const steps = (labels, current) =>
    '<div class="hu-steps">' +
    labels
      .map((label, i) => {
        const n = i + 1;
        const done = current > n;
        const active = current === n;
        return (
          (i > 0 ? '<span class="hu-step-line' + (done ? " done" : "") + '"></span>' : "") +
          '<span class="hu-step' + (done ? " done" : "") + (active ? " active" : "") + '">' +
          '<span class="hu-step-dot">' + (done ? "✓" : String(n)) + "</span>" +
          '<span class="hu-step-label">' + esc(label) + "</span></span>"
        );
      })
      .join("") +
    "</div>";

  /** 筛选 chips：items = [{value,label}] */
  const chips = (items, value, dataAttr) =>
    '<div class="hu-chips">' +
    items
      .map(
        (it) =>
          '<button type="button" class="hu-chip' + (it.value === value ? " active" : "") + '" ' +
          dataAttr + '="' + esc(it.value) + '">' + esc(it.label) + "</button>",
      )
      .join("") +
    "</div>";

  /** Tab 条：items = [{value,label}]，data-hu-tab 用于切换 */
  const tabs = (items, value) =>
    '<div class="hu-tabs">' + items.map((it) =>
      '<button type="button" class="hu-tab' + (it.value === value ? " active" : "") +
      '" data-hu-tab="' + esc(it.value) + '">' + esc(it.label) + "</button>").join("") + "</div>";

  /** 卡片容器 */
  const card = (inner, opts = {}) =>
    '<div class="hu-card' + (opts.selected ? " selected" : "") + (opts.activeConfig ? " active-config" : "") +
    (opts.tone ? " hu-card-" + opts.tone : "") + '"' +
    (opts.attr ? " " + opts.attr : "") + ">" + inner + "</div>";

  /** 表单字段统一渲染（label + 控件 + hint） */
  const field = (label, control, hint = "", required = false) =>
    '<label class="hu-field"><span class="hu-label">' + esc(label) +
    (required ? '<span class="hu-req"> *</span>' : "") + "</span>" + control +
    (hint ? '<span class="hu-hint">' + hint + "</span>" : "") + "</label>";

  /** 折叠区 */
  const collapsible = (id, title, inner, open = false) =>
    '<details class="hu-detail"' + (open ? " open" : "") + '><summary class="hu-summary">' + esc(title) +
    '<span class="hu-chevron">▾</span></summary><div class="hu-detail-body">' + inner + "</div></details>";

  /* ---------------- 右侧抽屉 ---------------- */

  function ensureRoot() {
    let root = document.getElementById(SHEET_ID);
    if (!root) {
      root = document.createElement("div");
      root.id = SHEET_ID;
      document.body.appendChild(root);
    }
    return root;
  }

  const sheetKey = (ev) => {
    if (ev.key === "Escape" && sheetState) closeSheet(false);
  };

  // 导航（hashchange）时自动关闭抽屉，避免切换页面后残留
  window.addEventListener("hashchange", () => {
    if (sheetState) closeSheet(true);
  });

  /**
   * 打开右侧抽屉。
   * @param {{title:string, description?:string, render:(api:any)=>string, footer?:(s:any)=>string,
   *   width?:string, dirty?:()=>boolean, onClose?:()=>void}} opts
   */
  function openSheet(opts) {
    const root = ensureRoot();
    sheetState = { opts, dirty: false };
    const width = opts.width || "min(620px, 94vw)";
    const renderBody = () => (opts.render ? opts.render(sheetState) : "");
    root.innerHTML =
      '<div class="hu-sheet-mask" id="hu-sheet-mask">' +
      '<div class="hu-sheet" style="width:' + width + '" role="dialog" aria-modal="true">' +
      '<div class="hu-sheet-head"><div class="hu-sheet-title-wrap"><b class="hu-sheet-title">' + esc(opts.title) + "</b>" +
      (opts.description ? '<p class="hu-sheet-desc">' + opts.description + "</p>" : "") +
      '</div><button class="icon-btn hu-sheet-close" id="hu-sheet-close" title="关闭" aria-label="关闭">✕</button></div>' +
      '<div class="hu-sheet-body" id="hu-sheet-body">' + renderBody() + "</div>" +
      (opts.footer ? '<div class="hu-sheet-foot" id="hu-sheet-foot">' + opts.footer(sheetState) + "</div>" : "") +
      "</div></div>";
    $("#hu-sheet-close").onclick = () => closeSheet(false);
    $("#hu-sheet-mask").onclick = (ev) => {
      if (ev.target.id === "hu-sheet-mask") closeSheet(false);
    };
    document.addEventListener("keydown", sheetKey);
    bindAuto();
    const first = $("#hu-sheet-body input, #hu-sheet-body button");
    if (first && first.focus) first.focus();
    return sheetState;
  }

  /** 只重绘抽屉内容区（分步向导切换步骤时用） */
  function rerender() {
    const body = $("#hu-sheet-body");
    const foot = $("#hu-sheet-foot");
    if (!sheetState || !body) return;
    body.innerHTML = sheetState.opts.render ? sheetState.opts.render(sheetState) : "";
    if (foot && sheetState.opts.footer) foot.innerHTML = sheetState.opts.footer(sheetState);
    bindAuto();
  }

  /** 自动绑定 body 内所有 data-hu 动作：data-hu="fnName" */
  function bindAuto() {
    if (!sheetState) return;
    const scopes = [$("#hu-sheet-body"), $("#hu-sheet-foot")];
    for (const scope of scopes) {
      if (!scope) continue;
      scope.querySelectorAll("[data-hu]").forEach((el) => {
        if (el.__huBound) return;
        el.__huBound = true;
        el.addEventListener("click", (ev) => {
          const fn = sheetState.opts.actions && sheetState.opts.actions[el.dataset.hu];
          if (typeof fn === "function") fn(ev, el, sheetState);
        });
      });
    }
  }

  function closeSheet(force = false) {
    const root = ensureRoot();
    const dirty = !force && sheetState && sheetState.opts.dirty && sheetState.opts.dirty();
    if (dirty && !confirm("有未保存的修改，确认关闭并放弃？")) return;
    document.removeEventListener("keydown", sheetKey);
    root.innerHTML = "";
    if (sheetState && sheetState.opts.onClose) sheetState.opts.onClose();
    sheetState = null;
  }

  /* ---------------- 确认弹层 ---------------- */

  function confirmDialog(opts) {
    return new Promise((resolve) => {
      const root = ensureRoot();
      const old = root.innerHTML;
      root.innerHTML =
        '<div class="hu-sheet-mask" id="hu-confirm-mask"><div class="hu-confirm" role="alertdialog">' +
        '<div class="hu-confirm-head">' + esc(opts.title || "请确认") + "</div>" +
        '<div class="hu-confirm-body">' + (opts.html || esc(opts.description || "")) + "</div>" +
        '<div class="hu-confirm-foot"><button class="btn btn-sm" id="hu-confirm-no">' + esc(opts.cancelText || "取消") + "</button>" +
        '<button class="btn btn-sm ' + (opts.danger ? "btn-danger" : "btn-primary") + '" id="hu-confirm-yes">' +
        esc(opts.confirmText || "确认") + "</button></div></div></div>";
      const done = (v) => {
        root.innerHTML = old;
        resolve(v);
      };
      $("#hu-confirm-no").onclick = () => done(false);
      $("#hu-confirm-yes").onclick = () => done(true);
      $("#hu-confirm-mask").onclick = (ev) => {
        if (ev.target.id === "hu-confirm-mask") done(false);
      };
    });
  }

  /** Key 显隐切换：传入 input id，返回带按钮的包装 */
  const keyField = (id, value, placeholder, opts = {}) =>
    '<div class="hu-input-wrap"><input id="' + id + '" class="hu-input mono" type="password" autocomplete="off" ' +
    'value="' + esc(value || "") + '" placeholder="' + esc(placeholder || "") + '"' + (opts.attr || "") + "/>" +
    '<button type="button" class="hu-eye" data-hu-toggle-key="' + id + '" title="显示/隐藏 Key">◉</button></div>';

  /** 绑定 Key 显隐按钮（在 rerender 后调用） */
  function bindKeyToggle(scope = document) {
    scope.querySelectorAll("[data-hu-toggle-key]").forEach((btn) => {
      if (btn.__huEye) return;
      btn.__huEye = true;
      btn.addEventListener("click", () => {
        const input = document.getElementById(btn.dataset.huToggleKey);
        if (!input) return;
        input.type = input.type === "password" ? "text" : "password";
      });
    });
  }

  return {
    pill, formatPill, steps, chips, tabs, card, field, collapsible,
    openSheet, closeSheet, rerender, confirmDialog, keyField, bindKeyToggle,
    get state() { return sheetState; },
    toast,
  };
}
