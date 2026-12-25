// 横向移动工作台 — 低可见横向 OPSEC（全部真实运行数据，无演示/合成数据）：
// 策略（sys_config biz.opsec.lateral_*）+ 今日统计 + 手法噪声画像 + 执行计划 + 执行记录（biz_lateral_event）。
// 统计与记录均来自 OPSEC 守卫在真实横向命令执行前写入的事件；策略保存后立即生效。
// @ts-check

/**
 * @param {any} ctx
 */
export function registerLateralViews(ctx) {
  const { $, api, esc, toast, humanUI } = ctx;
  const { pill, card, field } = humanUI;

  const NOISE_TONE = { low: "ok", medium: "warn", high: "danger" };
  const NOISE_LABEL = { low: "低噪声", medium: "中噪声", high: "高噪声" };
  const ACTION_TONE = { allowed: "ok", warned: "warn", blocked: "danger" };
  const ACTION_LABEL = { allowed: "已放行", warned: "放行提示", blocked: "已拦截" };

  let state = {
    data: null,
    loading: true,
    plan: null,
    targets: "",
    technique: "wmiexec",
    taskId: "",
    planning: false,
    saving: false,
  };

  async function load() {
    try {
      const r = await api("/business/lateral/overview");
      state.data = r.data || {};
    } finally {
      state.loading = false;
    }
  }

  function render() {
    const d = state.data;
    if (!d || state.loading) return '<p class="hu-hint">加载中…</p>';
    return (
      renderStats(d) +
      renderPolicy(d) +
      renderPlanForm(d) +
      renderTechniques(d) +
      renderEvents(d)
    );
  }

  function renderStats(d) {
    const s = d.stats || {};
    const hosts = s.hosts || [];
    return (
      '<div class="stat-grid">' +
      '<div class="stat"><div class="stat-label">今日横向事件</div><div class="stat-num">' + (s.total ?? 0) + '</div><div class="stat-sub">' + esc(s.date || "") + "</div></div>" +
      '<div class="stat"><div class="stat-label">已放行</div><div class="stat-num">' + (s.allowed ?? 0) + '</div><div class="stat-sub">通过授权与节奏校验</div></div>' +
      '<div class="stat"><div class="stat-label">放行提示</div><div class="stat-num">' + (s.warned ?? 0) + '</div><div class="stat-sub">中噪声，已给出替代建议</div></div>' +
      '<div class="stat"><div class="stat-label">已拦截</div><div class="stat-num">' + (s.blocked ?? 0) + '</div><div class="stat-sub">越权 / 高噪声 / 节奏超限</div></div>' +
      "</div>" +
      (hosts.length
        ? '<div class="hu-chips" style="margin:12px 0">' + hosts.map((h) =>
            '<span class="hu-chip">' + esc(h.host) + " · 今日 " + esc(String(h.count)) + " 次</span>").join("") + "</div>"
        : '<p class="hu-hint" style="margin-top:10px">今日尚无已放行的横向动作。守卫会在每次横向命令执行前自动记录。</p>')
    );
  }

  function renderPolicy(d) {
    const p = d.policy || {};
    return (
      '<div class="card" style="margin-top:16px"><div class="card-head"><b>OPSEC 策略</b><span class="hint">保存后立即生效（sys_config biz.opsec.lateral_*），bash 执行前强制校验</span></div><div class="card-body form-stack">' +
      '<div class="form-row">' +
      '<label>横向守卫<select class="hu-input" id="lp-en"><option value="true"' + (p.enabled !== false ? " selected" : "") + '>开启</option><option value="false"' + (p.enabled === false ? " selected" : "") + '>关闭</option></select></label>' +
      '<label>最小间隔（秒）<input class="hu-input" id="lp-interval" inputmode="numeric" value="' + esc(String(p.minIntervalSec ?? 90)) + '"/></label>' +
      '<label>抖动 ±%<input class="hu-input" id="lp-jitter" inputmode="numeric" value="' + esc(String(p.jitterPct ?? 30)) + '"/></label>' +
      '<label>单资产每日上限<input class="hu-input" id="lp-max" inputmode="numeric" value="' + esc(String(p.maxPerHostDay ?? 3)) + '"/></label>' +
      '<label>高噪声手法<select class="hu-input" id="lp-mode"><option value="block"' + (p.highNoiseBlock !== false ? " selected" : "") + '>拦截（推荐）</option><option value="allow"' + (p.highNoiseBlock === false ? " selected" : "") + '>放行</option></select></label>' +
      "</div>" +
      '<div><button class="btn btn-sm btn-primary" data-hu="savepolicy"' + (state.saving ? " disabled" : "") + ">" + (state.saving ? "保存中…" : "保存策略") + "</button></div>" +
      "</div></div>"
    );
  }

  function renderPlanForm(d) {
    const techs = d.techniques || [];
    const planHtml = state.plan
      ? renderPlan(state.plan)
      : '<p class="hu-hint">输入目标主机后生成计划：逐目标等待秒数、今日已用次数、授权状态、检查单与停止条件。</p>';
    return (
      '<div class="card" style="margin-top:16px"><div class="card-head"><b>生成执行计划</b><span class="hint">按真实策略与今日用量计算等待时间；指定任务 ID 时结合该任务的 scope / Program Profile 判定授权</span></div><div class="card-body form-stack">' +
      '<div class="hu-grid-2">' +
      field("目标主机（每行一个，或逗号分隔）", '<textarea class="hu-input mono" id="lp-targets" rows="4" placeholder="10.0.0.5&#10;WIN-SRV01">' + esc(state.targets) + "</textarea>", "只对授权范围内的目标横向；范围外目标会标记为「范围外」") +
      field("任务 ID（可选）", '<input class="hu-input mono" id="lp-task" inputmode="numeric" value="' + esc(state.taskId) + '" placeholder="如 12；留空则只做节奏与手法规划"/>', "用于读取任务 scope 与 Program Profile 允许/拒绝名单") +
      field("手法", '<select class="hu-input" id="lp-tech">' + techs.map((t) => '<option value="' + esc(t.id) + '"' + (state.technique === t.id ? " selected" : "") + ">" + esc(t.label) + "（" + esc(NOISE_LABEL[t.noise] || t.noise) + "）</option>").join("") + "</select>", "默认 wmiexec：中噪声、证据面小") +
      "</div>" +
      '<div><button class="btn btn-sm btn-primary" data-hu="mkplan"' + (state.planning ? " disabled" : "") + ">" + (state.planning ? "生成中…" : "生成低可见计划") + "</button></div>" +
      '<div id="lp-plan" style="margin-top:6px">' + planHtml + "</div>" +
      "</div></div>"
    );
  }

  function renderPlan(plan) {
    const t = plan.technique || {};
    const steps = plan.steps || [];
    return (
      '<div class="hu-banner hu-banner-info"><b>推荐手法：' + esc(t.label || t.id || "") + "</b> · " +
      pill(NOISE_LABEL[t.noise] || t.noise || "", NOISE_TONE[t.noise] || "muted") +
      " · 隐蔽度 " + esc(String(t.stealth ?? "")) + " · 预计耗时 " + esc(String(plan.estimatedMinutes ?? 0)) + " 分钟</div>" +
      (steps.some((s) => s.inScope === null || s.inScope === undefined)
        ? '<div class="hu-banner hu-banner-warn">未指定任务 ID，授权范围未校验（显示为「未校验」）。填写任务 ID 后重新生成，会按该任务 scope 与 Program Profile 逐目标判定。</div>'
        : "") +
      '<div class="table-wrap"><table class="table"><thead><tr><th>#</th><th>目标</th><th>前置等待</th><th>今日已用</th><th>手法</th><th>授权</th><th>驻留上限</th></tr></thead><tbody>' +
      steps.map((s) => "<tr><td>" + esc(String(s.order)) + '</td><td class="mono">' + esc(s.target) + "</td><td>" + esc(String(s.waitBeforeSec)) +
        "s</td><td>" + esc(String(s.usedToday ?? 0)) + " / " + esc(String(s.dailyCap ?? 0)) +
        (s.capReached ? ' <span class="hu-pill hu-danger">已达上限</span>' : "") + "</td><td>" + esc(s.label) + "</td><td>" +
        (s.inScope === true
          ? '<span class="hu-pill hu-ok">在范围内</span>'
          : s.inScope === false
            ? '<span class="hu-pill hu-danger">范围外</span>'
            : '<span class="hu-pill hu-muted">未校验</span>') +
        "</td><td>" + esc(String(s.dwellLimitMin)) + " 分钟</td></tr>").join("") +
      "</tbody></table></div>" +
      '<p class="hu-hint" style="margin-top:8px">' + esc(t.note || "") + (t.alt ? " · 低噪声替代：" + esc(t.alt) : "") + "</p>" +
      '<div class="hu-section-head" style="margin-top:12px"><b>执行检查单</b></div>' +
      (plan.checklist || []).map((c) => '<p class="hu-hint">· ' + esc(c) + "</p>").join("") +
      '<div class="hu-section-head" style="margin-top:12px"><b>停止条件</b></div>' +
      '<div class="hu-banner hu-banner-danger">' + (plan.stopConditions || []).map((c) => "· " + esc(c)).join("<br/>") + "</div>"
    );
  }

  function renderTechniques(d) {
    const techs = d.techniques || [];
    return (
      '<div class="hu-section-head" style="margin-top:18px"><b>手法噪声画像（' + techs.length + "）</b></div>" +
      '<div class="hu-grid">' + techs.map((t) => card(
        '<div class="hu-card-title"><span class="hu-pill hu-' + (NOISE_TONE[t.noise] || "muted") + '">' + (NOISE_LABEL[t.noise] || t.noise) + "</span>" +
        esc(t.label) + " <code>" + esc(t.id) + "</code></div>" +
        '<div class="hu-card-meta">隐蔽度 ' + esc(String(t.stealth)) + "/5 · 证据面 " + esc((t.evidence || []).join(" ")) + "</div>" +
        '<div class="hu-hint" style="margin-top:6px">可观测信号：' + esc((t.signals || []).join("、")) + "</div>" +
        '<div class="hu-hint" style="margin-top:4px">' + esc(t.note || "") + "</div>" +
        (t.alt ? '<div class="hu-card-note" style="margin-top:6px">低噪声替代：' + esc(t.alt) + "</div>" : ""),
        { activeConfig: t.noise === "low", attr: 'data-tech="' + esc(t.id) + '"' },
      )).join("") + "</div>"
    );
  }

  function renderEvents(d) {
    const rows = d.events || [];
    const body = rows.length
      ? rows.map((e) =>
          "<tr><td class='mono'>" + esc(e.createTime || "") + "</td><td>" + (e.taskId ? "#" + esc(String(e.taskId)) : "-") + "</td><td class='mono'>" + esc(e.host || "-") +
          "</td><td>" + esc(e.technique || "") + "</td><td>" + pill(NOISE_LABEL[e.noise] || e.noise || "", NOISE_TONE[e.noise] || "muted") +
          "</td><td>" + pill(ACTION_LABEL[e.action] || e.action || "", ACTION_TONE[e.action] || "muted") +
          "</td><td>" + esc(e.reason || "") + "</td><td class='mono' style='max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap' title='" + esc(e.command || "") + "'>" + esc(e.command || "") + "</td></tr>").join("")
      : '<tr><td colspan="8" class="hu-hint">暂无记录。智能体执行横向命令时，OPSEC 守卫会把每次放行/提示/拦截写入这里。</td></tr>';
    return (
      '<div class="hu-section-head" style="margin-top:18px"><b>执行记录（最近 ' + rows.length + ' 条）</b>' +
      '<button class="btn btn-sm" data-hu="refresh" style="margin-left:auto">刷新</button></div>' +
      '<div class="table-wrap"><table class="table"><thead><tr><th>时间</th><th>任务</th><th>目标</th><th>手法</th><th>噪声</th><th>结果</th><th>说明</th><th>命令</th></tr></thead><tbody>' +
      body + "</tbody></table></div>"
    );
  }

  function renderPage() {
    const el = $("#lateral-root");
    if (!el) return;
    el.innerHTML = render();
    bind();
  }

  function bind() {
    const el = $("#lateral-root");
    if (!el) return;
    const save = el.querySelector('[data-hu="savepolicy"]');
    if (save) save.onclick = savePolicy;
    const mk = el.querySelector('[data-hu="mkplan"]');
    if (mk) mk.onclick = generatePlan;
    const refresh = el.querySelector('[data-hu="refresh"]');
    if (refresh) refresh.onclick = async () => {
      try {
        await load();
        renderPage();
        toast("已刷新");
      } catch (e) {
        toast("刷新失败：" + e.message, "err");
      }
    };
  }

  async function savePolicy() {
    if (state.saving) return;
    const v = (id) => { const n = $("#" + id); return n ? n.value : ""; };
    // 先读取表单值，再重渲染（重渲染会用已保存策略回填输入框）
    const items = {
      "biz.opsec.lateral_enabled": v("lp-en") === "false" ? "false" : "true",
      "biz.opsec.lateral_min_interval_sec": v("lp-interval").trim() || "90",
      "biz.opsec.lateral_jitter_pct": v("lp-jitter").trim() || "30",
      "biz.opsec.lateral_max_per_host_day": v("lp-max").trim() || "3",
      "biz.opsec.lateral_high_noise_mode": v("lp-mode") === "allow" ? "allow" : "block",
    };
    state.saving = true;
    renderPage();
    try {
      await api("/business/settings", { method: "PUT", body: { items } });
      await load();
      toast("OPSEC 策略已保存并生效");
    } catch (e) {
      toast("保存失败：" + e.message, "err");
    } finally {
      state.saving = false;
      renderPage();
    }
  }

  async function generatePlan() {
    if (state.planning) return;
    const ta = $("#lp-targets");
    const sel = $("#lp-tech");
    const tid = $("#lp-task");
    state.targets = ta ? ta.value : "";
    if (sel) state.technique = sel.value || "wmiexec";
    state.taskId = tid ? tid.value.trim() : "";
    const targets = state.targets.split(/[\n,，;；\s]+/).map((x) => x.trim()).filter(Boolean);
    if (!targets.length) { toast("请先填写至少一个目标主机", "err"); return; }
    state.planning = true;
    renderPage();
    try {
      const taskId = Number(state.taskId) || 0;
      const r = await api("/business/lateral/plan", {
        method: "POST",
        body: { targets, technique: state.technique, taskId },
      });
      state.plan = r.data || null;
      toast("已生成低可见计划：" + targets.length + " 个目标");
    } catch (e) {
      toast("生成计划失败：" + e.message, "err");
    } finally {
      state.planning = false;
      renderPage();
    }
  }

  ctx.views.lateral = async (el) => {
    el.innerHTML = '<div id="lateral-root"><p class="hu-hint">加载中…</p></div>';
    try {
      await load();
    } catch (e) {
      state.data = state.data || {};
      toast("加载横向数据失败：" + e.message, "err");
    }
    renderPage();
  };
}
