// Agent 工作台 — 1:1 对齐 原版：卡片网格 + 多 Tab 抽屉编辑器。
// 复用已有 /business/agents/* 接口，不新增后端能力。
// @ts-check

/**
 * @param {any} ctx app.js 注入的共享依赖
 */
export function registerAgentViews(ctx) {
  const {
    $, api, esc, toast, badge, dataTable, navigate, state, humanUI,
    openModal, closeModal,
  } = ctx;
  const { pill, card, field, tabs, collapsible } = humanUI;

  const TABS = [
    { value: "config", label: "配置与提示词" },
    { value: "wrapup", label: "收尾提示词" },
    { value: "visibility", label: "工具 / Skill / MCP" },
    { value: "triggers", label: "触发器" },
    { value: "route", label: "LLM 路由覆盖" },
  ];

  async function loadOverview() {
    const r = await api("/business/agents");
    return r.data || [];
  }

  async function loadDetail(key) {
    const enc = encodeURIComponent(key);
    const [vis, route, trigs, chain] = await Promise.all([
      api("/business/agents/" + enc + "/visibility").catch(() => ({ data: {} })),
      api("/business/agents/" + enc + "/llm-route").catch(() => ({ data: {} })),
      api("/business/agents/" + enc + "/triggers").catch(() => ({ data: [] })),
      api("/business/agents/" + enc + "/prompt/chain").catch(() => ({ data: {} })),
    ]);
    return { vis: vis.data || {}, route: route.data || {}, triggers: trigs.data || [], chain: chain.data || {} };
  }

  async function openEditor(agent, onSaved) {
    const key = agent.agentKey;
    const detail = await loadDetail(key);
    const f = {
      tab: "config",
      maxTurns: String(agent.maxTurns ?? 0),
      runSeconds: String(agent.runSeconds ?? 0),
      model: agent.model || "",
      babelTier: agent.babelTier || "BT-L2",
      llmProfileId: String(agent.llmProfileId ?? 0),
      webSearch: !!agent.webSearch,
      interactiveShell: !!agent.interactiveShell,
      description: agent.description || "",
      wrapup: agent.wrapup || "",
      prompt: agent.prompt || "",
      vars: JSON.stringify(agent.promptVariables || {}, null, 2),
      enabledTools: new Set(detail.vis.enabledTools || []),
      enabledSkills: new Set(detail.vis.enabledSkills || []),
      enabledMcp: new Set(detail.vis.enabledMcp || []),
      preview: "",
      ovPid: "", ovEffort: "", ovPrompt: "",
    };

    function sync() {
      const s = (k, id) => { const x = $("#" + id); if (x) f[k] = x.value; };
      s("maxTurns", "a-turns"); s("runSeconds", "a-secs"); s("model", "a-model");
      s("babelTier", "a-tier"); s("llmProfileId", "a-pid"); s("description", "a-desc");
      s("wrapup", "a-wrapup"); s("prompt", "a-prompt"); s("vars", "a-vars");
      const ws = $("#a-web"); if (ws) f.webSearch = ws.checked;
      const sh = $("#a-shell"); if (sh) f.interactiveShell = sh.checked;
      document.querySelectorAll("[data-vis-tool]").forEach((e) => { if (e.checked) f.enabledTools.add(e.dataset.visTool); else f.enabledTools.delete(e.dataset.visTool); });
      document.querySelectorAll("[data-vis-skill]").forEach((e) => { if (e.checked) f.enabledSkills.add(e.dataset.visSkill); else f.enabledSkills.delete(e.dataset.visSkill); });
      document.querySelectorAll("[data-vis-mcp]").forEach((e) => { if (e.checked) f.enabledMcp.add(e.dataset.visMcp); else f.enabledMcp.delete(e.dataset.visMcp); });
    }
    const parseVars = () => { try { const x = JSON.parse(f.vars || "{}"); return x && typeof x === "object" ? x : {}; } catch { return {}; } };

    async function saveConfig() {
      sync();
      try {
        await api(`/business/agents/${encodeURIComponent(key)}/config`, { method: "PUT", body: {
          maxTurns: Number(f.maxTurns) || 0, runSeconds: Number(f.runSeconds) || 0,
          webSearch: f.webSearch, interactiveShell: f.interactiveShell,
          llmProfileId: Number(f.llmProfileId) || 0, model: f.model.trim(),
          babelTier: f.babelTier.trim(), description: f.description.trim(), wrapup: f.wrapup,
          promptVariables: parseVars(),
          enabledTools: [...f.enabledTools], enabledSkills: [...f.enabledSkills], enabledMcp: [...f.enabledMcp],
        }});
        toast("配置已保存 · 下一次模型调用生效");
        if (onSaved) onSaved();
      } catch (e) { toast("保存失败：" + e.message, "err"); }
    }
    async function savePrompt() {
      sync();
      try {
        await api(`/business/agents/${encodeURIComponent(key)}/prompt`, { method: "PUT", body: { prompt: f.prompt, variables: parseVars() } });
        toast("提示词已保存（生成新版本）");
        if (onSaved) onSaved();
      } catch (e) { toast("保存失败：" + e.message, "err"); }
    }
    async function previewPrompt() {
      sync();
      try {
        const r = await api(`/business/agents/${encodeURIComponent(key)}/prompt/preview`, { method: "POST", body: {
          prompt: f.prompt, taskGoal: $("#a-prev-goal")?.value || "", taskTarget: $("#a-prev-target")?.value || "", variables: parseVars(),
        }});
        const d = r.data || {};
        f.preview = `渲染后 ${d.bytes ?? 0} 字节 · ${(d.unresolvedVariables || []).length ? "未解析变量：" + d.unresolvedVariables.join(",") : "变量全部解析"}\n\n${d.rendered || ""}`;
        humanUI.rerender();
      } catch (e) { toast("预览失败：" + e.message, "err"); }
    }
    async function saveVisibility() {
      sync();
      try {
        await api(`/business/agents/${encodeURIComponent(key)}/visibility`, { method: "PUT", body: {
          tools: [...f.enabledTools], skills: [...f.enabledSkills], mcp: [...f.enabledMcp],
        }});
        toast("可见性已保存");
      } catch (e) { toast("保存失败：" + e.message, "err"); }
    }

    function renderConfig() {
      return (
        '<div class="hu-hint">优先级：Agent 绑定 &gt; 任务 / 会话指定 &gt; 全局激活。改动在下一次模型调用生效。</div>' +
        '<div class="hu-grid-2">' +
        field("最大回合", '<input class="hu-input" id="a-turns" inputmode="numeric" value="' + esc(f.maxTurns) + '"/>', "0 = 不限") +
        field("单次运行秒数", '<input class="hu-input" id="a-secs" inputmode="numeric" value="' + esc(f.runSeconds) + '"/>', "0 = 不限") +
        "</div>" +
        '<div class="hu-grid-2">' +
        field("模型", '<input class="hu-input mono" id="a-model" value="' + esc(f.model) + '"/>') +
        field("BabelTele 档位", '<input class="hu-input" id="a-tier" value="' + esc(f.babelTier) + '"/>') +
        "</div>" +
        '<div class="hu-grid-2">' +
        field("LLM 通道 ID", '<input class="hu-input" id="a-pid" inputmode="numeric" value="' + esc(f.llmProfileId) + '"/>', "0 = 按任务/角色路由") +
        field("描述", '<input class="hu-input" id="a-desc" value="' + esc(f.description) + '"/>') +
        "</div>" +
        '<div style="display:flex;gap:20px;flex-wrap:wrap">' +
        '<label class="hu-check"><input type="checkbox" id="a-web"' + (f.webSearch ? " checked" : "") + '/> 联网搜索</label>' +
        '<label class="hu-check"><input type="checkbox" id="a-shell"' + (f.interactiveShell ? " checked" : "") + '/> 交互 Shell</label>' +
        "</div>" +
        field("系统提示词", '<textarea class="hu-input mono" id="a-prompt" rows="8" placeholder="留空则使用内置默认提示词">' + esc(f.prompt) + "</textarea>", "支持变量，见下方预览") +
        '<div class="hu-grid-2">' +
        field("预览 taskGoal", '<input class="hu-input" id="a-prev-goal" placeholder="预览用 taskGoal"/>') +
        field("预览 taskTarget", '<input class="hu-input" id="a-prev-target" placeholder="预览用 taskTarget"/>') +
        "</div>" +
        '<div class="hu-hint" style="display:flex;gap:8px"><button class="btn btn-sm" data-hu="preview">预览渲染</button><button class="btn btn-sm" data-hu="saveprompt">保存提示词（生成新版本）</button></div>' +
        (f.preview ? '<pre class="code" style="white-space:pre-wrap">' + esc(f.preview) + "</pre>" : "") +
        collapsible("agvars", "提示词变量（JSON）", field("变量", '<textarea class="hu-input mono" id="a-vars" rows="4">' + esc(f.vars) + "</textarea>")) +
        '<div class="hu-hint">版本历史：' + esc(String((detail.chain.versions || []).length)) + " 个版本</div>"
      );
    }

    function renderWrapup() {
      return (
        '<div class="hu-hint">当此 Agent 因<b>超时</b>或<b>步数耗尽</b>被终止时，系统注入这段提示词跑一轮收尾，确保留下可用结论。</div>' +
        field("收尾提示词", '<textarea class="hu-input mono" id="a-wrapup" rows="8">' + esc(f.wrapup) + "</textarea>", "留空使用内置默认") +
        '<div class="hu-hint">保存后下次运行生效。当前已有内容：' + esc(String((f.wrapup || "").length)) + " 字符</div>"
      );
    }

    function checkGrid(label, attr, items, selected) {
      if (!items.length) return '<div class="hu-hint">' + esc(label) + "：暂无</div>";
      return '<div class="hu-hint">' + esc(label) + "（已选 " + selected.size + "/" + items.length + "）</div>" +
        '<div class="hu-check-grid">' + items.map((x) => {
          const name = typeof x === "string" ? x : (x.name || x.key || "");
          return '<label class="hu-check"><input type="checkbox" ' + attr + '="' + esc(name) + '"' + (selected.has(name) ? " checked" : "") + "/>" + esc(name) + "</label>";
        }).join("") + "</div>";
    }
    function renderVisibility() {
      const hostInfo = detail.vis.hostTools && detail.vis.hostTools.total != null
        ? '<br/>宿主环境工具：已探测可用 ' + esc(detail.vis.hostTools.available) + '/' + esc(detail.vis.hostTools.total) + ' 个（可用工具清单与用途会注入执行型 Agent 提示，可直接经 bash 调用；hostenv_inventory/install/job 仅授予 hostfix）。'
        : "";
      return (
        '<div class="hu-hint">工具白名单规则：全部不勾选（空列表）= 注入全部启用中的领域工具与自定义工具（并非“不注入”）；勾选后严格按勾选白名单过滤（不会回退全量，保存未知工具名会被拒绝）。运行时强制补齐 bash 与只读工具（' +
          esc((detail.vis.alwaysTools || []).filter((n) => n !== "bash").join(", ")) +
          '；可在「工具」页通过系统工具覆写全局停用并配置描述/参数默认值）；配置了可用 MCP 服务时追加 mcp_call / mcp_describe / refresh_mcp（受 MCP visibility_agents 约束）。列表中的自定义工具来自「工具」页自定义工具（启用后自动出现）；search_tools 可按需检索并延迟解锁工具 Schema。技能与 MCP 未勾选（空列表）= 全部已启用项；技能勾选后检索与 load_skill 均严格限定在绑定范围内（技能 frontmatter 的 mcps 声明可解锁对应 MCP 服务，仍受服务全局启用约束）。' + hostInfo + '</div>' +
        checkGrid("领域工具", "data-vis-tool", detail.vis.availableTools || [], f.enabledTools) +
        checkGrid("技能", "data-vis-skill", (detail.vis.availableSkills || []).map((s) => s.name || s), f.enabledSkills) +
        checkGrid("MCP 服务", "data-vis-mcp", (detail.vis.availableMcp || []).map((m) => m.name || m), f.enabledMcp) +
        '<button class="btn btn-sm" data-hu="savevis">保存可见性</button>'
      );
    }

    function renderTriggers() {
      return (
        '<div class="hu-hint">触发器命中后写入任务 hint：on_start / on_complete / on_finding / manual / schedule。</div>' +
        dataTable(["ID", "名称", "类型", "条件", "动作模板", "启用", "操作"], detail.triggers, (t) =>
          "<tr><td>" + t.triggerId + "</td><td><b>" + esc(t.name) + "</b></td><td>" + badge(t.kind, "tier") + "</td><td class='mono'>" + esc(t.conditionExpr || "-") + "</td><td class='mono'>" + esc((t.actionTemplate || "").slice(0, 50)) + "</td><td>" + (t.enabled ? "启用" : "停用") + "</td><td class='ops'><button class='btn btn-sm' data-hu='tredit' data-id='" + t.triggerId + "'>编辑</button><button class='btn btn-sm' data-hu='trtoggle' data-id='" + t.triggerId + "'>切换</button><button class='btn btn-sm btn-danger' data-hu='trdel' data-id='" + t.triggerId + "'>删除</button></td></tr>", "暂无触发器") +
        collapsible("trnew", "＋ 新增触发器",
          '<div class="hu-grid-2">' +
          field("名称", '<input class="hu-input" id="t-name" placeholder="触发器名称"/>') +
          field("类型", '<select class="hu-input" id="t-kind"><option>manual</option><option>on_start</option><option>on_complete</option><option>on_finding</option><option>schedule</option></select>') +
          "</div>" +
          field("条件", '<input class="hu-input" id="t-cond" placeholder="关键词，逗号=AND，!排除"/>') +
          field("动作模板", '<input class="hu-input" id="t-action" placeholder="{task_name} 等变量"/>') +
          '<button class="btn btn-sm btn-primary" data-hu="tradd">新增</button>')
      );
    }

    function renderRoute() {
      return (
        '<div class="hu-hint">' + esc(detail.route.note || "按任务/角色路由") + "</div>" +
        '<div class="meta-row">' + badge("通道 ID " + (detail.route.llmProfileId ?? 0), "tier") + "</div>" +
        collapsible("ovnew", "＋ 新增通道覆盖",
          '<div class="hu-grid-2">' +
          field("通道 profileId", '<input class="hu-input" id="ov-pid" inputmode="numeric" placeholder="通道 ID"/>') +
          field("effort", '<input class="hu-input" id="ov-effort" placeholder="high / low"/>') +
          "</div>" +
          field("覆盖提示词", '<input class="hu-input" id="ov-prompt" placeholder="可空"/>') +
          '<button class="btn btn-sm btn-primary" data-hu="ovadd">保存覆盖</button>') +
        dataTable(["通道", "effort", "覆盖提示词", "更新时间", "操作"], detail.route.overrides || [], (o) =>
          "<tr><td>#" + o.profileId + "</td><td>" + esc(o.effort || "") + "</td><td class='mono'>" + esc((o.prompt || "").slice(0, 60)) + "</td><td class='mono'>" + esc(o.updatedAt || "") + "</td><td class='ops'><button class='btn btn-sm btn-danger' data-hu='ovdel' data-id='" + o.profileId + "'>删除</button></td></tr>", "暂无覆盖")
      );
    }

    function render() {
      const body = f.tab === "config" ? renderConfig() : f.tab === "wrapup" ? renderWrapup() :
        f.tab === "visibility" ? renderVisibility() : f.tab === "triggers" ? renderTriggers() : renderRoute();
      return tabs(TABS, f.tab) + '<div style="margin-top:12px">' + body + "</div>";
    }

    function footer() {
      return (
        '<span class="hu-hint">' + esc(key) + (agent.builtin ? " · 内置" : " · 自定义") + "</span>" +
        '<span class="spacer"></span>' +
        (f.tab === "config" ? '<button class="btn btn-primary btn-sm" data-hu="savecfg">保存配置</button>' :
         f.tab === "wrapup" ? '<button class="btn btn-primary btn-sm" data-hu="savewrapup">保存收尾</button>' : "") +
        '<button class="btn btn-sm" data-hu="close">关闭</button>'
      );
    }

    const actions = {
      savecfg: saveConfig,
      saveprompt: savePrompt,
      preview: previewPrompt,
      savevis: saveVisibility,
      savewrapup: async () => { sync(); try { await api(`/business/agents/${encodeURIComponent(key)}/config`, { method: "PUT", body: { wrapup: f.wrapup } }); toast("收尾提示词已保存"); } catch (e) { toast("保存失败：" + e.message, "err"); } },
      close: () => humanUI.closeSheet(true),
      tradd: async () => { try { await api(`/business/agents/${encodeURIComponent(key)}/triggers`, { method: "POST", body: { name: $("#t-name").value.trim(), kind: $("#t-kind").value, conditionExpr: $("#t-cond").value.trim(), actionTemplate: $("#t-action").value.trim(), priority: 0 } }); toast("触发器已新增"); detail.triggers = (await api(`/business/agents/${encodeURIComponent(key)}/triggers`)).data || []; humanUI.rerender(); } catch (e) { toast("新增失败：" + e.message, "err"); } },
      tredit: (_e, el) => editTrigger(el.dataset.id),
      trtoggle: async (_e, el) => { try { await api(`/business/agents/${encodeURIComponent(key)}/triggers/${el.dataset.id}/toggle`, { method: "PUT" }); detail.triggers = (await api(`/business/agents/${encodeURIComponent(key)}/triggers`)).data || []; humanUI.rerender(); } catch (e) { toast("操作失败：" + e.message, "err"); } },
      trdel: async (_e, el) => { if (!confirm("确认删除该触发器？")) return; try { await api(`/business/agents/${encodeURIComponent(key)}/triggers/${el.dataset.id}`, { method: "DELETE" }); detail.triggers = (await api(`/business/agents/${encodeURIComponent(key)}/triggers`)).data || []; humanUI.rerender(); } catch (e) { toast("删除失败：" + e.message, "err"); } },
      ovadd: async () => { try { await api(`/business/agents/${encodeURIComponent(key)}/llm-overrides`, { method: "POST", body: { profileId: Number($("#ov-pid").value) || 0, effort: $("#ov-effort").value.trim(), prompt: $("#ov-prompt").value.trim() } }); toast("覆盖已保存"); detail.route = (await api(`/business/agents/${encodeURIComponent(key)}/llm-route`)).data || {}; humanUI.rerender(); } catch (e) { toast("保存失败：" + e.message, "err"); } },
      ovdel: async (_e, el) => { if (!confirm("确认删除该覆盖？")) return; try { await api(`/business/agents/${encodeURIComponent(key)}/llm-overrides/${el.dataset.id}`, { method: "DELETE" }); detail.route = (await api(`/business/agents/${encodeURIComponent(key)}/llm-route`)).data || {}; humanUI.rerender(); } catch (e) { toast("删除失败：" + e.message, "err"); } },
    };

    async function editTrigger(id) {
      const t = detail.triggers.find((x) => String(x.triggerId) === id);
      if (!t) return;
      const name = prompt("触发器名称", t.name || "");
      if (name === null) return;
      const cond = prompt("条件（关键词，逗号=AND，!排除）", t.conditionExpr || "");
      if (cond === null) return;
      try {
        await api(`/business/agents/${encodeURIComponent(key)}/triggers/${id}`, { method: "PUT", body: { name, conditionExpr: cond, kind: t.kind, actionTemplate: t.actionTemplate, priority: t.priority, enabled: t.enabled } });
        toast("已更新"); detail.triggers = (await api(`/business/agents/${encodeURIComponent(key)}/triggers`)).data || []; humanUI.rerender();
      } catch (e) { toast("更新失败：" + e.message, "err"); }
    }

    humanUI.openSheet({
      title: `编辑 Agent · ${agent.agentName || key}`,
      description: `标识 ${key} · ${agent.builtin ? "内置" : "自定义"}。配置分层展示，保存后下一次调用生效。`,
      width: "min(760px, 96vw)",
      render, footer, actions,
      dirty: () => !!(f.prompt || f.description),
    });

    function bindTabs() {
      setTimeout(() => {
        document.querySelectorAll("#hu-sheet-body [data-hu-tab]").forEach((el) => {
          if (el.__bound) return; el.__bound = true;
          el.onclick = () => { sync(); f.tab = el.dataset.huTab; humanUI.rerender(); bindTabs(); };
        });
      }, 0);
    }
    bindTabs();
  }

  /** 新建 Agent 对话（对齐原版：key 格式实时校验） */
  function openCreate(onCreated) {
    openModal("新建自定义 Agent",
      '<div class="form-stack">' +
      '<p class="hint">创建一个会话型助手。key 用于内部标识，创建后不可更改；名称与描述用于识别。</p>' +
      '<label>Agent Key（小写字母开头，仅字母数字下划线）<input id="na-key" placeholder="如 custom-recon"/></label>' +
      '<div class="field-error" id="na-key-err"></div>' +
      '<label>显示名称<input id="na-name" placeholder="如 自定义侦察"/></label>' +
      '<label>描述<textarea id="na-desc" rows="3" placeholder="这个 Agent 负责什么"></textarea></label>' +
      '<div class="ops"><button class="btn btn-primary" id="na-save">创建</button></div></div>', true);
    const keyEl = $("#na-key");
    const validate = () => {
      const ok = /^[a-z][a-z0-9_]*$/.test(keyEl.value.trim());
      $("#na-key-err").textContent = keyEl.value && !ok ? "key 需以小写字母开头，只能包含小写字母、数字和下划线" : "";
      return ok;
    };
    keyEl.oninput = validate;
    $("#na-save").onclick = async () => {
      if (!validate() || !$("#na-name").value.trim()) { toast("请填写合法的 key 与名称", "err"); return; }
      try {
        await api("/business/agent", { method: "POST", body: {
          agentKey: keyEl.value.trim(), agentName: $("#na-name").value.trim(),
          description: $("#na-desc").value.trim(), role: "worker", model: "llm-pool",
          babelTier: "BT-L2", prompt: "", tools: [], enabled: true,
        }});
        toast("Agent 已创建"); closeModal(); if (onCreated) onCreated(keyEl.value.trim());
      } catch (e) { toast("创建失败：" + e.message, "err"); }
    };
  }

  ctx.views.agents = async (el) => {
    const list = await loadOverview();
    if (!state.agentKey || !list.some((a) => a.agentKey === state.agentKey)) state.agentKey = list.length ? list[0].agentKey : "planner";

    async function refresh() {
      const data = await loadOverview();
      render(data);
    }

    function render(list) {
      const cards = list.map((a) => card(
        '<div class="hu-card-title">' +
        '<span style="color:var(--muted)">◆</span>' + esc(a.agentName || a.agentKey) +
        '<code style="font-size:11px;color:var(--muted)">' + esc(a.agentKey) + "</code>" +
        (a.builtin ? pill("内置", "muted") : pill("自定义", "info")) +
        (a.enabled === false ? pill("已停用", "danger") : "") +
        "</div>" +
        '<div class="hu-card-note">' + esc(a.description || "（无描述）") + "</div>" +
        '<div class="hu-card-meta" style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">' +
        '<span class="hu-pill">角色 ' + esc(a.role || "-") + "</span>" +
        '<span class="hu-pill">档位 ' + esc(a.babelTier || "-") + "</span>" +
        "</div>" +
        '<div style="display:flex;gap:6px;margin-top:10px">' +
        '<button class="btn btn-sm btn-primary" style="flex:1" data-edit="' + esc(a.agentKey) + '">配置</button>' +
        (!a.builtin ? '<button class="btn btn-sm btn-danger" data-del="' + esc(a.agentKey) + '">删除</button>' : "") +
        "</div>",
        { attr: 'data-key="' + esc(a.agentKey) + '"' },
      )).join("");

      el.innerHTML =
        '<div class="card"><div class="card-head"><div><b>Agent</b>' +
        '<p class="hu-hint" style="margin:2px 0 0">卡片式管理 · 点击「配置」在抽屉里分标签编辑：配置 / 提示词 / 收尾 / 工具 / 触发器 / LLM 路由。</p></div>' +
        '<button class="btn btn-sm btn-primary" id="ag-create">＋ 新建 Agent</button></div>' +
        '<div class="card-body"><div class="hu-grid">' + cards + "</div></div></div>";

      $("#ag-create").onclick = () => openCreate(refresh);
      el.querySelectorAll("[data-edit]").forEach((b) => b.onclick = () => {
        const a = list.find((x) => x.agentKey === b.dataset.edit);
        if (a) openEditor(a, refresh);
      });
      el.querySelectorAll("[data-del]").forEach((b) => b.onclick = async () => {
        if (!confirm("确认删除该 Agent？")) return;
        try { await api("/business/agent/" + encodeURIComponent(b.dataset.del), { method: "DELETE" }); toast("已删除"); refresh(); }
        catch (e) { toast("删除失败：" + e.message, "err"); }
      });
    }

    render(list);
  };
}
