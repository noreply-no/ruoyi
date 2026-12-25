// 技能/MCP/凭据/模板 管理页增强（对齐 预设引导 + 抽屉表单）：
// - MCP：预设卡片一键填充（原来预设只是 badge，点了没用）
// - 凭据：新增改抽屉，密文说明更清楚
// - 模板：套用改为卡片选择 + 目标确认
// @ts-check

/**
 * @param {any} ctx
 */
export function enhanceManage(ctx) {
  const { $, $$, api, esc, toast, badge, humanUI, navigate, state } = ctx;
  const { card, field, pill } = humanUI;

  /* ---------- MCP 预设抽屉 ---------- */
  const originalSkills = ctx.views.skills;
  if (originalSkills && !originalSkills.__enhanced) {
    ctx.views.skills = async (el, params) => {
      await originalSkills(el, params);
      const addBtn = $("#mc-add", el);
      if (!addBtn) return;
      const presets = (await api("/business/mcp/presets").catch(() => ({ data: [] }))).data || [];

      // 隐藏平铺表单，加「添加 MCP」按钮到 card-head
      const grid = addBtn.closest(".form-grid");
      if (grid) grid.style.display = "none";
      const cardEl = addBtn.closest(".card");
      const head = cardEl?.querySelector(".card-head");
      if (head && !$("#mc-add-sheet", head)) {
        const b = document.createElement("button");
        b.className = "btn btn-sm btn-primary"; b.id = "mc-add-sheet"; b.textContent = "＋ 添加 MCP";
        head.appendChild(b); b.onclick = () => openMcpSheet();
      }

      function openMcpSheet() {
        const f = { name: "", transport: "stdio", command: "", url: "", headers: "", preset: "" };
        const render = () =>
          '<div class="hu-hint">点击预设一键填充配置，确认后再保存；预设只是模板，不会覆盖已有服务。</div>' +
          (presets.length ? '<div class="hu-grid" style="max-height:220px;overflow:auto">' + presets.map((p) => card(
            '<div class="hu-card-title">' + pill(p.transport, p.transport === "http" ? "info" : "muted") + esc(p.name) + (f.preset === p.name ? '<span style="margin-left:auto;color:var(--primary)">✓</span>' : "") + "</div>" +
            '<div class="hu-card-note">' + esc(p.description || "") + "</div>" +
            '<div class="hu-card-url">' + esc(p.command || p.url || "") + "</div>",
            { selected: f.preset === p.name, attr: 'data-mcp-preset="' + esc(p.name) + '"' },
          )).join("") + "</div>" : "") +
          '<div class="hu-grid-2">' +
          field("名称", '<input class="hu-input" id="m-name" value="' + esc(f.name) + '"/>', "", true) +
          field("传输", '<select class="hu-input" id="m-transport"><option value="stdio"' + (f.transport === "stdio" ? " selected" : "") + '>stdio</option><option value="http"' + (f.transport === "http" ? " selected" : "") + '>http</option></select>') +
          "</div>" +
          field("command（stdio）", '<input class="hu-input mono" id="m-cmd" value="' + esc(f.command) + '" placeholder="npx -y ..."/>') +
          field("url（http）", '<input class="hu-input mono" id="m-url" value="' + esc(f.url) + '" placeholder="https://.../mcp"/>') +
          field("headers JSON（http）", '<input class="hu-input mono" id="m-headers" value="' + esc(f.headers) + '" placeholder=\'{"Authorization":"Bearer ..."}\'/>');
        const sync = () => {
          const v = (id) => { const e = $("#" + id); return e ? e.value : undefined; };
          if (v("m-name") !== undefined) f.name = v("m-name");
          if (v("m-transport") !== undefined) f.transport = v("m-transport");
          if (v("m-cmd") !== undefined) f.command = v("m-cmd");
          if (v("m-url") !== undefined) f.url = v("m-url");
          if (v("m-headers") !== undefined) f.headers = v("m-headers");
        };
        humanUI.openSheet({
          title: "添加 MCP 服务", description: "从预设一键填充，或手动填写。保存后点「刷新」拉取工具清单。",
          width: "min(680px, 96vw)", render,
          footer: () => '<span class="spacer"></span><button class="btn btn-sm btn-primary" data-hu="save">保存</button>',
          actions: {
            save: async () => {
              sync();
              if (!f.name.trim()) return toast("请填写名称", "err");
              try {
                const body = { name: f.name.trim(), transport: f.transport, command: f.command.trim(), url: f.url.trim() };
                if (f.headers.trim()) { try { body.headers = JSON.parse(f.headers); } catch { return toast("headers 不是合法 JSON", "err"); } }
                await api("/business/mcp", { method: "POST", body });
                toast("MCP 服务已添加"); humanUI.closeSheet(true); navigate("skills");
              } catch (e) { toast("保存失败：" + e.message, "err"); }
            },
          },
        });
        setTimeout(() => {
          document.querySelectorAll("#hu-sheet-body [data-mcp-preset]").forEach((el) => {
            el.onclick = () => {
              const p = presets.find((x) => x.name === el.dataset.mcpPreset);
              if (!p) return;
              sync(); f.preset = p.name; f.name = p.name; f.transport = p.transport; f.command = p.command || ""; f.url = p.url || "";
              humanUI.rerender(); bindPresets();
            };
          });
        }, 0);
        function bindPresets() {
          setTimeout(() => {
            document.querySelectorAll("#hu-sheet-body [data-mcp-preset]").forEach((el) => {
              el.onclick = () => {
                const p = presets.find((x) => x.name === el.dataset.mcpPreset);
                if (!p) return;
                sync(); f.preset = p.name; f.name = p.name; f.transport = p.transport; f.command = p.command || ""; f.url = p.url || "";
                humanUI.rerender(); bindPresets();
              };
            });
          }, 0);
        }
      }
    };
    ctx.views.skills.__enhanced = true;
  }

  /* ---------- 凭据新增抽屉 ---------- */
  const originalCreds = ctx.views.credentials;
  if (originalCreds && !originalCreds.__enhanced) {
    ctx.views.credentials = async (el, params) => {
      await originalCreds(el, params);
      const taskId = state.credTask || "1";
      const addBtn = $("#cd-add", el);
      if (!addBtn) return;
      const grid = addBtn.closest(".form-grid");
      if (grid) grid.style.display = "none";
      const cardEl = addBtn.closest(".card");
      const head = cardEl?.querySelector(".card-head");
      if (head && !$("#cd-add-sheet", head)) {
        const b = document.createElement("button");
        b.className = "btn btn-sm btn-primary"; b.id = "cd-add-sheet"; b.textContent = "＋ 新增凭据";
        head.appendChild(b); b.onclick = () => openCredSheet();
      }
      function openCredSheet() {
        const f = { name: "", username: "", secret: "", url: "" };
        humanUI.openSheet({
          title: "新增凭据", description: "密码加密存储、不回显；保存后可点「登录自检」验证可用性。",
          width: "min(520px, 94vw)",
          render: () =>
            field("凭据名称", '<input class="hu-input" id="cr-name" placeholder="如 测试账号" value="' + esc(f.name) + '"/>', "", true) +
            '<div class="hu-grid-2">' +
            field("用户名", '<input class="hu-input" id="cr-user" value="' + esc(f.username) + '"/>') +
            field("登录 URL", '<input class="hu-input mono" id="cr-url" placeholder="https://..." value="' + esc(f.url) + '"/>') +
            "</div>" +
            humanUI.keyField("cr-pass", "", "密码（加密存储，不回显）"),
          footer: () => '<span class="spacer"></span><button class="btn btn-sm btn-primary" data-hu="save">保存</button>',
          actions: {
            save: async () => {
              const v = (id) => { const e = $("#" + id); return e ? e.value : ""; };
              const name = v("cr-name").trim();
              if (!name) return toast("请填写凭据名称", "err");
              try {
                await api("/business/credential", { method: "POST", body: {
                  taskId: Number(taskId), name, username: v("cr-user").trim(), secret: v("cr-pass"), loginUrl: v("cr-url").trim(),
                }});
                toast("凭据已加密保存"); humanUI.closeSheet(true); navigate("credentials");
              } catch (e) { toast("保存失败：" + e.message, "err"); }
            },
          },
        });
        humanUI.bindKeyToggle(document.querySelector("#hu-sheet-body"));
      }
    };
    ctx.views.credentials.__enhanced = true;
  }

  /* ---------- 模板套用改为卡片选择 ---------- */
  const originalTpl = ctx.views.templates;
  if (originalTpl && !originalTpl.__enhanced) {
    ctx.views.templates = async (el, params) => {
      await originalTpl(el, params);
      const createBtn = $("#tp-create", el);
      if (!createBtn) return;
      const grid = createBtn.closest(".form-grid");
      if (grid) grid.style.display = "none";
      const cardEl = createBtn.closest(".card");
      const head = cardEl?.querySelector(".card-head");
      if (head && !$("#tp-create-sheet", head)) {
        const b = document.createElement("button");
        b.className = "btn btn-sm btn-primary"; b.id = "tp-create-sheet"; b.textContent = "套用模板建任务";
        head.appendChild(b); b.onclick = () => openTplSheet();
      }
      const tpls = (await api("/business/task-template/list").catch(() => ({ data: [] }))).data || [];
      function openTplSheet() {
        let chosen = tpls[0]?.templateId || 0;
        const render = () =>
          '<div class="hu-hint">选一个模板，自动带入目标描述、验收目标与初始意图；确认授权目标后创建。</div>' +
          '<div class="hu-grid" style="max-height:260px;overflow:auto">' + tpls.map((t) => card(
            '<div class="hu-card-title">' + pill(t.category || "默认", "muted") + esc(t.templateName) + (chosen === t.templateId ? '<span style="margin-left:auto;color:var(--primary)">✓</span>' : "") + "</div>" +
            '<div class="hu-card-note">' + esc(t.description || "") + "</div>" +
            '<div class="hu-card-meta">' + esc(t.babelTier || "") + " · " + esc(String((t.playbook || []).length)) + " 个初始意图</div>",
            { selected: chosen === t.templateId, attr: 'data-tpl="' + t.templateId + '"' },
          )).join("") + "</div>" +
          '<div class="hu-grid-2">' +
          field("任务名称（可选）", '<input class="hu-input" id="t-name" placeholder="留空自动命名"/>') +
          field("授权目标", '<input class="hu-input mono" id="t-target" value="http://127.0.0.1:8080"/>', "", true) +
          "</div>";
        humanUI.openSheet({
          title: "套用模板创建任务", description: "两步：选模板 → 确认目标。",
          width: "min(660px, 96vw)", render,
          footer: () => '<span class="spacer"></span><button class="btn btn-sm btn-primary" data-hu="create">创建任务</button>',
          actions: {
            create: async () => {
              const target = $("#t-target")?.value.trim() || "";
              if (!target) return toast("请填写授权目标", "err");
              if (!chosen) return toast("请选择模板", "err");
              const body = { templateId: Number(chosen), target };
              const n = $("#t-name")?.value.trim(); if (n) body.taskName = n;
              try {
                const r = await api("/business/task/from-template", { method: "POST", body });
                toast("任务已创建 #" + (r.data?.taskId || "") + "，预置意图 " + (r.data?.intents || 0) + " 条");
                humanUI.closeSheet(true); state.engineTask = String(r.data.taskId); location.hash = "#/engine";
              } catch (e) { toast("创建失败：" + e.message, "err"); }
            },
          },
        });
        const bind = () => setTimeout(() => {
          document.querySelectorAll("#hu-sheet-body [data-tpl]").forEach((el) => {
            el.onclick = () => { chosen = Number(el.dataset.tpl); humanUI.rerender(); bind(); };
          });
        }, 0);
        bind();
      }
    };
    ctx.views.templates.__enhanced = true;
  }
}
