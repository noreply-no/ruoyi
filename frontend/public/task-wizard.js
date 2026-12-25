// 新建任务向导（对齐 TaskTemplateControls + 分步表单）：
// 第 1 步选模板一键填充描述/目标/分类 → 第 2 步确认目标与 Agent 模式 → 第 3 步核对并创建。
// @ts-check
import { createSourceTaskPicker } from "./source-task-picker.js";

const MAX_SOURCE_TASKS = 8;

/**
 * @param {{
 *   humanUI: any, api: any, esc: any, toast: any, navigate: any,
 *   openWorkbench: (id:any)=>Promise<void>, state: any,
 * }} deps
 */
export function createTaskWizard({ humanUI, api, apiMultipart, esc, toast, navigate, openWorkbench, llmChain }) {
  const sourcePicker = createSourceTaskPicker({ esc });
  const UPLOAD_MARKER = "【上传文件（绝对路径）】";
  function fmtBytes(n) {
    if (n >= 1 << 20) return (n / (1 << 20)).toFixed(1) + " MB";
    if (n >= 1 << 10) return (n / (1 << 10)).toFixed(1) + " KB";
    return n + " B";
  }
  function appendUploads(desc, atts) {
    const bullets = atts.map((a) => "- " + (a.abs ?? a.path) + "（" + fmtBytes(a.size) + "）").join("\n");
    if (desc.includes(UPLOAD_MARKER)) {
      return desc.replace(/\s*$/, "") + "\n" + bullets + "\n";
    }
    const head = desc.trim() ? desc.replace(/\s*$/, "") + "\n\n" : "";
    return head + UPLOAD_MARKER + " worker 可用 Read/Bash 按路径打开：\n" + bullets + "\n";
  }

  /** 打开新建任务向导 */
  async function openTaskQuickCreate() {
    let templates = [];
    let profiles = [];
    let tasks = [];
    try { const r = await api("/business/task-template/list"); templates = r.data || []; } catch {}
    // LLM 配置链：创建时即可绑定通道，避免任务创建后因未绑定而卡在通道池路由。
    try { const r = await api("/business/llm/profile/list"); profiles = r.data || []; } catch {}
    // 关联任务（对齐 SourceTaskPicker）：可多选已有任务只读继承其黑板/资产/发现
    try { const r = await api("/business/task/list?pageSize=200"); tasks = r.rows || []; } catch {}
    const f = {
      step: 1,
      templateId: "",
      name: "",
      target: "http://127.0.0.1:8080",
      description: "",
      goal: "",
      mode: "llm",
      category: "默认",
      babelTier: "BT-L2",
      llmProfileIds: [],
      activeLlmProfileId: 0,
      sourceTaskIds: [],
      timeoutMin: "",
      maxRounds: 0,
      tokenBudget: 0,
      usdBudget: 0,
      minuteBudget: 0,
      seedFirstIntent: false,
      draftId: "",
      uploadCount: 0,
      uploading: false,
    };

    function applyTemplate(t) {
      f.templateId = String(t.templateId);
      f.description = t.description || "";
      f.goal = (t.goalTemplate || "").replace(/\{target\}/g, f.target);
      if (t.targetTemplate) f.target = t.targetTemplate.replace(/\{target\}/g, f.target);
      f.category = t.category || f.category;
      f.mode = "llm"; // 平台已停用离线 mock 执行，模板统一走真实 LLM 通道
      f.babelTier = t.babelTier || f.babelTier;
      if (!f.name) f.name = `${t.templateName} · ${f.target.replace(/^https?:\/\//, "").slice(0, 24)}`;
      humanUI.rerender();
      rebind();
    }

    const stepHtml = humanUI.steps(["选模板", "填目标", "确认创建"], f.step);

    function renderStep1() {
      return stepHtml +
        '<p class="hu-hint">选一个预设模板，自动填好目标描述、验证目标与 Playbook；也可以跳过模板从第 2 步手动填写。</p>' +
        '<div class="hu-grid">' +
        templates.map((t) => humanUI.card(
          '<div class="hu-card-title">' + humanUI.pill(t.builtin ? "内置" : "自定义", t.builtin ? "info" : "muted") + esc(t.templateName) + "</div>" +
          '<div class="hu-card-note">' + esc(t.description || "") + "</div>" +
          '<div class="hu-card-meta">' + esc(t.category || "") + " · " + esc(t.mode || "") + " · " + esc(String((t.playbook || []).length)) + " 个初始意图</div>",
          { selected: f.templateId === String(t.templateId), attr: 'data-tpl="' + t.templateId + '"' },
        )).join("") +
        (templates.length === 0 ? '<p class="hu-hint">暂无模板，可直接进入下一步手动填写。</p>' : "") +
        "</div>";
    }

    function renderStep2() {
      return stepHtml +
        '<div class="hu-grid-2">' +
        humanUI.field("任务名称", '<input class="hu-input" id="w-name" placeholder="如：Acme 官网越权测试" value="' + esc(f.name) + '"/>') +
        humanUI.field("测试目标（授权范围内）", '<input class="hu-input mono" id="w-target" value="' + esc(f.target) + '"/>', "只测试书面授权范围内的资产", true) +
        "</div>" +
        humanUI.field(
          "描述 / 测试对象与背景",
          '<textarea class="hu-input" id="w-desc" rows="4" placeholder="测试对象、背景、已授权范围…">' + esc(f.description) + "</textarea>" +
            '<div class="hu-upload-row" style="display:flex;align-items:center;gap:8px;margin-top:8px;flex-wrap:wrap">' +
            '<input type="file" id="w-file" multiple style="display:none"/>' +
            '<button type="button" class="btn btn-sm" id="w-upload-btn"' + (f.uploading ? " disabled" : "") + ">" + (f.uploading ? "上传中…" : "📎 上传文件") + "</button>" +
            '<span class="hu-hint" id="w-upload-hint">' +
            (f.uploadCount > 0
              ? "已上传 " + f.uploadCount + " 个文件，绝对路径已追加到描述末尾（可编辑）"
              : "可多选；上传后把文件的绝对路径追加到描述，供 worker 用 Read/Bash 打开") +
            "</span></div>",
        ) +
        humanUI.field("验收目标", '<textarea class="hu-input" id="w-goal" rows="3" placeholder="要验证什么、交付什么证据">' + esc(f.goal) + "</textarea>", "", true) +
        humanUI.field("关联任务", '<div id="w-source-tasks"></div>',
          "最多关联 " + MAX_SOURCE_TASKS + " 个任务。实时只读继承所选任务的持久化黑板、资产范围及相关流量；新任务写入独立黑板。") +
        '<div class="hu-grid-2">' +
        humanUI.field("执行模式", '<select class="hu-input" id="w-mode"><option value="llm" selected>llm（真实 LLM 通道）</option></select>', "需先在「LLM 通道池」配置并激活一个 Base URL 非空的真实通道") +
        humanUI.field("分类", '<input class="hu-input" id="w-category" value="' + esc(f.category) + '"/>') +
        "</div>" +
        humanUI.field("BabelTele 档位", '<select class="hu-input" id="w-tier">' +
          ["BT-L2", "BT-L1", "BT-L3"].map((x) => '<option value="' + x + '"' + (f.babelTier === x ? " selected" : "") + ">" + x + "</option>").join("") + "</select>") +
        // LLM 配置链：对齐 新建任务弹窗（多选有序链），按列表顺序故障转移；首项为当前配置。
        humanUI.field("LLM 配置链", '<div id="w-llm-chain"></div>',
          profiles.length === 0
            ? "尚未配置通道：请先到「LLM 通道池」新增并激活，否则任务无法推进"
            : "按列表顺序故障转移，第一项为当前配置，仅在明确额度不足时切换下一项。",
          profiles.length === 0) +
        '<div class="hu-grid-2">' +
        humanUI.field("任务超时（分钟，0=不限）", '<input class="hu-input" id="w-timeout" type="number" min="0" value="' + esc(f.timeoutMin) + '" placeholder="留空 = 不限时"/>', "到点后优雅收尾并进入 timeout 终态") +
        humanUI.field("最大轮次（0=默认）", '<input class="hu-input" id="w-max-rounds" type="number" min="0" value="' + esc(f.maxRounds) + '"/>') +
        "</div>" +
        '<div class="hu-grid-2">' +
        humanUI.field("Token 预算（0=不限）", '<input class="hu-input" id="w-token-budget" type="number" min="0" value="' + esc(f.tokenBudget) + '"/>') +
        humanUI.field("USD 预算（0=不限）", '<input class="hu-input" id="w-usd-budget" type="number" min="0" step="0.01" value="' + esc(f.usdBudget) + '"/>') +
        "</div>" +
        humanUI.field("分钟预算（0=不限）", '<input class="hu-input" id="w-minute-budget" type="number" min="0" value="' + esc(f.minuteBudget) + '"/>') +
        '<label class="hu-check" style="display:flex;align-items:center;gap:8px;margin-top:8px">' +
          '<input type="checkbox" id="w-seed-first"' + (f.seedFirstIntent ? " checked" : "") + "/> 直接下发首个意图（描述+目标）" +
          '<span class="hu-hint">开启后 worker 免等首轮规划直接开跑</span></label>';
    }

    function renderStep3() {
      return stepHtml +
        '<div class="hu-detail" style="padding:12px">' +
        '<div><b>' + esc(f.name || "(未命名)") + "</b> " + humanUI.pill(f.mode, f.mode === "llm" ? "ok" : "muted") + "</div>" +
        '<div class="hu-hint" style="margin-top:6px">目标：<code>' + esc(f.target) + "</code></div>" +
        '<div class="hu-hint">描述：' + esc(f.description || "(空)") + "</div>" +
        '<div class="hu-hint">验收目标：' + esc(f.goal || "(空)") + "</div>" +
        '<div class="hu-hint">分类：' + esc(f.category) + " · 档位：" + esc(f.babelTier) + "</div>" +
        '<div class="hu-hint">关联任务：' + esc(f.sourceTaskIds.length
          ? f.sourceTaskIds.map((id) => {
              const t = tasks.find((x) => Number(x.taskId) === Number(id));
              return "#" + id + (t && t.taskName ? " " + t.taskName : "");
            }).join("、")
          : "无（不继承其他任务上下文）") + "</div>" +
        '<div class="hu-hint">LLM 配置链：' + esc(f.llmProfileIds.length
          ? f.llmProfileIds.map((id) => (profiles.find((p) => Number(p.profileId) === Number(id)) || {}).profileName || ("#" + id)).join(" → ")
          : "跟随 Agent / 全局激活配置") +
          " · 超时：" + (Number(f.timeoutMin) > 0 ? esc(f.timeoutMin) + " 分钟" : "不限") +
          " · 最大轮次：" + (Number(f.maxRounds) > 0 ? esc(f.maxRounds) : "默认") + "</div>" +
        (f.seedFirstIntent ? '<div class="hu-hint">已开启「直接下发首个意图」，worker 创建后立即可开跑</div>' : "") +
        (f.uploadCount > 0 ? '<div class="hu-hint">已附带 ' + f.uploadCount + " 个上传文件（路径已写入描述，创建后迁入任务工作目录）</div>" : "") +
        "</div>" +
        (f.templateId ? '<p class="hu-hint">将套用模板 Playbook，创建时自动写入初始意图。</p>' : '<p class="hu-hint">未选模板：将创建一个空任务，可在工作台添加意图。</p>') +
        '<div class="hu-hint">创建后进入任务工作台，可在那里配置范围、Agent 与 LLM 绑定；未配置真实 LLM 通道时引擎会拒绝启动并提示原因。</div>';
    }

    function sync() {
      const v = (id) => { const e = document.getElementById(id); return e ? e.value : undefined; };
      const set = (k, id) => { const x = v(id); if (x !== undefined) f[k] = x; };
      set("name", "w-name"); set("target", "w-target"); set("description", "w-desc");
      set("goal", "w-goal"); set("mode", "w-mode"); set("category", "w-category");
      set("timeoutMin", "w-timeout"); set("maxRounds", "w-max-rounds");
      set("tokenBudget", "w-token-budget"); set("usdBudget", "w-usd-budget");
      set("minuteBudget", "w-minute-budget");
      const t = v("w-tier"); if (t) f.babelTier = t;
      if (chainCtl) {
        const cv = chainCtl.getValue();
        f.llmProfileIds = cv.profileIds || [];
        f.activeLlmProfileId = cv.activeProfileId || 0;
      }
      const cb = document.getElementById("w-seed-first");
      if (cb) f.seedFirstIntent = !!cb.checked;
    }

    async function uploadFiles(files) {
      if (!files || files.length === 0) return;
      if (!f.draftId) {
        f.draftId = (globalThis.crypto && globalThis.crypto.randomUUID)
          ? globalThis.crypto.randomUUID()
          : "d" + Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
      }
      sync();
      f.uploading = true;
      humanUI.rerender();
      rebind();
      try {
        const fd = new FormData();
        for (const file of files) fd.append("file", file);
        const r = await apiMultipart("/business/task/upload?scope=staging&id=" + encodeURIComponent(f.draftId), fd);
        const atts = r.data?.attachments || [];
        if (!atts.length) throw new Error("未返回附件信息");
        f.description = appendUploads(f.description, atts);
        f.uploadCount += atts.length;
        toast("已上传 " + atts.length + " 个文件，绝对路径已追加到描述");
      } catch (e) {
        toast("上传失败：" + e.message, "err");
      } finally {
        f.uploading = false;
        humanUI.rerender();
        rebind();
        const fi = document.getElementById("w-file");
        if (fi) fi.value = "";
      }
    }

    async function create() {
      sync();
      if (!f.name.trim() || !f.target.trim() || !f.goal.trim()) { toast("请填写任务名称、目标与验收目标", "err"); return; }
      const advanced = {
        llmProfileIds: f.llmProfileIds,
        activeLlmProfileId: f.activeLlmProfileId || (f.llmProfileIds[0] || 0),
        llmProfileId: f.activeLlmProfileId || (f.llmProfileIds[0] || 0),
        timeoutSeconds: Math.max(0, Math.floor(Number(f.timeoutMin) || 0)) * 60,
        maxRounds: Math.max(0, Math.floor(Number(f.maxRounds) || 0)),
        tokenBudget: Math.max(0, Math.floor(Number(f.tokenBudget) || 0)),
        usdBudget: Math.max(0, Number(f.usdBudget) || 0),
        minuteBudget: Math.max(0, Math.floor(Number(f.minuteBudget) || 0)),
        seedFirstIntent: !!f.seedFirstIntent,
        sourceTaskIds: (f.sourceTaskIds || []).slice(0, MAX_SOURCE_TASKS),
      };
      try {
        let r;
        if (f.templateId) {
          r = await api("/business/task/from-template", { method: "POST", body: {
            templateId: Number(f.templateId), taskName: f.name.trim(), target: f.target.trim(),
            description: f.description, goal: f.goal, mode: f.mode, category: f.category, babelTier: f.babelTier,
            uploadDraftId: f.draftId || undefined,
            ...advanced,
          }});
        } else {
          r = await api("/business/task", { method: "POST", body: {
            taskName: f.name.trim(), target: f.target.trim(), goal: f.goal,
            description: f.description, mode: f.mode, category: f.category || "默认", babelTier: f.babelTier,
            uploadDraftId: f.draftId || undefined,
            ...advanced,
          }});
        }
        toast("任务创建成功 #" + (r.data?.taskId ?? ""));
        humanUI.closeSheet(true);
        if (openWorkbench) await openWorkbench(r.data?.taskId); else navigate("tasks");
      } catch (e) { toast("创建失败：" + e.message, "err"); }
    }

    function footer() {
      return (
        (f.step > 1 ? '<button class="btn btn-sm" data-hu="prev">← 上一步</button>' : "") +
        '<span class="spacer"></span>' +
        (f.step < 3
          ? '<button class="btn btn-primary btn-sm" data-hu="next">下一步 →</button>'
          : '<button class="btn btn-primary btn-sm" data-hu="create">创建任务</button>')
      );
    }

    const actions = {
      prev: () => { if (f.step > 1) { sync(); f.step--; humanUI.rerender(); rebind(); } },
      next: () => {
        sync();
        if (f.step === 1) {
          // 选了模板直接推进到确认前先让用户改目标
          f.step = 2;
        } else if (f.step === 2) {
          if (!f.name.trim()) { toast("请填写任务名称", "err"); return; }
          if (!f.target.trim()) { toast("请填写测试目标", "err"); return; }
          if (!f.goal.trim()) { toast("请填写验收目标", "err"); return; }
          f.step = 3;
        }
        humanUI.rerender(); rebind();
      },
      create,
    };

    humanUI.openSheet({
      title: "新建任务",
      description: "选模板一键填充，再确认目标；高级参数保持默认即可开跑。",
      width: "min(680px, 96vw)",
      render: () => (f.step === 1 ? renderStep1() : f.step === 2 ? renderStep2() : renderStep3()),
      footer, actions,
      dirty: () => !!(f.name || f.target !== "http://127.0.0.1:8080" || f.goal || f.description),
    });

    let chainCtl = null;
    function mountChain() {
      const host = document.getElementById("w-llm-chain");
      if (!host || !llmChain) return;
      chainCtl = llmChain.mount(host, {
        profiles: profiles.map((p) => ({
          profileId: p.profileId,
          profileName: p.profileName || ("通道 " + p.profileId),
          model: p.model || "",
          isDefault: !!p.isDefault,
          status: p.status,
        })),
        value: f.llmProfileIds,
        activeId: f.activeLlmProfileId,
        inputId: "w-llm-chain-input",
        onChange: (ids, active) => {
          f.llmProfileIds = ids;
          f.activeLlmProfileId = active;
        },
      });
    }

    function rebind() {
      setTimeout(() => {
        mountChain();
        const srcHost = document.getElementById("w-source-tasks");
        if (srcHost) {
          sourcePicker.mount(srcHost, {
            tasks,
            value: f.sourceTaskIds,
            max: MAX_SOURCE_TASKS,
            inputId: "w-source-tasks-input",
            onChange: (ids) => {
              f.sourceTaskIds = ids;
            },
          });
        }
        document.querySelectorAll("#hu-sheet-body [data-tpl]").forEach((el) => {
          el.onclick = () => {
            const t = templates.find((x) => String(x.templateId) === el.dataset.tpl);
            if (t) { sync(); applyTemplate(t); }
          };
        });
        const upBtn = document.getElementById("w-upload-btn");
        const fi = document.getElementById("w-file");
        if (upBtn && fi) upBtn.onclick = () => fi.click();
        if (fi) fi.onchange = () => uploadFiles(fi.files);
      }, 0);
    }
    rebind();
  }

  return { openTaskQuickCreate };
}
