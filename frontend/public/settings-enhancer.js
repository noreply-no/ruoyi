// 系统设置页增强（对齐 分区导航 + 高级设置开关）：
// 不改变原 views.settings 的字段与保存逻辑，只在渲染后给卡片加分区锚点、吸顶导航与高级折叠。
// @ts-check

const SECTIONS = [
  { id: "sec-security", label: "安全加固", match: ["安全加固", "范围自动审批"] },
  { id: "sec-network", label: "网络与搜索", match: ["联网搜索", "视觉分析", "通知渠道"] },
  { id: "sec-llm", label: "LLM 与定价", match: ["LLM 通道与定价"] },
  { id: "sec-runtime", label: "运行与资源", match: ["流量保留", "峰谷调度", "资源与 GC", "界面偏好", "附件配额"] },
  { id: "sec-defense", label: "安全防线", match: ["安全防线与自动化"] },
  { id: "sec-system", label: "系统与诊断", match: ["API Token", "配置变更审计", "统一操作审计", "持久化运行日志", "运行信息与诊断", "环境能力与宿主助手"] },
];

const ADVANCED = ["安全防线与自动化", "统一操作审计", "持久化运行日志", "配置变更审计", "峰谷调度", "运行信息与诊断"];

/**
 * @param {any} ctx
 */
export function enhanceSettings(ctx) {
  const { $, $$, esc, humanUI } = ctx;
  const original = ctx.views.settings;
  if (!original || original.__enhanced) return;

  ctx.views.settings = async (el) => {
    await original(el);
    const grid = el.querySelector(".settings-grid");
    if (!grid) return;

    // 给每张卡片打分区标记 + 高级标记
    const cards = Array.from(grid.querySelectorAll(":scope > .card"));
    cards.forEach((c) => {
      const titleEl = c.querySelector(".card-head b");
      const title = titleEl ? titleEl.textContent.trim() : "";
      const sec = SECTIONS.find((s) => s.match.some((m) => title.includes(m)));
      c.dataset.section = sec ? sec.id : "sec-system";
      if (ADVANCED.some((m) => title.includes(m))) c.dataset.advanced = "1";
    });

    // 吸顶工具条：高级开关 + 分区导航 chips
    const bar = document.createElement("div");
    bar.className = "hu-settings-bar";
    bar.innerHTML =
      '<div class="hu-settings-bar-row">' +
      '<label class="hu-check"><input type="checkbox" id="set-adv-toggle"/> 显示高级设置</label>' +
      '<span class="hu-hint" style="margin-left:auto">点击分区快速跳转 · 高级项默认隐藏</span>' +
      "</div>" +
      '<nav class="hu-chips">' +
      SECTIONS.map((s) => '<button type="button" class="hu-chip" data-jump="' + s.id + '">' + esc(s.label) + "</button>").join("") +
      "</nav>";
    el.insertBefore(bar, grid);

    // 分区标题插入到每个分区第一张卡片前
    SECTIONS.forEach((s) => {
      const first = cards.find((c) => c.dataset.section === s.id);
      if (!first) return;
      const h = document.createElement("div");
      h.className = "hu-section-head";
      h.id = s.id;
      h.innerHTML = "<b>" + esc(s.label) + "</b>";
      grid.insertBefore(h, first);
    });

    // 高级开关
    const toggle = $("#set-adv-toggle", bar);
    const applyAdvanced = () => {
      const show = toggle.checked;
      grid.querySelectorAll('[data-advanced="1"]').forEach((c) => { c.style.display = show ? "" : "none"; });
      // 分区标题若整区都隐藏则隐藏
      grid.querySelectorAll(".hu-section-head").forEach((h) => {
        const id = h.id;
        const anyVisible = Array.from(grid.querySelectorAll('[data-section="' + id + '"]')).some((c) => c.style.display !== "none");
        h.style.display = anyVisible ? "" : "none";
      });
    };
    toggle.onchange = applyAdvanced;
    applyAdvanced();

    // 分区跳转
    bar.querySelectorAll("[data-jump]").forEach((b) => b.onclick = () => {
      const target = document.getElementById(b.dataset.jump);
      if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  };
  ctx.views.settings.__enhanced = true;
}
