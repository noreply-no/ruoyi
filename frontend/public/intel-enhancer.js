// 情报知识库页增强（对齐原版）：知识库新建/编辑改抽屉 + 列表卡片网格。
// 保留原漏洞情报/同步区，只增强知识库部分。
// @ts-check

/**
 * @param {any} ctx
 */
export function enhanceIntel(ctx) {
  const { $, $$, api, esc, toast, humanUI, badge } = ctx;
  const original = ctx.views.intel;
  if (!original || original.__enhanced) return;
  const { card, field, pill, tabs } = humanUI;

  const LAYER_LABEL = { evidence: "证据", weakness: "弱点", general: "通用", infra: "基础设施" };
  const STATUS_LABEL = { approved: "已采纳", draft: "草稿", deprecated: "已弃用" };

  ctx.views.intel = async (el, params) => {
    await original(el, params);

    const newBtn = $("#kb-new", el);
    if (!newBtn) return;
    const kbCard = newBtn.closest(".card");

    // 覆盖新建按钮
    newBtn.onclick = () => openKbSheet(null);

    let cache = [];
    async function loadRows() {
      const q = new URLSearchParams();
      q.set("page", "1"); q.set("pageSize", "50");
      const r = await api("/business/knowledge/list?" + q.toString()).catch(() => ({ data: {} }));
      cache = (r.data && r.data.rows) || [];
      return cache;
    }

    // 覆盖编辑按钮：直接给每个按钮绑定 onclick（原 el.onclick 委托会被 onclick 覆盖优先级处理）
    await loadRows();
    el.querySelectorAll("button[data-kbedit]").forEach((b) => {
      b.onclick = (ev) => {
        ev.stopPropagation();
        const row = cache.find((x) => String(x.knowledgeId) === b.dataset.kbedit);
        if (row) openKbSheet(row);
      };
    });

    async function openKbSheet(k) {
      const isEdit = !!k;
      await loadRows();
      const cur = isEdit ? (cache.find((x) => String(x.knowledgeId) === String(k.knowledgeId)) || k) : {};
      const f = {
        tab: "basic",
        title: cur.title || "",
        description: cur.description || "",
        content: cur.content || "",
        layer: cur.layer || "general",
        status: cur.status || "draft",
        quality: String(Math.round((cur.qualityScore || 0) * 100)),
        products: Array.isArray(cur.products) ? cur.products.join(",") : (cur.products || ""),
        vulnClasses: Array.isArray(cur.vulnClasses) ? cur.vulnClasses.join(",") : (cur.vulnClasses || ""),
        platforms: Array.isArray(cur.platforms) ? cur.platforms.join(",") : (cur.platforms || ""),
        tags: Array.isArray(cur.tags) ? cur.tags.join(",") : (cur.tags || ""),
        source: cur.source || "",
        commands: Array.isArray(cur.commands) ? cur.commands.join("\n") : (cur.commands || ""),
      };
      const TABS = [{ value: "basic", label: "基本信息" }, { value: "content", label: "正文与命令" }];

      const render = () => {
        const basic =
          field("标题", '<input class="hu-input" id="k-title" value="' + esc(f.title) + '"/>', "", true) +
          field("描述", '<textarea class="hu-input" id="k-desc" rows="2">' + esc(f.description) + "</textarea>") +
          '<div class="hu-grid-2">' +
          field("分层", '<select class="hu-input" id="k-layer">' + Object.keys(LAYER_LABEL).map((x) => '<option value="' + x + '"' + (f.layer === x ? " selected" : "") + ">" + LAYER_LABEL[x] + "</option>").join("") + "</select>") +
          field("状态", '<select class="hu-input" id="k-status">' + Object.keys(STATUS_LABEL).map((x) => '<option value="' + x + '"' + (f.status === x ? " selected" : "") + ">" + STATUS_LABEL[x] + "</option>").join("") + "</select>") +
          "</div>" +
          field("质量分（0-100）", '<input class="hu-input" id="k-quality" inputmode="numeric" value="' + esc(f.quality) + '"/>') +
          '<div class="hu-grid-2">' +
          field("产品（逗号分隔）", '<input class="hu-input" id="k-products" value="' + esc(f.products) + '"/>') +
          field("漏洞类（逗号分隔）", '<input class="hu-input" id="k-vuln" value="' + esc(f.vulnClasses) + '"/>') +
          "</div>" +
          '<div class="hu-grid-2">' +
          field("平台（逗号分隔）", '<input class="hu-input" id="k-platforms" value="' + esc(f.platforms) + '"/>') +
          field("标签（逗号分隔）", '<input class="hu-input" id="k-tags" value="' + esc(f.tags) + '"/>') +
          "</div>" +
          field("来源 URL", '<input class="hu-input mono" id="k-source" value="' + esc(f.source) + '"/>');
        const content =
          field("内容", '<textarea class="hu-input mono" id="k-content" rows="10">' + esc(f.content) + "</textarea>") +
          field("命令（每行一条）", '<textarea class="hu-input mono" id="k-commands" rows="4">' + esc(f.commands) + "</textarea>");
        return tabs(TABS, f.tab) + '<div style="margin-top:12px">' + (f.tab === "basic" ? basic : content) + "</div>";
      };

      const sync = () => {
        const s = (k, id) => { const e = $("#" + id); if (e) f[k] = e.value; };
        s("title", "k-title"); s("description", "k-desc"); s("layer", "k-layer"); s("status", "k-status");
        s("quality", "k-quality"); s("products", "k-products"); s("vulnClasses", "k-vuln");
        s("platforms", "k-platforms"); s("tags", "k-tags"); s("source", "k-source");
        s("content", "k-content"); s("commands", "k-commands");
      };
      const split = (v) => String(v || "").split(",").map((x) => x.trim()).filter(Boolean);

      humanUI.openSheet({
        title: isEdit ? "编辑知识" : "新建知识",
        description: "知识条目用于检索增强；分层/状态/质量分影响采纳与检索排序。",
        width: "min(720px, 96vw)", render,
        footer: () => '<span class="spacer"></span><button class="btn btn-sm btn-primary" data-hu="save">保存</button>',
        actions: {
          save: async () => {
            sync();
            if (!f.title.trim()) return toast("请填写标题", "err");
            const body = {
              title: f.title.trim(), description: f.description.trim(), content: f.content,
              layer: f.layer, status: f.status, qualityScore: (Number(f.quality) || 0) / 100,
              products: split(f.products), vulnClasses: split(f.vulnClasses), platforms: split(f.platforms),
              tags: split(f.tags), source: f.source.trim(), commands: f.commands.split("\n").map((x) => x.trim()).filter(Boolean),
            };
            try {
              if (isEdit) { body.knowledgeId = cur.knowledgeId; await api("/business/knowledge", { method: "PUT", body }); }
              else await api("/business/knowledge", { method: "POST", body });
              toast("知识已保存"); humanUI.closeSheet(true);
              // 局部刷新：重新渲染整页
              ctx.views.intel(el, params);
            } catch (e) { toast("保存失败：" + e.message, "err"); }
          },
        },
      });
      const bind = () => setTimeout(() => {
        document.querySelectorAll("#hu-sheet-body [data-hu-tab]").forEach((t) => {
          if (t.__bound) return; t.__bound = true;
          t.onclick = () => { sync(); f.tab = t.dataset.huTab; humanUI.rerender(); bind(); };
        });
      }, 0);
      bind();
    }
  };
  ctx.views.intel.__enhanced = true;
}
