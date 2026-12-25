// 资产管理页增强（对齐原版）：企业卡片网格 + 抽屉编辑 + 范围抽屉。
// 保留原 DSL 搜索与资产表，只增强「企业资产范围」区块。
// @ts-check

/**
 * @param {any} ctx
 */
export function enhanceAssets(ctx) {
  const { $, $$, api, esc, toast, badge, humanUI, navigate } = ctx;
  const original = ctx.views.assets;
  if (!original || original.__enhanced) return;
  const { card, field, pill } = humanUI;

  ctx.views.assets = async (el, params = {}) => {
    await original(el, params);

    // 找到「企业资产范围」卡片（含 #co-add 按钮的那张）
    const addBtn = $("#co-add", el);
    if (!addBtn) return;
    const coCard = addBtn.closest(".card");
    if (!coCard) return;

    async function loadCompanies() {
      const r = await api("/business/company/list").catch(() => ({ data: [] }));
      return Array.isArray(r.data) ? r.data : [];
    }

    // 抽屉：新增/编辑企业（对齐原版：说明文字 + key 语义引导）
    async function openCompanySheet(co) {
      const isEdit = !!co;
      const f = { name: co?.companyName || "", remark: co?.remark || "" };
      humanUI.openSheet({
        title: isEdit ? "编辑企业" : "新增企业",
        description: "按企业维护授权资产范围；Agent 查询命中的资产会自动归属到该企业。",
        width: "min(520px, 94vw)",
        render: () =>
          field("企业名称", '<input class="hu-input" id="co-name" placeholder="如 Acme 公司" value="' + esc(f.name) + '"/>', "", true) +
          field("备注", '<textarea class="hu-input" id="co-remark" rows="3" placeholder="业务背景、授权范围说明…">' + esc(f.remark) + "</textarea>"),
        footer: () => '<span class="spacer"></span><button class="btn btn-sm btn-primary" data-hu="save">保存</button>',
        actions: {
          save: async () => {
            const name = $("#co-name")?.value.trim() || "";
            const remark = $("#co-remark")?.value.trim() || "";
            if (!name) return toast("企业名称不能为空", "err");
            try {
              const body = { companyName: name, remark };
              if (isEdit) { body.companyId = co.companyId; await api("/business/company", { method: "PUT", body }); }
              else await api("/business/company", { method: "POST", body });
              toast("已保存"); humanUI.closeSheet(true); renderCompanies();
            } catch (e) { toast("保存失败：" + e.message, "err"); }
          },
        },
      });
    }

    // 抽屉：企业资产范围（含批准/拒绝）
    async function openScopeSheet(cid, cname) {
      const typeLabel = { domain: "域名", host: "主机/IP", cidr: "网段", url: "URL" };
      const stateLabel = { approved: "已批准", pending: "待审批", rejected: "已拒绝" };
      const load = async () => (await api("/business/company/" + cid + "/scope").catch(() => ({ data: [] }))).data || [];
      let list = await load();
      const render = () =>
        field("添加范围", '<div class="input-wrap"><select class="hu-input" id="cs-type"><option value="domain">domain 域名</option><option value="host">host 主机/IP</option><option value="cidr">cidr 网段</option><option value="url">url 地址</option></select><input class="hu-input" id="cs-target" placeholder="如 example.com"/><input class="hu-input" id="cs-remark" placeholder="备注" style="max-width:140px"/><button class="btn btn-sm btn-primary" data-hu="csadd">添加</button></div>') +
        '<div class="hu-hint">范围目标支持域名、IP、CIDR 与 URL；Agent 申请的范围为 pending，需在此批准。</div>' +
        (list.length ? '<div class="hu-grid">' + list.map((x) => card(
          '<div class="hu-card-title">' + pill(stateLabel[x.state] || x.state, x.state === "approved" ? "ok" : x.state === "pending" ? "warn" : "danger") +
          '<code style="font-size:12px">' + esc(x.target) + "</code></div>" +
          '<div class="hu-card-meta">' + esc(typeLabel[x.scopeType] || x.scopeType) + " · " + esc(x.source || "") + " · " + esc(x.remark || "") + "</div>" +
          (x.state === "pending" ? '<div style="display:flex;gap:6px;margin-top:8px"><button class="btn btn-sm btn-primary" data-hu="csok" data-id="' + x.scopeId + '">批准</button><button class="btn btn-sm btn-danger" data-hu="csno" data-id="' + x.scopeId + '">拒绝</button></div>' : ""),
          { attr: 'data-scope="' + x.scopeId + '"' },
        )).join("") + "</div>" : '<p class="hu-hint">暂无范围</p>');

      humanUI.openSheet({
        title: "企业资产范围 · " + cname,
        description: "管理该企业的授权资产范围，批准 Agent 申请的目标。",
        width: "min(680px, 96vw)",
        render,
        footer: () => '<span class="spacer"></span><button class="btn btn-sm" data-hu="close">完成</button>',
        actions: {
          csadd: async () => {
            const target = $("#cs-target")?.value.trim() || "";
            if (!target) return toast("请填写范围目标", "err");
            try {
              await api("/business/company/" + cid + "/scope", { method: "POST", body: { target, scopeType: $("#cs-type").value, remark: $("#cs-remark")?.value.trim() || "", source: "manual" } });
              toast("范围已添加"); list = await load(); humanUI.rerender(); bindScope();
            } catch (e) { toast("添加失败：" + e.message, "err"); }
          },
          csok: async (_e, el) => { try { await api("/business/company-scope/" + el.dataset.id + "/approve", { method: "POST" }); toast("已批准"); list = await load(); humanUI.rerender(); bindScope(); } catch (e) { toast("操作失败：" + e.message, "err"); } },
          csno: async (_e, el) => { try { await api("/business/company-scope/" + el.dataset.id + "/reject", { method: "POST" }); toast("已拒绝"); list = await load(); humanUI.rerender(); bindScope(); } catch (e) { toast("操作失败：" + e.message, "err"); } },
          close: () => humanUI.closeSheet(true),
        },
      });
      bindScope();
    }

    function bindScope() {
      // humanUI 的 data-hu 动作已自动绑定，这里无需额外操作
    }

    // 渲染企业卡片网格（替换原表格）
    async function renderCompanies() {
      const companies = await loadCompanies();
      const body = coCard.querySelector(".card-body");
      if (!body) return;
      body.innerHTML =
        '<div class="hu-grid">' + companies.map((co) => card(
          '<div class="hu-card-title"><span style="color:var(--muted)">▣</span>' + esc(co.companyName) + "</div>" +
          '<div class="hu-card-note">' + esc(co.remark || "（无备注）") + "</div>" +
          '<div class="hu-card-meta">' + esc((co.createTime || "").slice(0, 16)) + "</div>" +
          '<div style="display:flex;gap:6px;margin-top:10px">' +
          '<button class="btn btn-sm btn-primary" data-hu-scope="' + co.companyId + '" data-name="' + esc(co.companyName) + '" style="flex:1">范围</button>' +
          '<button class="btn btn-sm" data-hu-edit="' + co.companyId + '" data-name="' + esc(co.companyName) + '" data-remark="' + esc(co.remark || "") + '">编辑</button>' +
          '<button class="btn btn-sm btn-danger" data-hu-del="' + co.companyId + '">删除</button>' +
          "</div>",
          { attr: 'data-co="' + co.companyId + '"' },
        )).join("") +
        (companies.length === 0 ? '<p class="hu-hint">还没有企业，点击「新增企业」并填写资产范围，系统会自动认领命中的资产。</p>' : "") +
        "</div>";
      body.querySelectorAll("[data-hu-scope]").forEach((b) => b.onclick = () => openScopeSheet(b.dataset.huScope, b.dataset.name));
      body.querySelectorAll("[data-hu-edit]").forEach((b) => b.onclick = () => openCompanySheet({ companyId: Number(b.dataset.huEdit), companyName: b.dataset.name, remark: b.dataset.remark }));
      body.querySelectorAll("[data-hu-del]").forEach((b) => b.onclick = async () => {
        if (!confirm("确认删除该企业及其范围？")) return;
        try { await api("/business/company/" + b.dataset.huDel, { method: "DELETE" }); toast("已删除"); renderCompanies(); }
        catch (e) { toast("删除失败：" + e.message, "err"); }
      });
    }

    // 覆盖原「新增企业」按钮 + 隐藏原表格
    addBtn.onclick = () => openCompanySheet(null);
    const oldTable = coCard.querySelector(".table-wrap");
    if (oldTable) oldTable.style.display = "none";
    renderCompanies();
  };
  ctx.views.assets.__enhanced = true;
}
