// 范围管理页增强（对齐原版）：范围卡片网格 + 新增/审批抽屉 + 目标类型说明。
// @ts-check

/**
 * @param {any} ctx
 */
export function enhanceScopes(ctx) {
  const { $, $$, api, esc, toast, badge, humanUI, navigate, state } = ctx;
  const original = ctx.views.scopes;
  if (!original || original.__enhanced) return;
  const { card, field, pill } = humanUI;

  const TYPE_HINT = {
    domain: "域名，如 example.com；子域自动匹配",
    host: "主机或 IP，如 10.0.0.1",
    cidr: "网段，如 10.0.0.0/24",
    url: "完整 URL，如 https://api.example.com/v1",
  };

  ctx.views.scopes = async (el, params = {}) => {
    await original(el, params);
    const taskId = state.scopeTask;

    // 隐藏原顶部的平铺新增表单卡片（第一张卡）
    const firstCard = el.querySelector(".card");
    if (!firstCard) return;
    const loadBtn = $("#s-load", firstCard);
    const addBtn = $("#s-add", firstCard);
    if (!addBtn) return;

    // 把「新增范围」按钮移到 card-head 并改为抽屉
    const head = firstCard.querySelector(".card-head");
    if (head && !$("#s-add-sheet", head)) {
      const b = document.createElement("button");
      b.className = "btn btn-sm btn-primary";
      b.id = "s-add-sheet";
      b.textContent = "＋ 新增范围";
      head.appendChild(b);
      b.onclick = () => openAddSheet();
    }
    // 隐藏原 form-grid（平铺表单）
    const formGrid = firstCard.querySelector(".form-grid");
    if (formGrid) formGrid.style.display = "none";

    async function openAddSheet() {
      const f = { target: "", type: "domain", source: "manual" };
      const render = () =>
        field("范围目标", '<input class="hu-input mono" id="sc-target" placeholder="如 api.example.com / 10.0.0.0/24" value="' + esc(f.target) + '"/>', "只登记书面授权范围内的目标", true) +
        field("目标类型", '<select class="hu-input" id="sc-type">' +
          Object.keys(TYPE_HINT).map((k) => '<option value="' + k + '"' + (f.type === k ? " selected" : "") + ">" + k + "</option>").join("") + "</select>") +
        '<p class="hu-hint">' + esc(TYPE_HINT[f.type] || "") + "</p>" +
        field("来源", '<select class="hu-input" id="sc-source"><option value="manual">manual（登记即批准）</option><option value="agent">agent（Agent 申请，需审批）</option></select>');
      const sync = () => {
        const t = $("#sc-target"); if (t) f.target = t.value.trim();
        const ty = $("#sc-type"); if (ty) { f.type = ty.value; const hint = document.querySelector("#hu-sheet-body .hu-hint"); if (hint) hint.textContent = TYPE_HINT[f.type] || ""; }
        const s = $("#sc-source"); if (s) f.source = s.value;
      };
      humanUI.openSheet({
        title: "新增范围",
        description: "范围是唯一授权边界；只允许测试已获书面授权的目标。",
        width: "min(520px, 94vw)",
        render,
        footer: () => '<span class="spacer"></span><button class="btn btn-sm btn-primary" data-hu="add">新增</button>',
        actions: {
          add: async () => {
            sync();
            if (!f.target) return toast("请填写范围目标", "err");
            try {
              const r = await api("/business/scope", { method: "POST", body: { taskId: Number(taskId), target: f.target, scopeType: f.type, source: f.source } });
              toast("新增成功，状态：" + (r.data?.state || ""));
              humanUI.closeSheet(true); navigate("scopes");
            } catch (e) { toast("新增失败：" + e.message, "err"); }
          },
        },
      });
      const ty = $("#sc-type"); if (ty) ty.onchange = sync;
    }

    // 范围清单：表格改卡片网格
    const cards = el.querySelectorAll(".card");
    // 第二张卡（含 data-approve 按钮）是范围清单
    let scopeCard = null;
    cards.forEach((c) => { if (c.querySelector("[data-approve], [data-reject], [data-del]")) scopeCard = c; });
    if (scopeCard) {
      const body = scopeCard.querySelector(".card-body");
      const table = body?.querySelector(".table-wrap");
      // 重新拉数据渲染卡片
      const list = (await api("/business/scope/list?taskId=" + encodeURIComponent(taskId)).catch(() => ({ data: [] }))).data || [];
      if (body) {
        body.innerHTML =
          '<div class="hu-grid">' + list.map((s) => card(
            '<div class="hu-card-title">' + pill(s.state, s.state === "approved" ? "ok" : s.state === "pending" ? "warn" : "danger") +
            '<code style="font-size:12px">' + esc(s.target) + "</code></div>" +
            '<div class="hu-card-meta">' + esc(s.scopeType) + " · " + esc(s.source) + " · " + esc(s.remark || "") + "</div>" +
            '<div style="display:flex;gap:6px;margin-top:8px">' +
            (s.state === "pending" ? '<button class="btn btn-sm btn-primary" data-sc-ok="' + s.scopeId + '">批准</button><button class="btn btn-sm btn-danger" data-sc-no="' + s.scopeId + '">拒绝</button>' : "") +
            '<button class="btn btn-sm" data-sc-del="' + s.scopeId + '">删除</button></div>',
            { attr: 'data-sc="' + s.scopeId + '"' },
          )).join("") + (list.length === 0 ? '<p class="hu-hint">暂无范围，点击「新增范围」登记授权目标。</p>' : "") + "</div>";
        body.querySelectorAll("[data-sc-ok]").forEach((b) => b.onclick = async () => { try { await api("/business/scope/approve/" + b.dataset.scOk, { method: "PUT" }); toast("已批准"); navigate("scopes"); } catch (e) { toast(e.message, "err"); } });
        body.querySelectorAll("[data-sc-no]").forEach((b) => b.onclick = async () => { try { await api("/business/scope/reject/" + b.dataset.scNo, { method: "PUT" }); toast("已拒绝"); navigate("scopes"); } catch (e) { toast(e.message, "err"); } });
        body.querySelectorAll("[data-sc-del]").forEach((b) => b.onclick = async () => { if (!confirm("确认删除该范围？")) return; try { await api("/business/scope/" + b.dataset.scDel, { method: "DELETE" }); toast("已删除"); navigate("scopes"); } catch (e) { toast(e.message, "err"); } });
      }
    }
  };
  ctx.views.scopes.__enhanced = true;
}
