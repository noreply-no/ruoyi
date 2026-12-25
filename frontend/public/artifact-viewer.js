// @ts-check
// 附件预览 / 结构化数据查看弹窗（从 app.js 拆出的独立模块；纯辅助函数可单测）。

/**
 * @typedef {Object} ArtifactViewerCtx
 * @property {(sel: string, root?: ParentNode) => any} $ 查询单个元素
 * @property {(path: string, opts?: any) => Promise<any>} api 带鉴权 JSON 请求（raw 模式返回 Response）
 * @property {(msg: string, type?: string) => void} toast 轻提示
 * @property {(title: string, html: string, wide?: boolean) => void} openModal 打开弹窗
 * @property {(v: unknown) => string} esc HTML 转义
 * @property {(text: unknown, cls?: string) => string} badge 徽标 HTML
 * @property {(cols: string[], rows: any[], renderRow: (row: any) => string, empty?: string) => string} dataTable 表格 HTML
 * @property {(path: string, fallbackName: string) => Promise<void>} downloadWithAuth 带鉴权下载
 * @property {(n: unknown) => string} fmtSizeBytes 字节格式化
 */

/**
 * 根据文件名/Content-Type 判断附件可用的查看方式（图片 / 文档多页预览 / 结构化数据）。
 * @param {string} name 文件名
 * @param {string} [contentType] MIME 类型
 * @returns {{ image: boolean, doc: boolean, data: boolean }}
 */
export function classifyArtifact(name, contentType) {
  const n = String(name || "");
  const ct = String(contentType || "");
  const image = /\.(png|jpe?g|gif|webp|bmp)$/i.test(n) || ct.startsWith("image/");
  const doc = /\.(pdf|docx?|xlsx?|pptx?|rtf|odt|ods|odp)$/i.test(n);
  const data = /\.(json|jsonl|ndjson|csv|tsv|txt|log|xml|ya?ml|sql|html|gz|zip)$/i.test(n);
  return { image, doc, data };
}

/**
 * @param {ArtifactViewerCtx} ctx
 */
export function registerArtifactViewer(ctx) {
  const { $, api, toast, openModal, esc, badge, dataTable, downloadWithAuth, fmtSizeBytes } = ctx;

  /**
   * 带鉴权拉取二进制并转为可显示的 object URL（图片/预览页）
   * @param {string} path
   * @returns {Promise<string>}
   */
  async function authBlobUrl(path) {
    const resp = await api(path, { raw: true });
    const ct = (resp.headers && resp.headers.get("content-type")) || "";
    if (ct.includes("application/json")) {
      const text = await resp.text();
      let msg = text;
      try {
        const j = JSON.parse(text);
        if (j.code !== 200) msg = j.msg || text;
      } catch (e) {}
      throw new Error(msg);
    }
    const blob = await resp.blob();
    return URL.createObjectURL(blob);
  }

  /**
   * 附件预览弹窗：图片直出；PDF / Office 多页预览（翻页控件 + 重新生成预览 + 下载原件）
   * @param {number} id
   * @param {string} name
   * @returns {Promise<any>}
   */
  async function openArtifactPreviewModal(id, name) {
    const metaRes = await api("/business/artifact/" + id + "/preview/meta");
    const meta = metaRes.data || {};
    if (meta.state === "data") return openArtifactDataModal(id, name);
    const isImage = meta.kind === "image";
    if (isImage) {
      openModal("附件预览 · " + name, '<div class="doc-preview"><div class="doc-preview-stage" id="doc-stage"><div class="loading">加载中…</div></div><div class="ops" style="margin-top:8px"><button class="btn btn-sm" id="doc-dl">下载原件</button></div></div>', true);
      try {
        const url = await authBlobUrl("/business/artifact/" + id + "/preview");
        const stage = $("#doc-stage");
        if (stage) stage.innerHTML = '<img class="doc-preview-img" src="' + url + '" alt="' + esc(name) + '"/>';
      } catch (e) {
        const stage = $("#doc-stage");
        if (stage) stage.innerHTML = '<div class="banner banner-warn">' + esc(/** @type {any} */ (e).message) + "</div>";
      }
      const dl = $("#doc-dl");
      if (dl) dl.onclick = () => downloadWithAuth("/business/artifact/" + id + "/download", name).catch((e) => toast(e.message, "err"));
      return;
    }
    let page = 1;
    let pages = 0;
    /**
     * @param {any} m
     */
    const renderShell = (m) => {
      const ready = m.state === "ready" && (m.pages || 0) > 0;
      openModal(
        "文档预览 · " + name,
        '<div class="doc-preview">' +
          '<div class="doc-preview-bar">' +
          (ready ? '<button class="btn btn-sm" id="doc-prev">上一页</button><span id="doc-pager" class="doc-pager"></span><button class="btn btn-sm" id="doc-next">下一页</button>' : "") +
          '<button class="btn btn-sm" id="doc-regen">重新生成预览</button><button class="btn btn-sm" id="doc-dl">下载原件</button>' +
          "</div>" +
          '<div id="doc-stage" class="doc-preview-stage">' +
          (ready ? '<div class="loading">加载中…</div>' : '<div class="banner banner-warn">' + esc(m.error || "预览不可用") + (m.hints && m.hints.length ? "<br/>" + esc(m.hints.join("；")) : "") + "</div>") +
          "</div></div>",
        true,
      );
      if (ready) {
        pages = m.pages;
        page = Math.min(Math.max(1, page), pages);
        const loadPage = async () => {
          const st = $("#doc-stage");
          const pg = $("#doc-pager");
          if (pg) pg.textContent = "第 " + page + " / " + pages + " 页";
          if (st) st.innerHTML = '<div class="loading">加载第 ' + page + " 页…</div>";
          try {
            const url = await authBlobUrl("/business/artifact/" + id + "/preview/page/" + page);
            if (st) st.innerHTML = '<img class="doc-preview-img" src="' + url + '" alt="第 ' + page + ' 页"/>';
          } catch (e) {
            if (st) st.innerHTML = '<div class="banner banner-warn">' + esc(/** @type {any} */ (e).message) + "</div>";
          }
        };
        const prev = $("#doc-prev");
        const next = $("#doc-next");
        if (prev) prev.onclick = () => { if (page > 1) { page--; loadPage(); } };
        if (next) next.onclick = () => { if (page < pages) { page++; loadPage(); } };
        loadPage();
      }
      const regen = $("#doc-regen");
      if (regen) regen.onclick = async () => {
        try {
          toast("正在重新生成预览…");
          const r = await api("/business/artifact/" + id + "/preview/regenerate", { method: "POST", body: {} });
          const m2 = r.data || {};
          page = 1;
          renderShell(m2);
          toast(m2.state === "ready" ? "预览已重新生成（" + (m2.pages || 0) + " 页）" : m2.error || "预览未就绪");
        } catch (e) { toast(/** @type {any} */ (e).message, "err"); }
      };
      const dl = $("#doc-dl");
      if (dl) dl.onclick = () => downloadWithAuth("/business/artifact/" + id + "/download", name).catch((e) => toast(e.message, "err"));
    };
    renderShell(meta);
  }

  /**
   * 结构化数据查看器：JSON / JSONL / CSV / TSV / 文本 / gz / zip
   * @param {number} id
   * @param {string} name
   * @returns {Promise<any>}
   */
  async function openArtifactDataModal(id, name) {
    openModal("数据查看 · " + name, '<div id="data-viewer"><div class="loading">解析中…</div></div>', true);
    try {
      const r = await api("/business/artifact/" + id + "/data-preview");
      const d = r.data || {};
      const box = $("#data-viewer");
      if (!box) return;
      const metaHtml =
        '<div class="meta-row" style="margin-bottom:8px">' +
        badge("类型 " + String(d.type || "").toUpperCase(), "tier") +
        badge("共 " + (d.totalRows ?? 0) + " 行" + (d.truncated ? "（已截断）" : ""), "tier") +
        (Array.isArray(d.columns) && d.columns.length ? badge(d.columns.length + " 列", "tier") : "") +
        badge(fmtSizeBytes(d.totalSize ?? 0), "tier") +
        (d.envelope ? badge("信封字段 " + d.envelope, "tier") : "") +
        (d.innerName && d.innerName !== d.name ? badge("内层 " + d.innerName, "tier") : "") +
        "</div>";
      let body = "";
      if (Array.isArray(d.columns) && d.columns.length && Array.isArray(d.rows)) {
        const cols = d.columns;
        const viewRows = d.rows.map((/** @type {any[]} */ row, /** @type {number} */ i) => ({ idx: i + 1, cells: row }));
        body = dataTable(
          ["#", ...cols],
          viewRows,
          (row) => {
            const cells = row.cells || [];
            return (
              '<tr><td class="mono">' + row.idx + "</td>" +
              cols.map((/** @type {string} */ c, /** @type {number} */ ci) => {
                const v = cells[ci];
                const text = v === null || v === undefined ? "—" : String(v);
                return '<td class="mono" style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(text) + '">' + esc(text) + "</td>";
              }).join("") +
              "</tr>"
            );
          },
          "无数据行",
        );
      } else {
        body = '<pre class="code" style="max-height:58vh;overflow:auto;white-space:pre-wrap">' + esc(d.text || "") + "</pre>";
      }
      box.innerHTML =
        metaHtml +
        body +
        (d.truncated ? '<p class="hint">仅展示预览前 ' + (d.type === "text" ? "200 行" : "100 行") + "，完整内容请下载原件。</p>" : "") +
        '<div class="ops" style="margin-top:8px"><button class="btn btn-sm" id="data-dl">下载原件</button></div>';
      const dl = $("#data-dl");
      if (dl) dl.onclick = () => downloadWithAuth("/business/artifact/" + id + "/download", name).catch((e) => toast(e.message, "err"));
    } catch (e) {
      const box = $("#data-viewer");
      if (box) box.innerHTML = '<div class="banner banner-warn">' + esc(/** @type {any} */ (e).message) + "</div>";
    }
  }

  return { openArtifactPreviewModal, openArtifactDataModal, classifyArtifact };
}
