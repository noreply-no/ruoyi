// LLM 通道工作台 — 1:1 对齐 原版交互：卡片网格 + 三步向导 + 连通探测 + 健康徽章。
// 纯原生 ES Module，依赖注入，复用 human-ui 组件。
// @ts-check

/**
 * @param {any} ctx app.js 注入的共享依赖
 */
export function registerLlmViews(ctx) {
  const {
    $, $$, api, esc, toast, badge, dataTable, navigate, hasPerm, state,
    humanUI, fmtTime,
  } = ctx;
  const { pill, formatPill, steps, chips, card, field, collapsible, keyField } = humanUI;

  const FORMAT_LABEL = { anthropic: "Anthropic 协议", openai: "OpenAI 协议", "openai-responses": "Responses 协议" };
  const CATEGORY_LABEL = { official: "官方", aggregate: "聚合", relay: "中转", local: "本地", custom: "自定义" };
  const CATEGORY_TONE = { official: "ok", aggregate: "info", relay: "warn", local: "info", custom: "muted" };
  const VISION_SOURCE_LABEL = { profile: "用户指定", probe: "已探测", preset: "厂商预设", name: "模型名推断", default: "默认" };

  const FORMAT_TONE = { anthropic: "warn", openai: "ok", "openai-responses": "info" };

  /** 卡片上的健康状态 */
  function healthOf(p, member) {
    if (!p.apiKeyHint) return { label: "未配置 Key", tone: "muted", hint: "未填 API Key，无法调用" };
    if (member && member.state === "tripped") return { label: "已熔断", tone: "danger", hint: member.lastError };
    if (member && member.state === "degraded") return { label: "异常", tone: "warn", hint: member.lastError };
    return { label: "正常", tone: "ok" };
  }

  async function loadAll() {
    const [pool, profs] = await Promise.all([
      api("/business/llm/pool/status").catch(() => ({ data: {} })),
      api("/business/llm/profile/list").catch(() => ({ data: [] })),
    ]);
    const d = pool.data || {};
    const plist = Array.isArray(profs.data) ? profs.data : [];
    const memberMap = new Map();
    for (const m of (d.profiles || [])) memberMap.set(String(m.profileId), m);
    return { d, plist, memberMap };
  }

  /* ==================== 三步向导 / 编辑抽屉 ==================== */

  async function openEditor(profile, onSaved) {
    const isNew = !profile;
    let presets = [];
    if (isNew) {
      try { presets = (await api("/business/llm/presets")).data?.presets || []; }
      catch { toast("厂商预设加载失败，可手动填写", "err"); }
    }

    // 表单状态
    const f = {
      step: 1,
      presetId: profile?.presetId || "",
      presetSearch: "",
      presetCategory: "all",
      name: profile?.profileName || "",
      format: profile?.format || "openai",
      model: profile?.model || "",
      baseUrl: profile?.baseUrl || "",
      proxy: profile?.proxy || "",
      apiKey: "",
      keyHint: profile?.apiKeyHint || "",
      presetIdStore: profile?.presetId || "",
      userAgent: profile?.userAgent || "",
      sessionHeaderKey: profile?.sessionHeaderKey || "",
      stripHistoryThinking: !!profile?.stripHistoryThinking,
      maxTokens: String(profile?.maxTokens ?? 0),
      maxTokensField: profile?.maxTokensField || "",
      thinkingType: profile?.thinkingType || "",
      reasoningEffort: profile?.reasoningEffort || "",
      contextWindow: "0",
      visionMode: profile?.visionMode || "",
      vision: !!profile?.vision,
      visionSource: profile?.visionSource || "",
      remark: profile?.remark || "",
      isDefault: !!profile?.isDefault,
      status: profile?.status || "0",
      saveAndActivate: true,
      models: [],
      modelsSource: "",
      modelError: "",
      loadingModels: false,
      testing: false,
      probeResult: null,
      urlHint: null,
    };
    const activePreset = () => presets.find((p) => p.id === f.presetId);
    // 统一重绘：先同步 DOM 值，避免异步回调（URL 失焦归一 / 拉取模型 / 元数据推断）
    // 重绘时把用户刚输入的内容清空
    const refresh = () => { syncFromDom(); humanUI.rerender(); rebind(); };

    function pickPreset(p) {
      f.presetId = p.id;
      f.presetIdStore = p.id;
      f.format = p.format;
      f.baseUrl = p.base_url || "";
      f.proxy = p.proxy || "";
      f.maxTokens = p.max_tokens ? String(p.max_tokens) : "";
      f.maxTokensField = p.max_tokens_field || "";
      f.thinkingType = p.thinking_type || "";
      f.reasoningEffort = p.reasoning_effort || "";
      if (!f.name.trim() || presets.some((x) => x.name === f.name.trim())) f.name = p.name;
      f.userAgent = p.user_agent || "";
      f.sessionHeaderKey = p.session_header_key || "";
      f.stripHistoryThinking = !!p.strip_history_thinking;
      if (p.context_window_k) f.contextWindow = String(p.context_window_k);
      // 与原版一致：换厂商后清空旧列表，由「拉取模型」在线拉取 / 失败回退预置
      f.models = [];
      f.modelsSource = "";
      f.modelError = "";
      f.urlHint = null;
      refresh();
    }

    async function loadModels() {
      if (f.loadingModels) return;
      if (!f.baseUrl.trim() && !f.presetIdStore) { toast("先选厂商或填写 Base URL", "err"); return; }
      f.loadingModels = true;
      f.modelError = "";
      refresh();
      try {
        const r = await api("/business/llm/models", {
          method: "POST",
          body: {
            format: f.format,
            baseUrl: f.baseUrl,
            apiKey: f.apiKey,
            presetId: f.presetIdStore,
            proxy: f.proxy,
            userAgent: f.userAgent,
            profileId: isNew ? 0 : (profile?.profileId || 0),
          },
        });
        const d = r.data || {};
        if (d.models && d.models.length) {
          f.models = d.models;
          f.modelsSource = d.source || "fetched";
          if (d.source === "preset") {
            f.modelError = d.note || "在线拉取失败，已显示厂商预置模型";
            toast(d.note || "已显示厂商预置模型", "warn");
          } else {
            toast(`已加载 ${d.models.length} 个模型`);
          }
        } else {
          f.modelError = d.error || "未获取到模型，可直接手填";
          toast("加载模型失败：" + f.modelError, "err");
        }
      } catch (e) {
        f.modelError = e.message;
        toast("加载模型失败：" + e.message, "err");
      }
      f.loadingModels = false;
      refresh();
    }

    async function inferMeta(model) {
      if (!model.trim()) return;
      try {
        const r = await api("/business/llm/model-meta?model=" + encodeURIComponent(model.trim()) + "&format=" + encodeURIComponent(f.format));
        const m = r.data || {};
        if (m.context_k > 0) f.contextWindow = String(m.context_k);
        if (m.max_tokens && (!f.maxTokens || f.maxTokens === "0")) f.maxTokens = String(m.max_tokens);
        if (m.max_tokens_field) f.maxTokensField = m.max_tokens_field;
        if (m.thinking_type) f.thinkingType = m.thinking_type;
        if (m.reasoning_effort) f.reasoningEffort = m.reasoning_effort;
        if (m.vision !== undefined) { f.vision = !!m.vision; f.visionSource = m.vision_source || "default"; }
        refresh();
      } catch {}
    }

    async function urlBlur() {
      if (!f.baseUrl.trim()) return;
      try {
        const r = await api("/business/llm/url-hint", { method: "POST", body: { format: f.format, baseUrl: f.baseUrl, model: f.model } });
        f.urlHint = r.data || null;
        if (f.urlHint?.confident && f.urlHint.normalized && f.urlHint.normalized !== f.baseUrl.trim()) {
          f.baseUrl = f.urlHint.normalized;
          toast("已自动补全 Base URL：" + f.baseUrl);
        }
        refresh();
      } catch {}
    }

    async function probe() {
      if (f.testing) return;
      f.testing = true; refresh();
      try {
        const r = await api("/business/llm/probe", {
          method: "POST",
          body: {
            format: f.format, baseUrl: f.baseUrl, apiKey: f.apiKey, model: f.model,
            proxy: f.proxy, userAgent: f.userAgent,
            sessionHeaderKey: f.sessionHeaderKey, stripHistoryThinking: f.stripHistoryThinking,
            profileId: isNew ? 0 : (profile?.profileId || 0),
          },
        });
        f.probeResult = r.data || null;
        if (f.probeResult?.ok && f.probeResult.suggestion) {
          const s = f.probeResult.suggestion;
          f.format = s.provider; f.baseUrl = s.base_url;
          toast("连接成功 · 已按探测结果补全地址");
        } else {
          const first = (f.probeResult?.attempts || []).find((a) => !a.ok);
          toast("探测失败：" + (first?.error || "未找到可用组合"), "err");
        }
      } catch (e) { toast("探测出错：" + e.message, "err"); }
      f.testing = false; refresh();
    }

    async function save() {
      if (!f.name.trim() || !f.model.trim()) { toast("请填写名称与模型", "err"); return; }
      const body = {
        profileName: f.name.trim(),
        model: f.model.trim(),
        baseUrl: f.baseUrl.trim(),
        apiKey: f.apiKey,
        status: f.status,
        isDefault: f.isDefault || (!isNew && profile?.isDefault) || (isNew && f.saveAndActivate),
        remark: f.remark.trim(),
        format: f.format,
        presetId: f.presetIdStore,
        proxy: f.proxy.trim(),
        maxTokens: Number(f.maxTokens) || 0,
        maxTokensField: f.maxTokensField,
        thinkingType: f.thinkingType,
        reasoningEffort: f.reasoningEffort,
        sessionHeaderKey: f.sessionHeaderKey,
        userAgent: f.userAgent,
        stripHistoryThinking: f.stripHistoryThinking,
        visionMode: f.visionMode,
        vision: f.vision,
        visionSource: f.visionSource,
      };
      try {
        if (isNew) await api("/business/llm/profile", { method: "POST", body });
        else { body.profileId = profile.profileId; await api("/business/llm/profile", { method: "PUT", body }); }
        toast(isNew ? "已新建" : "已保存");
        humanUI.closeSheet(true);
        if (onSaved) onSaved();

        // 保存后自动验证连通性（对齐原版）
        if (f.baseUrl.trim() && f.apiKey.trim()) {
          try {
            const r = await api("/business/llm/probe", {
              method: "POST",
              body: { format: f.format, baseUrl: f.baseUrl, apiKey: f.apiKey, model: f.model },
            });
            if (!r.data?.ok) {
              const first = (r.data?.attempts || []).find((a) => !a.ok);
              toast("配置已保存，但连通验证未通过：" + (first?.error || "请检查地址与 Key"), "err");
            } else {
              toast("连通验证通过");
            }
          } catch {}
        }
      } catch (e) { toast("保存失败：" + e.message, "err"); }
    }

    // ---------- 渲染各步骤内容 ----------
    function renderStep1() {
      const categories = [];
      for (const p of presets) if (!categories.includes(p.category)) categories.push(p.category);
      const q = f.presetSearch.trim().toLowerCase();
      const filtered = presets.filter((p) =>
        (f.presetCategory === "all" || p.category === f.presetCategory) &&
        (!q || p.name.toLowerCase().includes(q) || (p.base_url || "").toLowerCase().includes(q) || p.id.includes(q)),
      );
      const chipItems = [{ value: "all", label: `全部（${presets.length}）` }].concat(
        categories.map((c) => ({ value: c, label: CATEGORY_LABEL[c] || c })),
      );
      return (
        steps(["选厂商", "填凭据", "选模型"], 1) +
        '<p class="hu-hint">三步完成：选厂商 → 填 Key → 选模型。保存后自动验证连通性。</p>' +
        chips(chipItems, f.presetCategory, "data-hu-cat") +
        '<input class="hu-input" id="hu-preset-search" placeholder="搜索厂商名称或域名…" value="' + esc(f.presetSearch) + '"/>' +
        '<div class="hu-grid">' +
        filtered.map((p) => {
          const selected = p.id === f.presetId;
          return card(
            '<div class="hu-card-title"><span class="hu-pill hu-' + (CATEGORY_TONE[p.category] || "muted") + '">' +
            esc(CATEGORY_LABEL[p.category] || p.category) + "</span>" + esc(p.name) +
            (selected ? '<span style="margin-left:auto;color:var(--primary)">✓</span>' : "") + "</div>" +
            '<div class="hu-card-url">' + esc(p.base_url || "") + "</div>" +
            '<div class="hu-card-note">' + esc(p.note || "") + "</div>" +
            '<div class="hu-card-meta">' + formatPill(p.format) + " " + esc(String((p.models || []).length)) + " 个常用模型" +
            ((p.models || [])[0] ? " · " + esc(String(p.models[0].context_k || 0)) + "K 窗口" : "") + "</div>",
            { selected, attr: 'data-hu-preset="' + esc(p.id) + '"' },
          );
        }).join("") +
        (filtered.length === 0 ? '<p class="hu-hint">没有匹配的预设，可下拉到「自定义中转站」手动填写。</p>' : "") +
        "</div>"
      );
    }

    function renderStep2() {
      const ap = activePreset();
      return (
        steps(["选厂商", "填凭据", "选模型"], 2) +
        (ap ? '<div class="hu-detail" style="padding:10px 12px"><b>' + esc(ap.name) + "</b> " + formatPill(ap.format) +
          ' <button type="button" class="btn btn-sm" data-hu="gostep1" style="margin-left:8px">更换</button>' +
          (ap.auth_note ? '<div class="hu-hint" style="margin-top:4px">' + esc(ap.auth_note) + "</div>" : "") + "</div>" : "") +
        field("名称", '<input class="hu-input" id="f-name" placeholder="例如：OpenAI 生产 / DeepSeek 主力" value="' + esc(f.name) + '"/>', "", true) +
        keyField("f-key", f.apiKey, f.keyHint ? `已存 Key（${f.keyHint}），留空保持不变` : "粘贴厂商控制台的 Key") +
        ((!ap || pNeedsBase(ap)) ? field("Base URL", '<input class="hu-input mono" id="f-base" placeholder="https://api.openai.com/v1" value="' + esc(f.baseUrl) + '"/>', "以厂商文档为准；失焦自动补全", true) : "") +
        (f.urlHint?.note ? '<p class="hu-hint">' + esc(f.urlHint.note) + "</p>" : "") +
        (f.urlHint?.suggested_format && f.urlHint.suggested_format !== f.format
          ? '<p class="hu-hint">建议改用 ' + esc(FORMAT_LABEL[f.urlHint.suggested_format]) + ' <button type="button" class="btn btn-sm" data-hu="applyfmt">应用建议</button></p>' : "") +
        field("代理（可选）", '<input class="hu-input mono" id="f-proxy" placeholder="http://127.0.0.1:8080 · socks5://…" value="' + esc(f.proxy) + '"/>', "仅 LLM 出站请求走此代理，留空直连") +
        field("User-Agent（可选）", '<input class="hu-input mono" id="f-ua" placeholder="部分网关按客户端 UA 放行，留空使用默认" value="' + esc(f.userAgent) + '"/>') +
        field("协议", '<select class="hu-input" id="f-format">' +
          ["openai", "anthropic", "openai-responses"].map((x) =>
            '<option value="' + x + '"' + (f.format === x ? " selected" : "") + ">" + FORMAT_LABEL[x] + "</option>").join("") +
          "</select>")
      );
    }
    function pNeedsBase(p) { return p.id === "custom-relay" || p.id === "custom-relay-anthropic" || !p.base_url; }

    function renderStep3() {
      const modelOpts = f.models.slice(0, 40).map((m) => '<option value="' + esc(m) + '"' + (f.model === m ? " selected" : "") + ">" + esc(m) + "</option>").join("");
      return (
        steps(["选厂商", "填凭据", "选模型"], 3) +
        field("模型", '<div class="input-wrap"><input class="hu-input mono" id="f-model" placeholder="从列表选择或手填模型 ID" value="' + esc(f.model) + '"/>' +
          '<button type="button" class="btn btn-sm" data-hu="loadmodels"' + (f.loadingModels ? " disabled" : "") + '>' + (f.loadingModels ? "拉取中…" : "拉取模型") + '</button></div>',
          f.modelError ? '<span style="color:var(--danger)">' + esc(f.modelError) + "</span>" : "在线拉取可用模型；失败时回退厂商预置清单", true) +
        (f.models.length ? '<div class="hu-hint">' + (f.modelsSource === "preset" ? "厂商预置模型：" : "已拉取模型：") +
          f.models.slice(0, 25).map((m) => '<button type="button" class="hu-chip" data-hu-model="' + esc(m) + '" style="margin:2px">' + esc(m) + "</button>").join("") + "</div>" : "") +
        '<div class="hu-grid-2">' +
        field("上下文窗口（K，可选）", '<input class="hu-input" id="f-cw" inputmode="numeric" value="' + esc(f.contextWindow === "0" ? "" : f.contextWindow) + '"/>', "自动识别，可手动覆盖") +
        field("输出上限（0=不发送）", '<input class="hu-input" id="f-maxtokens" inputmode="numeric" value="' + esc(f.maxTokens === "0" ? "" : f.maxTokens) + '"/>') +
        "</div>" +
        '<div class="hu-grid-2">' +
        field("输出上限字段名", '<select class="hu-input" id="f-mtf"><option value="">max_tokens（默认）</option><option value="max_completion_tokens"' + (f.maxTokensField === "max_completion_tokens" ? " selected" : "") + '>max_completion_tokens</option></select>', "仅 OpenAI 协议；推理模型需 max_completion_tokens") +
        field("思考强度", '<select class="hu-input" id="f-effort"><option value="">不发送</option>' +
          ["low", "medium", "high", "xhigh", "max"].map((x) => '<option value="' + x + '"' + (f.reasoningEffort === x ? " selected" : "") + ">" + x + "</option>").join("") + "</select>") +
        "</div>" +
        field("视觉（图片输入）", '<select class="hu-input" id="f-vision"><option value="">自动（按模型推断）</option><option value="on"' + (f.visionMode === "on" ? " selected" : "") + '>支持图片输入</option><option value="off"' + (f.visionMode === "off" ? " selected" : "") + '>仅文本</option></select>',
          "自动档结论：支持=" + (f.vision ? "是" : "否") + "（" + esc(VISION_SOURCE_LABEL[f.visionSource] || f.visionSource) + "）") +
        collapsible("adv", "高级设置（协议 / 状态 / 备注）",
          field("状态", '<select class="hu-input" id="f-status"><option value="0"' + (f.status === "0" ? " selected" : "") + '>正常</option><option value="1"' + (f.status === "1" ? " selected" : "") + '>停用</option></select>') +
          field("备注", '<input class="hu-input" id="f-remark" value="' + esc(f.remark) + '"/>')) +
        (f.probeResult
          ? '<div class="hu-hint">探测结果：' + esc((f.probeResult.attempts || []).map((a) => `${a.provider} ${a.base_url} · ${a.ok ? "ok" : a.error}`).join("\n")) + "</div>"
          : "") +
        '<label class="hu-field" style="flex-direction:row;align-items:center;gap:8px"><input type="checkbox" id="f-activate"' + (f.saveAndActivate ? " checked" : "") + '/><span class="hu-label">保存后设为激活配置（现有任务不受影响，下一轮生效）</span></label>'
      );
    }

    function renderEdit() {
      return (
        field("名称", '<input class="hu-input" id="f-name" value="' + esc(f.name) + '"/>', "", true) +
        '<div class="hu-grid-2">' +
        field("模型", '<input class="hu-input mono" id="f-model" value="' + esc(f.model) + '"/>', "", true) +
        field("协议", '<select class="hu-input" id="f-format">' +
          ["openai", "anthropic", "openai-responses"].map((x) => '<option value="' + x + '"' + (f.format === x ? " selected" : "") + ">" + FORMAT_LABEL[x] + "</option>").join("") + "</select>") +
        "</div>" +
        field("Base URL", '<input class="hu-input mono" id="f-base" value="' + esc(f.baseUrl) + '"/>') +
        keyField("f-key", "", f.keyHint ? `已存 Key（${f.keyHint}），留空保持不变` : "粘贴 Key") +
        field("代理（可选）", '<input class="hu-input mono" id="f-proxy" value="' + esc(f.proxy) + '"/>') +
        collapsible("adv", "高级设置（输出上限 / 思考 / 视觉 / 状态）",
          '<div class="hu-grid-2">' +
          field("输出上限", '<input class="hu-input" id="f-maxtokens" value="' + esc(f.maxTokens) + '"/>') +
          field("输出上限字段名", '<select class="hu-input" id="f-mtf"><option value="">默认</option><option value="max_completion_tokens"' + (f.maxTokensField === "max_completion_tokens" ? " selected" : "") + '>max_completion_tokens</option></select>') +
          "</div>" +
          field("思考强度", '<select class="hu-input" id="f-effort"><option value="">不发送</option>' +
            ["low", "medium", "high", "xhigh", "max"].map((x) => '<option value="' + x + '"' + (f.reasoningEffort === x ? " selected" : "") + ">" + x + "</option>").join("") + "</select>") +
          field("视觉", '<select class="hu-input" id="f-vision"><option value="">自动</option><option value="on"' + (f.visionMode === "on" ? " selected" : "") + '>支持</option><option value="off"' + (f.visionMode === "off" ? " selected" : "") + '>仅文本</option></select>') +
          field("User-Agent（可选）", '<input class="hu-input mono" id="f-ua" value="' + esc(f.userAgent) + '"/>') +
          field("状态", '<select class="hu-input" id="f-status"><option value="0"' + (f.status === "0" ? " selected" : "") + '>正常</option><option value="1"' + (f.status === "1" ? " selected" : "") + '>停用</option></select>') +
          field("备注", '<input class="hu-input" id="f-remark" value="' + esc(f.remark) + '"/>')) +
        (f.probeResult ? '<div class="hu-hint">探测：' + esc((f.probeResult.attempts || []).map((a) => `${a.provider} ${a.base_url} · ${a.ok ? "ok" : a.error}`).join("\n")) + "</div>" : "")
      );
    }

    function syncFromDom() {
      const v = (id) => { const e = $("#" + id); return e ? e.value : undefined; };
      const set = (k, id) => { const x = v(id); if (x !== undefined) f[k] = x; };
      set("name", "f-name"); set("model", "f-model"); set("baseUrl", "f-base");
      set("proxy", "f-proxy"); set("format", "f-format"); set("maxTokens", "f-maxtokens");
      set("maxTokensField", "f-mtf"); set("reasoningEffort", "f-effort");
      set("visionMode", "f-vision"); set("status", "f-status"); set("remark", "f-remark");
      set("userAgent", "f-ua");
      if (v("f-key")) f.apiKey = v("f-key");
      const act = $("#f-activate"); if (act) f.saveAndActivate = act.checked;
    }

    function footer() {
      if (isNew) {
        return (
          (f.step > 1 ? '<button class="btn btn-sm" data-hu="prev">← 上一步</button>' : "") +
          '<span class="spacer"></span>' +
          (f.step < 3
            ? '<button class="btn btn-primary btn-sm" data-hu="next">下一步 →</button>'
            : '<button class="btn btn-sm" data-hu="test">测试连接</button>' +
              '<button class="btn btn-primary btn-sm" data-hu="save">保存' + (f.saveAndActivate ? "并激活" : "") + "</button>")
        );
      }
      return (
        '<button class="btn btn-sm" data-hu="test">测试连接</button>' +
        '<span class="spacer"></span><button class="btn btn-primary btn-sm" data-hu="save">保存</button>'
      );
    }

    const actions = {
      prev: () => { syncFromDom(); f.step--; refresh(); },
      next: () => {
        syncFromDom();
        if (f.step === 1) { if (!f.presetId) return toast("先选择一个厂商预设", "err"); f.step++; }
        else if (f.step === 2) {
          if (!f.name.trim()) return toast("先填写名称", "err");
          if (!f.apiKey.trim() && !f.keyHint) return toast("先粘贴 API Key（没有 Key 的配置无法调用）", "err");
          if (f.presetId === "custom-relay" && !f.baseUrl.trim()) return toast("自定义中转站需要填写 Base URL", "err");
          f.step++;
        }
        refresh();
      },
      gostep1: () => { syncFromDom(); f.step = 1; refresh(); },
      applyfmt: () => { if (f.urlHint?.suggested_format) { f.format = f.urlHint.suggested_format; if (f.urlHint.suggested_base_url) f.baseUrl = f.urlHint.suggested_base_url; f.urlHint = null; refresh(); } },
      loadmodels: () => { syncFromDom(); loadModels(); },
      test: () => { syncFromDom(); probe(); },
      save: () => { syncFromDom(); save(); },
    };

    humanUI.openSheet({
      title: isNew ? "新建模型配置" : `编辑：${profile.profileName}`,
      description: isNew
        ? "三步完成：选厂商 → 填 Key → 选模型。保存后自动验证连通性。"
        : "修改后点击保存；激活配置保存后对所有 Agent 立即生效。",
      width: "min(720px, 96vw)",
      render: () => {
        let body;
        if (isNew) body = f.step === 1 ? renderStep1() : f.step === 2 ? renderStep2() : renderStep3();
        else body = renderEdit();
        return body;
      },
      footer,
      actions,
      dirty: () => !!(f.name || f.model || f.apiKey || f.baseUrl),
    });

    // 首次绑定（重绘后由 refresh() 自动重新绑定）
    rebind();

    function rebind() {
      setTimeout(() => {
        const body = $("#hu-sheet-body"); if (!body) return;
        body.querySelectorAll("[data-hu-preset]").forEach((el) => {
          if (el.__bound) return; el.__bound = true;
          el.addEventListener("click", () => pickPreset(presets.find((p) => p.id === el.dataset.huPreset)));
        });
        body.querySelectorAll("[data-hu-cat]").forEach((el) => {
          if (el.__bound) return; el.__bound = true;
          el.addEventListener("click", () => { f.presetCategory = el.dataset.huCat; refresh(); });
        });
        body.querySelectorAll("[data-hu-model]").forEach((el) => {
          if (el.__bound) return; el.__bound = true;
          el.addEventListener("click", () => { f.model = el.dataset.huModel; const m = $("#f-model"); if (m) m.value = f.model; inferMeta(f.model); });
        });
        const search = $("#hu-preset-search");
        if (search && !search.__bound) {
          search.__bound = true;
          search.oninput = () => { f.presetSearch = search.value; };
          search.onkeydown = (e) => { if (e.key === "Enter") refresh(); };
          search.onblur = () => refresh();
        }
        const base = $("#f-base"); if (base && !base.__bound) { base.__bound = true; base.onblur = () => { syncFromDom(); urlBlur(); }; }
        const model = $("#f-model"); if (model && !model.__bound) { model.__bound = true; model.onblur = () => { syncFromDom(); inferMeta(f.model); }; }
        humanUI.bindKeyToggle(body);
      }, 0);
    }
  }

  /* ==================== 主视图 ==================== */

  ctx.views.llm = async (el) => {
    const { d, plist, memberMap } = await loadAll();
    let tab = "profiles";

    async function rerender() {
      const data = await loadAll();
      render(data);
    }

    function render({ d, plist, memberMap }) {
      const cards = plist.map((p) => {
        const h = healthOf(p, memberMap.get(String(p.profileId)));
        return card(
          '<div class="hu-card-title">' +
          '<span style="color:' + (p.isDefault ? "var(--warn)" : "var(--muted)") + '">' + (p.isDefault ? "★" : "☆") + "</span>" +
          '<span>' + esc(p.profile_name || p.profileName || p.name || "") + "</span>" +
          formatPill(p.format || "openai") +
          (p.vision ? pill("视觉", "info") : "") +
          '<span style="margin-left:auto">' + pill(h.label, h.tone, h.hint) + "</span>" +
          "</div>" +
          '<code class="hu-card-url">' + esc(p.model || "") + "</code>" +
          '<div class="hu-card-note">' + esc(p.baseUrl || "(未配置 Base URL，不可用)") + (p.apiKeyHint ? " · " + esc(p.apiKeyHint) : "") + "</div>" +
          '<div class="hu-card-meta">' + (p.presetId ? pill(CATEGORY_LABEL[p.presetId] || "预设", "muted") : "") +
          " " + esc(String(p.remark || "")) + "</div>" +
          '<div style="display:flex;gap:6px;margin-top:10px">' +
          '<button class="btn btn-sm" style="flex:1" data-act="activate" data-id="' + p.profileId + '"' + (p.isDefault ? " disabled" : "") + '>' + (p.isDefault ? "已激活" : "设为激活") + "</button>" +
          '<button class="btn btn-sm" data-act="test" data-id="' + p.profileId + '">测试</button>' +
          '<button class="btn btn-sm" data-act="edit" data-id="' + p.profileId + '">编辑</button>' +
          '<button class="btn btn-sm btn-danger" data-act="del" data-id="' + p.profileId + '">🗑</button>' +
          "</div>",
          { activeConfig: p.isDefault, attr: 'data-card-id="' + p.profileId + '"' },
        );
      }).join("");

      el.innerHTML =
        '<div class="card"><div class="card-head"><div><b>LLM</b>' +
        '<p class="hu-hint" style="margin:2px 0 0">格式 / 模型 / 限流等运行参数由全部 Agent 共享；点击卡片编辑，星标为当前激活配置。</p></div>' +
        '<span class="ops"><button class="btn btn-sm" id="lp-gw">模型网关</button><button class="btn btn-sm" id="lp-pool">轮询配置' + (d.strategy ? " · " + esc(d.strategy) : "") + "</button>" +
        '<button class="btn btn-sm btn-primary" id="lp-add">＋ 新建</button></span></div>' +
        '<div class="card-body">' +
        '<div class="hu-chips" style="margin-bottom:12px">' +
        ['<button class="hu-chip' + (tab === "profiles" ? " active" : "") + '" data-tab="profiles">模型配置</button>',
         '<button class="hu-chip' + (tab === "pool" ? " active" : "") + '" data-tab="pool">通道池状态</button>',
         '<button class="hu-chip' + (tab === "records" ? " active" : "") + '" data-tab="records">调用记录与成本</button>'].join("") +
        "</div>" +
        (tab === "profiles"
          ? '<div class="hu-grid">' + cards + (plist.length === 0 ? '<p class="hu-hint">暂无配置，点击「＋ 新建」开始（三步向导），或点右上角「模型网关」在「设置与接入」里一键生成指向免费模型 / 组合的配置。</p>' : "") + "</div>"
          : tab === "pool"
            ? dataTable(["ID", "名称", "模型", "未配置", "优先级", "配额（用/限）", "冷却", "可用"], d.profiles || [], (p) =>
              "<tr><td>" + p.profileId + "</td><td><b>" + esc(p.profileName) + "</b></td><td class='mono'>" + esc(p.model) + "</td><td>" + (p.mock ? "是（无 Base URL）" : "否") + "</td><td>" + p.priority + "</td><td>" + p.quotaUsed + " / " + (p.quotaLimit || "∞") + "</td><td>" + (p.cooling ? "是" : "否") + "</td><td>" + badge(p.available ? "可用" : "不可用", p.available ? "st-completed" : "st-failed") + "</td></tr>")
            : '<div id="lp-extra"></div>') +
        '<div id="lp-prof-out" style="margin-top:8px"></div>' +
        "</div></div>" +
        (tab === "records" ? "" : "");

      // 事件
      $("#lp-add").onclick = () => openEditor(null, rerender);
      const gwBtn = $("#lp-gw");
      if (gwBtn) gwBtn.onclick = () => {
        state.gwUi = Object.assign({ tab: "access", cat: "all", q: "", days: 7, metric: "tokens", status: "", model: "", rq: "" }, state.gwUi || {}, { tab: "access" });
        location.hash = "#/gateway";
      };
      $("#lp-pool").onclick = () => { tab = "pool"; render({ d, plist, memberMap }); };
      el.querySelectorAll("[data-tab]").forEach((b) => b.onclick = async () => {
        tab = b.dataset.tab;
        if (tab === "records") {
          await renderRecordsTab(el, render, { d, plist, memberMap });
        } else {
          const data = await loadAll();
          render(data);
        }
      });
      el.querySelectorAll("[data-card-id]").forEach((c) => {
        c.onclick = (ev) => {
          if (ev.target.closest("button")) return;
          const p = plist.find((x) => String(x.profileId) === c.dataset.cardId);
          if (p) openEditor(p, rerender);
        };
      });
      el.querySelectorAll("button[data-act]").forEach((b) => b.onclick = async () => {
        const id = b.dataset.id;
        const p = plist.find((x) => String(x.profileId) === id);
        const out = $("#lp-prof-out");
        try {
          if (b.dataset.act === "edit") { if (p) openEditor(p, rerender); }
          else if (b.dataset.act === "activate") {
            await api("/business/llm/profile/active/" + id, { method: "PUT" });
            toast("已激活"); await rerender();
          } else if (b.dataset.act === "del") {
            if (!humanUI.confirmDialog) { if (!confirm("确认删除该配置？")) return; }
            else { const ok = await humanUI.confirmDialog({ title: "删除配置", description: "确认删除该 LLM 配置？引用它的任务将改为按角色路由。", confirmText: "删除", danger: true }); if (!ok) return; }
            await api("/business/llm/profile/" + id, { method: "DELETE" });
            toast("已删除"); await rerender();
          } else if (b.dataset.act === "test") {
            if (out) out.innerHTML = '<div class="hu-hint">测试中…</div>';
            const r = await api("/business/llm/test", { method: "POST", body: { profileId: Number(id) } });
            if (out) out.innerHTML = '<pre class="code">' + esc(JSON.stringify(r.data, null, 2)) + "</pre>";
          }
        } catch (e) { toast(e.message, "err"); }
      });
    }

    async function renderRecordsTab(el, back, data) {
      const [recs, cost] = await Promise.all([
        api("/business/llm/records?limit=30").catch(() => ({ data: [] })),
        api("/business/llm/cost-report?days=7").catch(() => ({ data: {} })),
      ]);
      const records = recs.data || [];
      const cr = cost.data || {};
      const ct = cr.totals || {};
      const cur = el.querySelector(".card-body");
      if (!cur) return;
      cur.innerHTML =
        '<div class="hu-chips" style="margin-bottom:12px">' +
        ['<button class="hu-chip" data-tab="profiles">模型配置</button>',
         '<button class="hu-chip" data-tab="pool">通道池状态</button>',
         '<button class="hu-chip active" data-tab="records">调用记录与成本</button>'].join("") + "</div>" +
        '<div class="meta-row">' + badge("调用 " + (ct.calls ?? 0), "tier") + badge("Tokens " + (ct.tokens ?? 0), "tier") + badge("成本 $" + Number(ct.costUsd ?? 0).toFixed(4), "tier") + "</div>" +
        dataTable(["ID", "任务", "Agent", "通道", "模型", "状态", "Tokens", "耗时ms", "时间"], records, (r) =>
          "<tr><td>" + r.callId + "</td><td>" + r.taskId + "</td><td>" + esc(r.agent) + "</td><td>" + esc(r.profileName) + "</td><td class='mono'>" + esc(r.model) + "</td><td>" + badge(r.status, r.status === "success" ? "st-completed" : "st-failed") + "</td><td>" + r.totalTokens + "</td><td>" + r.latencyMs + "</td><td class='mono'>" + esc(r.createTime) + "</td></tr>") +
        '<div id="lp-prof-out"></div>';
      cur.querySelectorAll("[data-tab]").forEach((b) => b.onclick = async () => {
        tab = b.dataset.tab;
        const d2 = await loadAll();
        if (tab === "records") renderRecordsTab(el, back, d2); else render(d2);
      });
    }

    render({ d, plist, memberMap });
  };
}
