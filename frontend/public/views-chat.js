// 对话工作台视图（含 mountChatPanel / linkify） — 从 app.js 拆分出的独立 ES Module（共享依赖通过 ctx 注入）。
export function registerChatViews(ctx) {
  const { formatMessage, tf, shouldSubmitOnKey, $$, $, CHANNEL_LABEL, CHAT_SEND_MODE_OPTIONS, LOCALES, NAV, SEV_LABEL, STATUS_LABEL, api, apiMultipart, apiStream, applyTheme, badge, bindExchangeActions, chatSendModeHint, classifyArtifact, clearSession, closeModal, coverageGraphSvg, dataTable, downloadWithAuth, enterApp, esc, exchangeHtml, fmtSizeBytes, fmtTime, getChatSendMode, hasPerm, headersTable, loadCaptcha, lookup, mdLite, navigate, normalizeLang, openArtifactDataModal, openArtifactPreviewModal, openChangePasswordModal, openFindingDetail, openMfaModal, openModal, openProfileModal, openRevokeModal, openSearchModal, openTaskBatchCreate, openTaskQuickCreate, openTrafficExchangeModal, openWorkbench, parseHash, prettyBody, progressBar, registerAgentsViews, registerArtifactViewer, registerChatViews, registerFindingsViews, registerInfraViews, registerIntelViews, registerMonitorViews, registerSettingsViews, registerTrafficViews, renderShell, setChatSendMode, sevBadge, showLogin, state, statusBadge, subscribeChatSendMode, t, toast, tr, uiKey, views } = ctx;
function linkify(text) {
  return mdLite(text).replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" target="_blank" rel="noopener">$1</a>').replace(/(\/business\/chat-uploads\/[A-Za-z0-9._-]+)/g, '<a href="$1" target="_blank">$1</a>');
}

function mountChatPanel(holder, taskId, opts = {}) {
  const compact = !!opts.compact;
  let convId = compact ? null : state.chatConv || null;
  let messages = [];
  let streaming = false;
  let convs = [];
  let mentions = { agents: [], skills: [], tools: [], special: [] };
  const render = () => {
    if (holder._unsubSendMode) {
      try { holder._unsubSendMode(); } catch (e) {}
      holder._unsubSendMode = null;
    }
    holder.innerHTML =
      '<div class="chat-app' + (compact ? " compact" : "") + '">' +
      (compact
        ? ""
        : '<aside class="chat-side"><div class="chat-side-head"><input id="chat-conv-search" placeholder="搜索会话"/><button class="btn btn-sm btn-primary" id="chat-new" title="新建会话">＋</button></div><div id="chat-convs" class="chat-convs"></div>' +
          '<div class="chat-side-foot"><button class="btn btn-sm btn-danger" id="chat-batch-del">删除选中会话</button></div></aside>') +
      '<section class="chat-main">' +
      '<div class="chat-main-head"><b id="chat-title">' + (compact ? "任务 #" + taskId + " 主智能体对话" : "选择或新建会话") + '</b><span class="sub" id="chat-sub"></span>' +
      '<div class="ops"><button class="btn btn-sm" id="chat-mention-btn">@ 提及</button><button class="btn btn-sm" id="chat-upload-btn">📎 附件</button><input type="file" id="chat-file" style="display:none"/></div></div>' +
      '<div id="chat-mention-list" class="mention-list" style="display:none"></div>' +
      '<div id="chat-thread" class="chat-thread"><div class="empty">' + (compact ? "在下方输入消息开始对话" : "选择左侧会话，或直接发送消息开始新的对话") + "</div></div>" +
      '<div class="chat-composer"><textarea id="chat-input" rows="2" placeholder="给主智能体发消息（支持 @提及；' + esc(chatSendModeHint(getChatSendMode())) + '）"></textarea>' +
      '<div class="chat-composer-actions"><select id="chat-send-mode" class="chat-send-mode" title="发送快捷键（本地保存，跨页面同步）">' + CHAT_SEND_MODE_OPTIONS.map((o) => '<option value="' + o.value + '"' + (getChatSendMode() === o.value ? " selected" : "") + ">" + esc(o.label) + "</option>").join("") + '</select><button class="btn btn-primary" id="chat-send">发送</button><button class="btn btn-danger" id="chat-stop" style="display:none">停止生成</button></div></div>' +
      (compact
        ? ""
        : '<div class="chat-tools"><input id="chat-steer" placeholder="实时纠偏 hint"/><button class="btn btn-sm" id="chat-steer-btn">注入纠偏</button><input id="chat-bc" placeholder="全员广播"/><button class="btn btn-sm" id="chat-bc-btn">广播</button><button class="btn btn-sm" id="chat-sq-btn">侧问</button></div>') +
      "</section></div>";

    const renderConvs = () => {
      const box = $("#chat-convs");
      if (!box) return;
      box.innerHTML = convs.length
        ? convs.map((c) => '<div class="conv-item' + (c.conversationId === convId ? " active" : "") + '" data-conv="' + c.conversationId + '">' +
            '<div class="conv-main"><div class="conv-title">' + (c.pinned ? "📌 " : "") + esc(c.title || "未命名会话") + '</div><div class="conv-sub mono">' + esc(fmtTime(c.lastTime || c.updateTime)) + " · " + (c.messageCount ?? 0) + ' 条</div><div class="conv-preview">' + esc((c.lastMessage || "").slice(0, 60)) + "</div></div>" +
            '<div class="conv-ops"><button class="icon-btn" data-pin="' + c.conversationId + '" title="置顶/取消">' + (c.pinned ? "★" : "☆") + '</button><button class="icon-btn" data-cdel="' + c.conversationId + '" title="删除">✕</button></div></div>').join("")
        : '<div class="empty">暂无会话</div>';
      box.onclick = async (ev) => {
        const pin = ev.target.closest("[data-pin]");
        if (pin) {
          ev.stopPropagation();
          const c = convs.find((x) => String(x.conversationId) === pin.dataset.pin);
          try {
            await api("/business/conversations/" + pin.dataset.pin, { method: "PATCH", body: { pinned: !c.pinned } });
            await loadConvs();
          } catch (e) { toast(e.message, "err"); }
          return;
        }
        const del = ev.target.closest("[data-cdel]");
        if (del) {
          ev.stopPropagation();
          if (!confirm("删除该会话及其消息？")) return;
          try {
            await api("/business/conversations/batch-delete", { method: "POST", body: { ids: [Number(del.dataset.cdel)] } });
            if (convId === Number(del.dataset.cdel)) convId = null;
            await loadConvs();
            await loadMessages();
          } catch (e) { toast(e.message, "err"); }
          return;
        }
        const item = ev.target.closest("[data-conv]");
        if (item) {
          convId = Number(item.dataset.conv);
          state.chatConv = convId;
          renderConvs();
          loadMessages();
        }
      };
    };

    const renderMessages = () => {
      const box = $("#chat-thread");
      if (!box) return;
      if (!messages.length) {
        box.innerHTML = '<div class="empty">' + (compact ? "输入消息开始与主智能体对话" : "还没有消息，发送第一条消息开始对话") + "</div>";
        return;
      }
      box.innerHTML = messages.map((m) => {
        const mine = m.sender !== "mainagent" && m.sender !== "reporter";
        return '<div class="chat-msg ' + (mine ? "mine" : "bot") + '"><div class="chat-meta"><b>' + esc(m.sender || (mine ? "我" : "主智能体")) + '</b> → ' + esc(m.receiver || "") + ' <span class="mono">' + esc(fmtTime(m.createTime)) + '</span> ' + (m.channel && m.channel !== "chat" ? badge(m.channel, "tier") : "") + "</div>" +
          '<div class="chat-bubble">' + linkify(m.content || "") + "</div></div>";
      }).join("");
      box.scrollTop = box.scrollHeight;
    };

    const loadConvs = async () => {
      if (compact) return;
      try {
        const kw = ($("#chat-conv-search") && $("#chat-conv-search").value.trim()) || "";
        const r = await api("/business/conversations?taskId=" + encodeURIComponent(taskId) + "&keyword=" + encodeURIComponent(kw) + "&limit=100");
        convs = r.data || [];
        renderConvs();
      } catch (e) {
        const box = $("#chat-convs");
        if (box) box.innerHTML = '<div class="empty">' + esc(e.message) + "</div>";
      }
    };

    const loadMessages = async () => {
      if (!convId) {
        messages = [];
        renderMessages();
        return;
      }
      try {
        const r = await api("/business/conversations/" + convId + "/messages?limit=300");
        messages = (r.data && r.data.messages) || [];
        const titleEl = $("#chat-title");
        if (titleEl && r.data.conversation) titleEl.textContent = r.data.conversation.title || "会话 #" + convId;
        const subEl = $("#chat-sub");
        if (subEl && r.data.task) subEl.textContent = "任务 #" + r.data.task.taskId + " " + r.data.task.taskName + " · " + r.data.task.status;
        renderMessages();
      } catch (e) {
        const box = $("#chat-thread");
        if (box) box.innerHTML = '<div class="empty">' + esc(e.message) + "</div>";
      }
    };

    const sendMessage = async () => {
      const input = $("#chat-input");
      const text = input.value.trim();
      if (!text || streaming) return;
      input.value = "";
      messages.push({ sender: state.user.userName, receiver: "mainagent", channel: "chat", content: text, createTime: new Date().toISOString() });
      renderMessages();
      const box = $("#chat-thread");
      const botWrap = document.createElement("div");
      botWrap.className = "chat-msg bot";
      botWrap.innerHTML = '<div class="chat-meta"><b>mainagent</b> → ' + esc(state.user.userName) + ' <span class="mono">生成中…</span></div><div class="chat-bubble"></div>';
      box.appendChild(botWrap);
      const bubble = botWrap.querySelector(".chat-bubble");
      box.scrollTop = box.scrollHeight;
      streaming = true;
      state.chatStreaming = true;
      const stopBtn = $("#chat-stop");
      if (stopBtn) stopBtn.style.display = "inline-flex";
      const ctrl = new AbortController();
      state.chatAbort = ctrl;
      let acc = "";
      let doneData = null;
      try {
        const done = await apiStream("/business/task/" + taskId + "/chat/stream", {
          method: "POST",
          body: { message: text, conversationId: convId || undefined },
          signal: ctrl.signal,
          onEvent: (ev, data) => {
            if (ev === "meta") {
              if (data.conversationId) {
                convId = data.conversationId;
                state.chatConv = convId;
              }
            } else if (ev === "delta") {
              acc += (data && data.content) || "";
              bubble.innerHTML = linkify(acc);
              box.scrollTop = box.scrollHeight;
            } else if (ev === "done") {
              doneData = data;
            }
          },
        });
        if (!doneData && done) doneData = done;
        const finalText = (doneData && doneData.reply) || acc || "（无回复）";
        bubble.innerHTML = linkify(finalText);
        if (doneData && doneData.conversationId) {
          convId = doneData.conversationId;
          state.chatConv = convId;
        }
      } catch (e) {
        if (e.name !== "AbortError") {
          bubble.innerHTML = '<span class="err">生成失败：' + esc(e.message) + "</span>";
          toast(e.message, "err");
        } else {
          bubble.innerHTML = linkify(acc + "\n（已停止生成）");
        }
      } finally {
        streaming = false;
        state.chatStreaming = false;
        state.chatAbort = null;
        const sb = $("#chat-stop");
        if (sb) sb.style.display = "none";
        await loadConvs();
        if (convId) await loadMessages();
      }
    };

    const send = $("#chat-send");
    if (send) send.onclick = sendMessage;
    const input = $("#chat-input");
    let composing = false;
    const applySendMode = () => {
      const mode = getChatSendMode();
      const sel = $("#chat-send-mode");
      if (sel && sel.value !== mode) sel.value = mode;
      if (input) input.placeholder = "给主智能体发消息（支持 @提及；" + chatSendModeHint(mode) + "）";
    };
    applySendMode();
    holder._unsubSendMode = subscribeChatSendMode(applySendMode);
    const selMode = $("#chat-send-mode");
    if (selMode) selMode.onchange = () => { setChatSendMode(selMode.value); toast("发送方式已保存（跨页面同步）"); };
    if (input) {
      input.addEventListener("compositionstart", () => { composing = true; });
      input.addEventListener("compositionend", () => { composing = false; });
      input.onkeydown = (ev) => {
        // 中文等输入法组合输入期间不发送，避免回车选词误触发
        if (composing) return;
        const mode = getChatSendMode();
        if (shouldSubmitOnKey(ev, mode)) {
          ev.preventDefault();
          sendMessage();
        }
      };
    }
    const stopBtn = $("#chat-stop");
    if (stopBtn) stopBtn.onclick = async () => {
      try {
        await api("/business/task/" + taskId + "/chat/stop", { method: "POST", body: {} });
      } catch {}
      setTimeout(() => {
        if (state.chatAbort) {
          try { state.chatAbort.abort(); } catch {}
        }
      }, 150);
    };
    const newBtn = $("#chat-new");
    if (newBtn) newBtn.onclick = async () => {
      try {
        const r = await api("/business/conversation", { method: "POST", body: { taskId, title: "新会话 " + new Date().toLocaleString() } });
        convId = r.data.conversationId;
        state.chatConv = convId;
        await loadConvs();
        await loadMessages();
        toast("已创建新会话");
      } catch (e) { toast(e.message, "err"); }
    };
    const convSearch = $("#chat-conv-search");
    if (convSearch) {
      let timer = null;
      convSearch.oninput = () => {
        clearTimeout(timer);
        timer = setTimeout(loadConvs, 250);
      };
    }
    const batchDel = $("#chat-batch-del");
    if (batchDel) batchDel.onclick = async () => {
      if (!convs.length) return;
      if (!confirm("删除当前列出的全部 " + convs.length + " 个会话及其消息？")) return;
      try {
        const r = await api("/business/conversations/batch-delete", { method: "POST", body: { ids: convs.map((c) => c.conversationId) } });
        convId = null;
        state.chatConv = null;
        toast(r.msg);
        await loadConvs();
        await loadMessages();
      } catch (e) { toast(e.message, "err"); }
    };
    // 提及候选
    const loadMentions = async () => {
      if (mentions.agents.length) return;
      try {
        const r = await api("/business/chat/mentions");
        mentions = r.data || mentions;
      } catch {}
    };
    const mentionBtn = $("#chat-mention-btn");
    if (mentionBtn) mentionBtn.onclick = async () => {
      await loadMentions();
      const list = $("#chat-mention-list");
      if (!list) return;
      if (list.style.display !== "none") {
        list.style.display = "none";
        return;
      }
      const items = [
        ...(mentions.special || []).map((x) => ({ key: x.key, label: x.name + "（" + x.role + "）", kind: "special" })),
        ...(mentions.agents || []).map((x) => ({ key: x.key, label: x.name + "（" + x.role + "）", kind: "agent" })),
        ...(mentions.skills || []).slice(0, 12).map((x) => ({ key: x.name, label: x.name, kind: "skill" })),
      ];
      list.innerHTML = items.map((x) => '<button class="mention-item" data-mkey="' + esc(x.key) + '">@' + esc(x.key) + ' <span class="sub">' + esc(x.label) + "</span></button>").join("");
      list.style.display = "block";
      list.onclick = (ev) => {
        const b = ev.target.closest("[data-mkey]");
        if (!b) return;
        const inp = $("#chat-input");
        inp.value = (inp.value + (inp.value && !inp.value.endsWith(" ") ? " " : "") + "@" + b.dataset.mkey + " ");
        list.style.display = "none";
        inp.focus();
      };
    };
    // 附件上传
    const uploadBtn = $("#chat-upload-btn");
    const fileInput = $("#chat-file");
    if (uploadBtn && fileInput) {
      uploadBtn.onclick = () => fileInput.click();
      fileInput.onchange = async () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        if (!convId) {
          toast("请先发送一条消息创建会话，再上传附件", "err");
          fileInput.value = "";
          return;
        }
        try {
          const fd = new FormData();
          fd.append("file", file, file.name);
          const r = await apiMultipart("/business/conversations/" + convId + "/upload", fd);
          const inp = $("#chat-input");
          inp.value = (inp.value + "\n[附件] " + r.data.name + " " + r.data.url).trim();
          toast("附件已上传：" + r.data.name);
        } catch (e) { toast(e.message, "err"); }
        fileInput.value = "";
      };
    }
    // 纠偏 / 广播 / 侧问
    const steerBtn = $("#chat-steer-btn");
    if (steerBtn) steerBtn.onclick = async () => {
      try {
        const r = await api("/business/task/" + taskId + "/steer", { method: "POST", body: { content: $("#chat-steer").value.trim() } });
        toast(r.msg);
        $("#chat-steer").value = "";
      } catch (e) { toast(e.message, "err"); }
    };
    const bcBtn = $("#chat-bc-btn");
    if (bcBtn) bcBtn.onclick = async () => {
      try {
        const r = await api("/business/task/" + taskId + "/broadcast", { method: "POST", body: { content: $("#chat-bc").value.trim() } });
        toast(r.msg);
        $("#chat-bc").value = "";
      } catch (e) { toast(e.message, "err"); }
    };
    const sqBtn = $("#chat-sq-btn");
    if (sqBtn) sqBtn.onclick = async () => {
      const q = prompt("侧问（不打断主流程的即时问答）");
      if (!q) return;
      try {
        const r = await api("/business/task/" + taskId + "/side-question", { method: "POST", body: { question: q } });
        openModal("侧问回复", '<div class="md-body">' + mdLite(r.data.answer) + "</div>");
      } catch (e) { toast(e.message, "err"); }
    };
    if (!compact) loadConvs();
    if (convId) loadMessages();
    else renderMessages();
  };
  render();
  if (!compact && !convId) {
    // 默认选中最近会话
    api("/business/conversations?taskId=" + encodeURIComponent(taskId) + "&limit=1").then((r) => {
      const first = (r.data || [])[0];
      if (first && !convId) {
        convId = first.conversationId;
        state.chatConv = convId;
        render();
      }
    }).catch(() => {});
  }
}

views.chat = async (el, params = {}) => {
  if (params.task) state.chatTask = Number(params.task);
  if (params.conv) state.chatConv = Number(params.conv);
  const tasksRes = await api("/business/task/list?pageSize=100");
  const tasks = tasksRes.rows || [];
  let tid = state.chatTask || (tasks[0] && tasks[0].taskId) || 1;
  state.chatTask = tid;
  el.innerHTML =
    '<div class="card chat-head-card"><div class="card-head"><b>主智能体对话工作台</b><div class="toolbar">' +
    '<select id="chat-task-select">' + tasks.map((t) => '<option value="' + t.taskId + '"' + (t.taskId === tid ? " selected" : "") + ">#" + t.taskId + " " + esc(t.taskName) + "（" + esc(t.status) + "）</option>").join("") + '</select>' +
    '<button class="btn btn-sm" id="chat-open-wb">打开任务工作台</button></div></div>' +
    '<div class="card-body chat-root" id="chat-root"></div></div>';
  const mount = () => {
    const holder = $("#chat-root");
    if (holder) mountChatPanel(holder, tid, { compact: false });
  };
  mount();
  const sel = $("#chat-task-select");
  if (sel) sel.onchange = () => {
    tid = Number(sel.value);
    state.chatTask = tid;
    state.chatConv = null;
    mount();
  };
  const wb = $("#chat-open-wb");
  if (wb) wb.onclick = () => openWorkbench(tid);
};
  return { mountChatPanel, linkify };
}
