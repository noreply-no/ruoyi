// LLM 配置链多选组件（对齐 原版 `task-llm-profile-chain.tsx`）：
// - 可搜索添加（Combobox chips）：已选配置以 chip 展示，输入框搜索未选配置，点击/回车添加
// - 已选有序列表：序号、名称、模型、角色徽标（当前 / 备用 N / 已跳过）、上移 / 下移 / 移除
// - 提示：按列表顺序故障转移，第一项为当前配置，仅在明确额度不足时切换下一项。
// 纯原生 DOM，无构建依赖；由 task-wizard.js 与 app.js（任务工作台设置页）共用。
// @ts-check

/**
 * @typedef {{ profileId: number|string, profileName?: string, name?: string, model?: string, isDefault?: boolean, status?: string, mock?: boolean, missing?: boolean }} LlmProfile
 * @typedef {{ profiles: LlmProfile[], value?: Array<number|string>, activeId?: number|string, inputId?: string, disabled?: boolean, onChange?: (value: number[], activeId: number) => void }} LlmChainOpts
 */

export function createLlmChain({ esc }) {
  /**
   * 在容器上挂载 LLM 配置链控件；返回控制器 { getValue, setValue, refresh }。
   * @param {HTMLElement} root
   * @param {LlmChainOpts} opts
   */
  function mount(root, opts) {
    if (!root) return null;
    const profiles = Array.isArray(opts.profiles) ? opts.profiles : [];
    const byId = new Map();
    for (const p of profiles) byId.set(String(p.profileId), p);
    const toNum = (v) => Number(v) || 0;
    let value = [];
    for (const raw of Array.isArray(opts.value) ? opts.value : []) {
      const id = toNum(raw);
      if (id > 0 && !value.includes(id)) value.push(id);
    }
    let activeId = toNum(opts.activeId);
    if (!value.includes(activeId)) activeId = value[0] || 0;
    let query = "";
    let open = false;
    let disabled = !!opts.disabled;
    const inputId = opts.inputId || "llm-chain-input";
    const nameOf = (p) => (p ? String(p.profileName || p.name || "配置 #" + p.profileId) : "");
    const modelOf = (p) => (p ? String(p.model || "") : "");
    const isActivated = (p) => !!(p && (p.isDefault || p.status === "0"));

    const emit = () => {
      if (typeof opts.onChange === "function") opts.onChange(value.slice(), activeId || 0);
    };

    function render() {
      const currentId = activeId && value.includes(activeId) ? activeId : value[0] || 0;
      const currentIndex = value.indexOf(currentId);
      const needle = query.trim().toLowerCase();
      const candidates = profiles.filter((p) => {
        const id = toNum(p.profileId);
        if (value.includes(id)) return false;
        if (!needle) return true;
        return (nameOf(p) + " " + modelOf(p)).toLowerCase().includes(needle);
      });
      const chips = value
        .map((id) => {
          const p = byId.get(String(id));
          return (
            '<span class="llm-chip" data-chip-id="' + id + '">' +
            '<span class="llm-chip-label">' + esc(p ? nameOf(p) : "配置 #" + id) + "</span>" +
            (disabled ? "" : '<button type="button" class="llm-chip-x" data-remove="' + id + '" aria-label="移除 ' + esc(p ? nameOf(p) : "#" + id) + '">×</button>') +
            "</span>"
          );
        })
        .join("");
      const menu =
        open && !disabled
          ? '<div class="llm-chain-menu" role="listbox">' +
            (candidates.length
              ? candidates
                  .map((p) => {
                    const id = toNum(p.profileId);
                    return (
                      '<button type="button" class="llm-chain-opt" role="option" data-add="' + id + '">' +
                      '<span class="llm-opt-name">' + esc(nameOf(p)) + (isActivated(p) ? "（激活）" : "") + "</span>" +
                      (modelOf(p) ? '<span class="llm-opt-model">' + esc(modelOf(p)) + "</span>" : "") +
                      "</button>"
                    );
                  })
                  .join("")
              : '<div class="llm-chain-empty">没有匹配的 LLM 配置</div>') +
            "</div>"
          : "";
      const list = value.length
        ? '<div class="llm-chain-list">' +
          value
            .map((id, index) => {
              const p = byId.get(String(id));
              let badgeHtml;
              if (index === currentIndex) badgeHtml = '<span class="llm-badge llm-badge-current">当前</span>';
              else if (index < currentIndex)
                badgeHtml = '<span class="llm-badge llm-badge-skipped" title="当前游标之前的配置不会被自动故障转移选中">已跳过</span>';
              else badgeHtml = '<span class="llm-badge llm-badge-backup">备用 ' + (index - currentIndex) + "</span>";
              return (
                '<div class="llm-chain-row" data-row-id="' + id + '">' +
                '<span class="llm-row-idx">' + (index + 1) + "</span>" +
                '<div class="llm-row-main"><div class="llm-row-name">' + esc(p ? nameOf(p) : "配置 #" + id) + "</div>" +
                '<div class="llm-row-model">' + esc(p ? modelOf(p) || "配置已不可用" : "配置已不可用") + (p && p.missing ? "（已删除）" : "") + "</div></div>" +
                badgeHtml +
                '<div class="llm-row-ops">' +
                '<button type="button" class="llm-icon-btn" data-up="' + id + '" aria-label="上移配置" title="上移"' + (disabled || index === 0 ? " disabled" : "") + ">↑</button>" +
                '<button type="button" class="llm-icon-btn" data-down="' + id + '" aria-label="下移配置" title="下移"' + (disabled || index === value.length - 1 ? " disabled" : "") + ">↓</button>" +
                '<button type="button" class="llm-icon-btn" data-remove="' + id + '" aria-label="移除配置" title="移除"' + (disabled ? " disabled" : "") + ">×</button>" +
                "</div></div>"
              );
            })
            .join("") +
          "</div>"
        : '<p class="llm-chain-none">未指定配置时，任务跟随 Agent 或全局激活配置。</p>';
      root.innerHTML =
        '<div class="llm-chain' + (disabled ? " is-disabled" : "") + '" data-llm-chain>' +
        '<div class="llm-chain-chips' + (open ? " is-open" : "") + '">' +
        chips +
        '<input id="' + esc(inputId) + '" class="llm-chain-input" autocomplete="off" ' +
        'placeholder="' + (profiles.length > 0 ? "搜索并添加 LLM 配置" : "暂无可用 LLM 配置") + '" ' +
        'value="' + esc(query) + '"' + (disabled || profiles.length === 0 ? " disabled" : "") + "/>" +
        "</div>" +
        menu +
        list +
        '<p class="llm-chain-hint">按列表顺序故障转移，第一项为当前配置，仅在明确额度不足时切换下一项。</p>' +
        "</div>";
      bind();
    }

    function setValue(next, nextActive) {
      const out = [];
      for (const raw of next || []) {
        const id = toNum(raw);
        if (id > 0 && !out.includes(id)) out.push(id);
      }
      value = out;
      activeId = toNum(nextActive);
      if (!value.includes(activeId)) activeId = value[0] || 0;
      render();
      emit();
    }

    function bind() {
      const input = root.querySelector(".llm-chain-input");
      if (input) {
        input.onfocus = () => {
          if (open) return;
          open = true;
          render();
          const again = root.querySelector(".llm-chain-input");
          if (again) {
            again.focus();
            try {
              again.setSelectionRange(again.value.length, again.value.length);
            } catch {}
          }
        };
        input.oninput = (ev) => {
          query = ev.target.value || "";
          open = true;
          const pos = query.length;
          render();
          const again = root.querySelector(".llm-chain-input");
          if (again) {
            again.focus();
            try {
              again.setSelectionRange(pos, pos);
            } catch {}
          }
        };
        input.onkeydown = (ev) => {
          if (ev.key === "Backspace" && !input.value && value.length) {
            const last = value[value.length - 1];
            ev.preventDefault();
            remove(last);
          } else if (ev.key === "Enter") {
            ev.preventDefault();
            const first = root.querySelector(".llm-chain-opt[data-add]");
            if (first) add(toNum(first.getAttribute("data-add")));
          } else if (ev.key === "Escape") {
            open = false;
            query = "";
            render();
          }
        };
      }
      root.querySelectorAll("[data-add]").forEach((el) => {
        el.onclick = (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          add(toNum(el.getAttribute("data-add")));
        };
      });
      root.querySelectorAll("[data-remove]").forEach((el) => {
        el.onclick = (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          remove(toNum(el.getAttribute("data-remove")));
        };
      });
      root.querySelectorAll("[data-up]").forEach((el) => {
        el.onclick = (ev) => {
          ev.preventDefault();
          move(toNum(el.getAttribute("data-up")), -1);
        };
      });
      root.querySelectorAll("[data-down]").forEach((el) => {
        el.onclick = (ev) => {
          ev.preventDefault();
          move(toNum(el.getAttribute("data-down")), 1);
        };
      });
    }

    function add(id) {
      if (!id || value.includes(id) || disabled) return;
      value.push(id);
      query = "";
      open = true;
      render();
      const again = root.querySelector(".llm-chain-input");
      if (again) again.focus();
      emit();
    }

    function remove(id) {
      if (disabled) return;
      value = value.filter((x) => x !== id);
      if (activeId === id) activeId = value[0] || 0;
      render();
      emit();
    }

    function move(id, offset) {
      if (disabled) return;
      const idx = value.indexOf(id);
      const target = idx + offset;
      if (idx < 0 || target < 0 || target >= value.length) return;
      const next = value.slice();
      const tmp = next[idx];
      next[idx] = next[target];
      next[target] = tmp;
      value = next;
      render();
      emit();
    }

    // 点击外部收起下拉
    const onDocClick = (ev) => {
      if (!open) return;
      if (!root.contains(ev.target)) {
        open = false;
        query = "";
        render();
      }
    };
    document.addEventListener("click", onDocClick);

    render();
    return {
      getValue: () => ({ profileIds: value.slice(), activeProfileId: activeId || 0 }),
      setValue,
      refresh: render,
      destroy: () => document.removeEventListener("click", onDocClick),
    };
  }

  return { mount };
}
