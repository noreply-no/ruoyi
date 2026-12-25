// 关联任务（来源任务）多选组件（对齐原版 `SourceTaskPicker`）：
// - 已选任务以 chip（#id）展示，可点 × 移除
// - 输入框按任务 ID / 名称 / 目标 / 描述 / 范围搜索并添加，最多 MAX 个（默认 8）
// - 新任务只读继承所选任务的持久化黑板、资产范围及相关流量；新任务写入独立黑板
// 纯原生 DOM，无构建依赖；由 task-wizard.js 使用。
// @ts-check

const STATUS_TONE = {
  running: "info",
  paused: "warn",
  completed: "ok",
  failed: "danger",
  timeout: "danger",
  stopped: "muted",
  pending: "muted",
};

export function createSourceTaskPicker({ esc }) {
  /**
   * 在容器上挂载关联任务选择器；返回控制器 { getValue, setValue }。
   * @param {HTMLElement} root
   * @param {{ tasks: any[], value?: Array<number|string>, max?: number, inputId?: string, onChange?: (value: number[]) => void }} opts
   */
  function mount(root, opts) {
    if (!root) return null;
    const tasks = Array.isArray(opts.tasks) ? opts.tasks : [];
    const max = Number(opts.max) > 0 ? Number(opts.max) : 8;
    const byId = new Map();
    for (const t of tasks) byId.set(Number(t.taskId), t);
    const toNum = (v) => Number(v) || 0;
    let value = [];
    for (const raw of Array.isArray(opts.value) ? opts.value : []) {
      const id = toNum(raw);
      if (id > 0 && !value.includes(id)) value.push(id);
    }
    value = value.slice(0, max);
    let query = "";
    let open = false;
    const inputId = opts.inputId || "source-task-input";
    const nameOf = (t) => (t ? String(t.taskName || t.description || t.goal || "任务 #" + t.taskId) : "");
    const emit = () => {
      if (typeof opts.onChange === "function") opts.onChange(value.slice());
    };

    function render() {
      const atLimit = value.length >= max;
      const needle = query.trim().toLowerCase();
      const candidates = tasks.filter((t) => {
        const id = toNum(t.taskId);
        if (value.includes(id)) return false;
        if (!needle) return true;
        const hay = [id, t.taskName, t.description, t.goal, t.target].join(" ").toLowerCase();
        return hay.includes(needle);
      });
      const chips = value
        .map((id) => {
          const t = byId.get(id);
          return (
            '<span class="llm-chip" data-src-chip="' + id + '" title="' + esc(nameOf(t)) + '">' +
            '<span class="llm-chip-label">#' + id + "</span>" +
            '<button type="button" class="llm-chip-x" data-src-remove="' + id + '" aria-label="移除任务 #' + id + '">×</button>' +
            "</span>"
          );
        })
        .join("");
      const menu =
        open
          ? '<div class="llm-chain-menu" role="listbox">' +
            (candidates.length
              ? candidates
                  .slice(0, 60)
                  .map((t) => {
                    const id = toNum(t.taskId);
                    const disabled = atLimit ? " disabled" : "";
                    const tone = STATUS_TONE[t.status] || "muted";
                    return (
                      '<button type="button" class="llm-chain-opt src-opt" role="option" data-src-add="' + id + '"' + disabled + ">" +
                      '<span class="src-opt-row"><span class="src-opt-main">#' + id + " · " + esc(nameOf(t)) + "</span>" +
                      '<span class="hu-pill hu-' + tone + '">' + esc(t.status || "pending") + "</span></span>" +
                      (t.goal ? '<span class="llm-opt-model src-opt-goal">' + esc(String(t.goal).slice(0, 120)) + "</span>" : "") +
                      "</button>"
                    );
                  })
                  .join("")
              : '<div class="llm-chain-empty">' + (tasks.length === 0 ? "暂无可关联任务" : "没有匹配的任务") + "</div>") +
            "</div>"
          : "";
      root.innerHTML =
        '<div class="llm-chain src-picker" data-source-picker>' +
        '<div class="llm-chain-chips' + (open ? " is-open" : "") + '">' +
        chips +
        '<input id="' + esc(inputId) + '" class="llm-chain-input" autocomplete="off" ' +
        'placeholder="' + (atLimit ? "最多关联 " + max + " 个任务" : "搜索任务 ID、描述或目标") + '" ' +
        'value="' + esc(query) + '"' + (atLimit ? " disabled" : "") + "/>" +
        "</div>" +
        menu +
        "</div>";
      bind();
    }

    function setValue(next) {
      const out = [];
      for (const raw of next || []) {
        const id = toNum(raw);
        if (id > 0 && !out.includes(id)) out.push(id);
      }
      value = out.slice(0, max);
      render();
      emit();
    }

    function add(id) {
      if (!id || value.includes(id) || value.length >= max) return;
      if (!byId.has(id)) return;
      value.push(id);
      query = "";
      open = false;
      render();
      emit();
    }

    function remove(id) {
      value = value.filter((x) => x !== id);
      render();
      emit();
    }

    function bind() {
      const input = root.querySelector(".llm-chain-input");
      if (input) {
        input.onfocus = () => {
          if (open || value.length >= max) return;
          open = true;
          render();
          const again = root.querySelector(".llm-chain-input");
          if (again) again.focus();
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
            ev.preventDefault();
            remove(value[value.length - 1]);
          } else if (ev.key === "Enter") {
            ev.preventDefault();
            const first = root.querySelector("[data-src-add]:not([disabled])");
            if (first) add(toNum(first.getAttribute("data-src-add")));
          } else if (ev.key === "Escape") {
            open = false;
            query = "";
            render();
          }
        };
      }
      root.querySelectorAll("[data-src-add]").forEach((el) => {
        el.onmousedown = (ev) => ev.preventDefault();
        el.onclick = (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          add(toNum(el.getAttribute("data-src-add")));
        };
      });
      root.querySelectorAll("[data-src-remove]").forEach((el) => {
        el.onclick = (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          remove(toNum(el.getAttribute("data-src-remove")));
        };
      });
    }

    // 点击组件外部关闭下拉（每个容器只绑一次，闭包通过 root.__srcClose 更新）
    if (!root.__srcDocBound) {
      root.__srcDocBound = true;
      document.addEventListener("mousedown", (ev) => {
        if (root.__srcClose && root.isConnected && !root.contains(ev.target)) root.__srcClose();
      });
    }
    root.__srcClose = () => {
      if (!open) return;
      open = false;
      query = "";
      render();
    };

    render();
    return {
      getValue: () => value.slice(),
      setValue,
    };
  }

  return { mount };
}
