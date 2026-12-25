// 对话发送方式偏好（纯前端 localStorage，不入库；跨标签页 / 跨页面实时同步，对齐 chat-send-mode）。
// - enter：Enter 发送，Shift+Enter 换行（默认）
// - ctrl-enter：Ctrl/Cmd+Enter 发送，Enter 换行
// - 中文等输入法组合输入（isComposing / keyCode 229）期间绝不触发发送，避免回车选词误发。

export const CHAT_SEND_MODE_KEY = "ruoyi_chat_send_mode";
export const DEFAULT_CHAT_SEND_MODE = "enter";
export const CHAT_SEND_MODE_OPTIONS = [
  { value: "enter", label: "Enter 发送，Shift+Enter 换行" },
  { value: "ctrl-enter", label: "Ctrl+Enter 发送，Enter 换行" },
];

/** @type {Set<() => void>} */
const listeners = new Set();
/** @type {BroadcastChannel | null} */
let channel = null;
try {
  if (typeof BroadcastChannel !== "undefined") channel = new BroadcastChannel("ruoyi-chat-prefs");
  // Node 环境（单元测试）下避免 BroadcastChannel 持有事件循环；浏览器无 unref，忽略
  if (channel && typeof /** @type {any} */ (channel).unref === "function") /** @type {any} */ (channel).unref();
} catch (e) {}

function notify() {
  for (const fn of Array.from(listeners)) {
    try {
      fn();
    } catch (e) {}
  }
}

if (typeof window !== "undefined") {
  window.addEventListener("storage", (/** @type {StorageEvent} */ ev) => {
    if (ev.key === CHAT_SEND_MODE_KEY) notify();
  });
}
if (channel) {
  channel.onmessage = (/** @type {MessageEvent} */ ev) => {
    if (ev && ev.data && ev.data.type === "chat-send-mode") notify();
  };
}

/** @param {unknown} raw */
export function parseChatSendMode(raw) {
  const v = String(raw ?? "").trim().toLowerCase();
  return v === "ctrl-enter" ? "ctrl-enter" : "enter";
}

export function getChatSendMode() {
  try {
    return parseChatSendMode(localStorage.getItem(CHAT_SEND_MODE_KEY));
  } catch (e) {
    return DEFAULT_CHAT_SEND_MODE;
  }
}

/** @param {unknown} mode */
export function setChatSendMode(mode) {
  const m = parseChatSendMode(mode);
  try {
    localStorage.setItem(CHAT_SEND_MODE_KEY, m);
  } catch (e) {}
  if (channel) {
    try {
      channel.postMessage({ type: "chat-send-mode", mode: m });
    } catch (e) {}
  }
  notify();
}

/** @param {() => void} fn */
export function subscribeChatSendMode(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

// 判断按键是否应触发发送：输入法组合输入状态直接放行。
/** @param {KeyboardEvent & { keyCode?: number, isComposing?: boolean }} ev
 * @param {unknown} mode */
export function shouldSubmitOnKey(ev, mode) {
  if (ev.key !== "Enter") return false;
  if (ev.isComposing || ev.keyCode === 229) return false;
  if (mode === "ctrl-enter") return !!(ev.ctrlKey || ev.metaKey);
  return !ev.shiftKey;
}

/** @param {unknown} mode */
export function chatSendModeHint(mode) {
  return mode === "ctrl-enter" ? "Ctrl+Enter 发送，Enter 换行" : "Enter 发送，Shift+Enter 换行";
}
