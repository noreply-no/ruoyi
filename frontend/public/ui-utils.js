// @ts-check
// 前端纯工具函数（可被 app.js / 各视图模块复用，并有独立单元测试覆盖）。

/**
 * HTML 转义，防止 XSS。
 * @param {unknown} v
 * @returns {string}
 */
export function esc(v) {
  /** @type {Record<string, string>} */
  const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(v ?? "").replace(/[&<>"']/g, (c) => map[c] ?? c);
}

/**
 * 时间字符串格式化（截断为 YYYY-MM-DD HH:mm:ss）。
 * @param {unknown} s
 * @returns {string}
 */
export function fmtTime(s) {
  if (!s) return "-";
  return String(s).replace("T", " ").slice(0, 19);
}

/**
 * 字节数格式化（B / KB / MB / GB）。
 * @param {unknown} n
 * @returns {string}
 */
export function fmtSizeBytes(n) {
  const v = Number(n) || 0;
  if (v >= 1073741824) return (v / 1073741824).toFixed(2) + " GB";
  if (v >= 1048576) return (v / 1048576).toFixed(1) + " MB";
  if (v >= 1024) return (v / 1024).toFixed(1) + " KB";
  return v + " B";
}

/**
 * 轻量 Markdown 渲染（标题/粗体/行内代码/链接/换行），用于报告与漏洞详情预览。
 * @param {unknown} text
 * @returns {string}
 */
export function mdLite(text) {
  let s = esc(text);
  s = s.replace(/^### (.*)$/gm, "<h3>$1</h3>");
  s = s.replace(/^## (.*)$/gm, "<h2>$1</h2>");
  s = s.replace(/^# (.*)$/gm, "<h1>$1</h1>");
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  s = s.replace(/\n/g, "<br/>");
  return s;
}
