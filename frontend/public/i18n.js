// @ts-check
// 国际化核心：语言列表、语言代码归一化、字典查询与翻译器工厂（与后端 /i18n/messages 配套）。

export const LOCALES = ["zh-CN", "en-US", "ja-JP", "ko-KR", "ru-RU"];
export const DEFAULT_LANG = "zh-CN";

/**
 * 归一化语言代码：支持 "en" / "en-us" / 带区域后缀等写法，未知语言回退默认语言。
 * @param {unknown} raw
 * @returns {string}
 */
export function normalizeLang(raw) {
  const s = String(raw ?? "").trim();
  if (LOCALES.includes(s)) return s;
  const lower = s.toLowerCase();
  if (!lower) return DEFAULT_LANG;
  const prefix = lower.split(/[-_]/)[0];
  const hit = LOCALES.find((l) => l.toLowerCase().split("-")[0] === prefix);
  return hit || DEFAULT_LANG;
}

/**
 * 字典查询：优先 messages[key]，其次 fallback，最后返回 key 本身。
 * @param {Record<string, string> | null | undefined} messages
 * @param {string} key
 * @param {unknown} [fallback]
 * @returns {string}
 */
export function lookup(messages, key, fallback) {
  const m = messages || {};
  const hit = m[key];
  if (typeof hit === "string" && hit.length > 0) return hit;
  if (fallback !== undefined && fallback !== null) return String(fallback);
  return String(key);
}

/**
 * UI 文案（以中文原文为 msgid）对应的字典键。
 * @param {string} source
 * @returns {string}
 */
export function uiKey(source) {
  return "ui:" + source;
}

/**
 * 创建翻译器：t(key, fallback) 走语义键；tr(source) 走中文原文键（gettext 风格）。
 * @param {Record<string, string> | null | undefined} messages
 */
export function createTranslator(messages) {
  return {
    /**
     * @param {string} key
     * @param {unknown} [fallback]
     * @returns {string}
     */
    t(key, fallback) {
      return lookup(messages, key, fallback);
    },
    /**
     * @param {string} source
     * @returns {string}
     */
    tr(source) {
      return lookup(messages, uiKey(source), source);
    },
  };
}

/**
 * 简单占位符格式化：把 {name} 替换为 vars.name（缺失则保留原占位符）。
 * @param {string} template
 * @param {Record<string, unknown>} [vars]
 * @returns {string}
 */
export function formatMessage(template, vars) {
  if (!vars) return String(template);
  return String(template).replace(/\{(\w+)\}/g, (m, k) => (Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m));
}
