import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { LOCALES, normalizeLang, lookup, uiKey, createTranslator, formatMessage } from "../public/i18n.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const localePath = (code) => path.join(root, "../crates/ruoyi-server/assets/locales", code + ".json");

test("all five locales have identical non-empty key sets", () => {
  const maps = LOCALES.map((code) => JSON.parse(fs.readFileSync(localePath(code), "utf8")));
  const keys = Object.keys(maps[0]).sort();
  assert.ok(keys.length > 200, `expected comprehensive dictionaries, got ${keys.length}`);
  for (const [i, map] of maps.entries()) {
    assert.deepEqual(Object.keys(map).sort(), keys, `${LOCALES[i]} key set differs`);
    for (const k of keys) assert.ok(typeof map[k] === "string" && map[k].trim(), `${LOCALES[i]}.${k} empty`);
  }
});

test("normalizeLang handles locale variants and unknown codes", () => {
  assert.equal(normalizeLang("en-US"), "en-US");
  assert.equal(normalizeLang("en"), "en-US");
  assert.equal(normalizeLang("zh_CN"), "zh-CN");
  assert.equal(normalizeLang("de-DE"), "zh-CN");
  assert.equal(normalizeLang(""), "zh-CN");
});

test("lookup, uiKey, translator and placeholders", () => {
  const messages = { "a.key": "Alpha", [uiKey("用户管理")]: "Users" };
  assert.equal(lookup(messages, "a.key", "fallback"), "Alpha");
  assert.equal(lookup(messages, "missing", "fallback"), "fallback");
  assert.equal(lookup(messages, "missing"), "missing");
  const tr = createTranslator(messages);
  assert.equal(tr.tr("用户管理"), "Users");
  assert.equal(tr.tr("未翻译"), "未翻译");
  assert.equal(formatMessage("共 {n} 项", { n: 3 }), "共 3 项");
});

test("admin and monitor management views use translation functions (no bare Chinese UI literals)", () => {
  for (const file of ["views-admin.js", "views-monitor.js"]) {
    const src = fs.readFileSync(path.join(root, "public", file), "utf8");
    let stripped = src.replace(/^\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
    stripped = stripped.replace(/\b(?:t|tf|esc)\((?:[^()]|\([^()]*\))*\)/g, "");
    const bare = stripped.match(/[\u4e00-\u9fff]+/g) || [];
    assert.equal(bare.length, 0, `${file} still has unwrapped Chinese: ${bare.slice(0, 8)}`);
  }
});

test("settings view exposes translated keys", () => {
  const src = fs.readFileSync(path.join(root, "public", "views-settings.js"), "utf8");
  const keys = [...src.matchAll(/\bt\("([^"]+)"/g)].map((m) => m[1]);
  assert.ok(keys.length >= 70, `expected >=70 translated settings keys, got ${keys.length}`);
  const zh = JSON.parse(fs.readFileSync(localePath("zh-CN"), "utf8"));
  for (const k of new Set(keys)) assert.ok(zh[k], `missing dictionary key ${k}`);
});

test("all static t() keys in app and view modules exist in the dictionary", () => {
  const zh = JSON.parse(fs.readFileSync(localePath("zh-CN"), "utf8"));
  const files = ["app.js", ...fs.readdirSync(path.join(root, "public")).filter((f) => f.startsWith("views-") && f.endsWith(".js"))];
  const missing = new Set();
  for (const file of files) {
    const src = fs.readFileSync(path.join(root, "public", file), "utf8");
    for (const m of src.matchAll(/\bt\("([^"]+)"/g)) {
      if (m[1].endsWith(".")) continue; // dynamic prefix, e.g. "nav." + key
      if (!zh[m[1]]) missing.add(`${file}:${m[1]}`);
    }
  }
  assert.deepEqual([...missing], [], `missing dictionary keys: ${[...missing].slice(0, 10)}`);
});
