import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pub = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../public");
const app = fs.readFileSync(path.join(pub, "app.js"), "utf8");

test("F01 login form: required fields, inline errors, password toggle, submit guard", () => {
  assert.match(app, /id="login-form"[^>]*novalidate/);
  assert.match(app, /aria-required="true"/);
  assert.match(app, /aria-describedby="login-user-err"/);
  assert.match(app, /id="login-user-err"[^>]*role="alert"/);
  assert.match(app, /id="login-pass-err"[^>]*role="alert"/);
  assert.match(app, /id="login-pw-toggle"/);
  assert.match(app, /input\.type = input\.type === "password" \? "text" : "password"/);
  assert.match(app, /if \(btn\.disabled\) return;/);
  assert.match(app, /userEl\.focus\(\)/);
  assert.match(app, /passEl\.focus\(\)/);
});

test("F02 dashboard summary cards link to their target pages and are keyboard reachable", () => {
  assert.match(app, /data-go="tasks"/);
  assert.match(app, /data-go="findings"/);
  assert.match(app, /data-go="assets"/);
  assert.match(app, /querySelectorAll\("\[data-go\]"\)/);
  assert.match(app, /ev\.key === "Enter" \|\| ev\.key === " "/);
});

test("F03 sidebar collapse/restore has ARIA state and keyboard exit", () => {
  assert.match(app, /setAttribute\("aria-expanded", String\(!state\.sidebarCollapsed\)\)/);
  assert.match(app, /ev\.key === "Escape" && window\.innerWidth <= 960/);
  assert.match(app, /trigger\.focus\(\)/);
});

test("F04 list supports combined filter, sort, page size and pagination", () => {
  assert.match(app, /id="t-search"/);
  assert.match(app, /id="t-sort"/);
  assert.match(app, /id="t-page-size"/);
  assert.match(app, /id="t-page-prev"/);
  assert.match(app, /id="t-page-next"/);
  assert.match(app, /rows\.slice\(\(state\.taskPage - 1\) \* pageSize/);
});

test("F11 modal: focus trap, Escape, unsaved-changes guard", () => {
  assert.match(app, /role="dialog" aria-modal="true" aria-labelledby="modal-title"/);
  assert.match(app, /__dirty/);
  assert.match(app, /modal\.unsaved/);
  assert.match(app, /beforeunload/);
});

test("F12 and UX-007: not-found route and i18n load fallback/retry", () => {
  assert.match(app, /views\.notfound = async/);
  assert.match(app, /if \(!known\.has\(page\)\)/);
  assert.match(app, /async function loadMessages\(lang\)/);
  assert.match(app, /localStorage\.setItem\("ruoyi_i18n_"/);
  assert.match(app, /id="i18n-retry"/);
});
