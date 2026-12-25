import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pub = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../public");

test("index.html provides skip link, live region and noscript fallback", () => {
  const html = fs.readFileSync(path.join(pub, "index.html"), "utf8");
  assert.match(html, /class="skip-link" href="#content"/);
  assert.match(html, /id="toast-root"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(html, /<noscript>/);
});

test("app.js adds dialog semantics, focus management and aria-current", () => {
  const app = fs.readFileSync(path.join(pub, "app.js"), "utf8");
  assert.match(app, /role="dialog" aria-modal="true" aria-labelledby="modal-title"/);
  assert.match(app, /Escape.*closeModal|ev\.key === "Escape"/);
  assert.match(app, /setAttribute\("aria-current", "page"\)/);
  assert.match(app, /aria-label="主导航"/);
  assert.match(app, /role="main" tabindex="-1"/);
});

test("CSS honours prefers-reduced-motion and provides focus-visible styles", () => {
  const css = fs.readFileSync(path.join(pub, "styles.css"), "utf8");
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(css, /animation-duration: 0\.01ms/);
  assert.match(css, /:focus-visible/);
});
