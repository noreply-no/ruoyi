import { test } from "node:test";
import assert from "node:assert/strict";
import { esc, fmtTime, fmtSizeBytes, mdLite } from "../public/ui-utils.js";

test("esc escapes HTML and quotes", () => {
  assert.equal(esc('<img src="x" onerror=1&\'>'), "&lt;img src=&quot;x&quot; onerror=1&amp;&#39;&gt;");
  assert.equal(esc(null), "");
  assert.equal(esc(0), "0");
});

test("fmtTime and fmtSizeBytes", () => {
  assert.equal(fmtTime("2026-12-17T14:30:05.123Z"), "2026-12-17 14:30:05");
  assert.equal(fmtTime(""), "-");
  assert.equal(fmtSizeBytes(0), "0 B");
  assert.equal(fmtSizeBytes(2048), "2.0 KB");
  assert.equal(fmtSizeBytes(2 * 1024 * 1024), "2.0 MB");
  assert.equal(fmtSizeBytes(1073741824), "1.00 GB");
});

test("mdLite renders headings/bold/code and escapes HTML", () => {
  const html = mdLite("# 标题\n**加粗** 与 `code`\n<script>x</script>");
  assert.match(html, /<h1>标题<\/h1>/);
  assert.match(html, /<strong>加粗<\/strong>/);
  assert.match(html, /<code>code<\/code>/);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
});
