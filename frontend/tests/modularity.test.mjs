import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const pub = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../public");
const loc = (f) => fs.readFileSync(path.join(pub, f), "utf8").split("\n").length;

test("app.js is no longer a monolith (<50% of frontend JS lines)", () => {
  const files = fs.readdirSync(pub).filter((f) => f.endsWith(".js"));
  const total = files.reduce((n, f) => n + loc(f), 0);
  const ratio = loc("app.js") / total;
  assert.ok(ratio < 0.5, `app.js occupies ${(ratio * 100).toFixed(1)}% of frontend JS`);
});

test("each view module exports a registration function", () => {
  const modules = ["views-admin.js","views-settings.js","views-chat.js","views-monitor.js","views-infra.js","views-traffic.js","views-agents.js","views-intel.js","views-findings.js","artifact-viewer.js"];
  for (const f of modules) {
    assert.match(fs.readFileSync(path.join(pub, f), "utf8"), /export function register\w+\(ctx\)|export function registerAdminViews\(\{/, `${f} missing register export`);
  }
  const app = fs.readFileSync(path.join(pub, "app.js"), "utf8");
  for (const f of modules.filter((x) => x !== "artifact-viewer.js")) {
    assert.match(app, new RegExp(`from "\\./${f}"`), `app.js does not import ${f}`);
  }
});
