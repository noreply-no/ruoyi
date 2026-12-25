// Worker 冒烟测试：在 Node 中直接加载 src/worker.js（Cloudflare Workers 模块语法），
// 用 mock env 验证 /healthz、静态资源回退、/api 反向代理（登录 → getInfo → 任务运行 → 报告导出）。
// 用法：BACKEND_ORIGIN=http://127.0.0.1:18082 node smoke.mjs

import worker from "./src/worker.js";

const BACKEND = (process.env.BACKEND_ORIGIN || "http://127.0.0.1:18082").replace(/\/+$/, "");

const env = {
  BACKEND_ORIGIN: BACKEND,
  ASSETS: {
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname === "/" || url.pathname === "/index.html") {
        return new Response("<!doctype html><title>ruoyi-console</title><div id=app></div>", {
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      }
      return new Response("asset:" + url.pathname, { headers: { "content-type": "text/plain" } });
    },
  },
};

async function call(method, path, { token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const req = new Request("https://ruoyi-console.example.workers.dev" + path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return worker.fetch(req, env, {});
}

function assert(cond, msg) {
  if (!cond) throw new Error("ASSERT FAILED: " + msg);
}

// 1) Worker 自身健康检查
let r = await call("GET", "/healthz");
assert(r.status === 200, "healthz status");
let j = await r.json();
assert(j.role === "cloudflare-worker-frontend" && j.backendOrigin === BACKEND, "healthz body");

// 2) 静态资源回退到 ASSETS
r = await call("GET", "/");
assert(r.status === 200, "index status");
assert((await r.text()).includes("ruoyi-console"), "index html from ASSETS");
r = await call("GET", "/app.js");
assert((await r.text()) === "asset:/app.js", "static asset passthrough");

// 3) /api 代理：健康检查
r = await call("GET", "/api/health");
j = await r.json();
assert(j.status === "UP", "proxied /api/health: " + JSON.stringify(j));

// 4) /api 代理：登录（测试后端已 --no-captcha）
r = await call("POST", "/api/login", { body: { username: "admin", password: "admin123" } });
j = await r.json();
assert(j.code === 200 && j.token, "proxied login: " + JSON.stringify(j));
const token = j.token;

// 5) /api 代理：getInfo（Authorization 透传）
r = await call("GET", "/api/getInfo", { token });
j = await r.json();
assert(j.code === 200 && j.user.userName === "admin" && j.permissions.includes("*:*:*"), "proxied getInfo");

// 6) /api 代理：任务列表 + 运行任务 + 中文漏洞详情 + 报告导出（二进制/文本透传）
r = await call("GET", "/api/business/task/list", { token });
j = await r.json();
assert(j.code === 200 && j.total >= 1, "proxied task list");

r = await call("POST", "/api/business/task/1/run", { token, body: { tier: "BT-L2" } });
j = await r.json();
assert(j.code === 200 && j.data.harness.fastSubstitutions === 3 && j.data.harness.savedTokens === 3480, "proxied task run: " + JSON.stringify(j.msg));
assert(j.data.babeltele.agentMessages === 2 && j.data.babeltele.reportMessages === 1, "babeltele counts");

r = await call("GET", "/api/business/finding/1/detail", { token });
j = await r.json();
assert(j.code === 200 && j.data.language === "zh-CN" && j.data.markdown.includes("漏洞详情"), "proxied finding detail (Chinese)");

r = await call("GET", "/api/business/report/export/1", { token });
assert(r.status === 200, "report export status");
assert((r.headers.get("content-type") || "").includes("text/markdown"), "report export content-type");
const md = await r.text();
assert(md.includes("修复路线图") && md.includes("用户查询接口水平越权"), "report export content through Worker proxy");

// 6b) P0/P1/P2 新接口经 Worker 代理：就绪探针 / Prometheus 指标 / 认证提供方 / 审计 / 知识检索 / 对象存储状态
r = await call("GET", "/api/readyz");
j = await r.json();
assert(j.code === 200 && j.data.db === true && j.data.status === "ready", "proxied readyz: " + JSON.stringify(j));

r = await call("GET", "/api/metrics");
let mtxt = await r.text();
assert(r.status === 200 && mtxt.includes("ruoyi_up 1") && mtxt.includes("ruoyi_db_ok 1"), "proxied metrics");

r = await call("GET", "/api/auth/providers");
j = await r.json();
assert(j.code === 200 && j.data.local === true && j.data.ldap && j.data.oidc, "proxied auth providers");

r = await call("GET", "/api/monitor/audit/list?limit=10", { token });
j = await r.json();
assert(j.code === 200 && Array.isArray(j.data), "proxied audit list");

r = await call("GET", "/api/business/knowledge/search?q=" + encodeURIComponent("越权"), { token });
j = await r.json();
assert(j.code === 200 && typeof j.data.hits === "number", "proxied knowledge search: " + JSON.stringify(j));

r = await call("GET", "/api/business/storage/status", { token });
j = await r.json();
assert(j.code === 200 && (j.data.mode === "local" || j.data.mode === "s3"), "proxied storage status");

r = await call("GET", "/api/business/task/1/artifacts", { token });
j = await r.json();
assert(j.code === 200 && j.data.quota && typeof j.data.quota.maxCount === "number" && typeof j.data.quota.maxBytes === "number", "proxied artifacts list/quota: " + JSON.stringify(j));

r = await call("GET", "/api/business/settings/full", { token });
j = await r.json();
assert(j.code === 200 && (j.data.items || []).some((x) => x.key === "biz.artifact.max_count") && (j.data.items || []).some((x) => x.key === "biz.docpreview.max_pages"), "settings full exposes artifact quota keys");

// 7) 后端不可达场景：应返回 502 JSON 而不是抛异常
const badEnv = { ...env, BACKEND_ORIGIN: "http://127.0.0.1:1" };
r = await worker.fetch(new Request("https://worker.test/api/health"), badEnv, {});
j = await r.json();
assert(r.status === 502 && j.code === 502, "unreachable backend -> 502 JSON");

// 8) 未配置 BACKEND_ORIGIN：返回 503 JSON
r = await worker.fetch(new Request("https://worker.test/api/health"), { ...env, BACKEND_ORIGIN: "" }, {});
j = await r.json();
assert(r.status === 503 && j.code === 503, "missing BACKEND_ORIGIN -> 503 JSON");

console.log("WORKER SMOKE OK: static assets + /api proxy (login/getInfo/task run/finding detail/report export/readyz/metrics/auth providers/audit/knowledge search/storage) + 502/503 fallback");
