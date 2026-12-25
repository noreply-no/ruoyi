// Cloudflare Worker 入口：静态资源 + 同源 /api 反向代理到 Cloudflare Tunnel 后端。
//
// 架构：
//   浏览器 ──▶ Cloudflare Workers（本文件 + ./public 静态资源）
//                 └─ /api/* ──▶ fetch(BACKEND_ORIGIN + 去掉 /api 的路径)
//                                   └─▶ Cloudflare Tunnel ──▶ GitHub Actions 内的 ruoyi serve (127.0.0.1:8080)
//
// 同源代理的好处：前端不需要关心后端域名、无跨域预检、无需在浏览器暴露 Tunnel 地址；
// 后端仍开启了可配置 CORS（RUOYI_CORS_ORIGINS），也支持前端直连 Tunnel 域名。

const HOP_BY_HOP = [
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
];

/** @param {any} data @param {number} [status] */
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

/** @param {Request} request @param {any} env */
async function proxyToBackend(request, env) {
  const origin = (env.BACKEND_ORIGIN || "").trim().replace(/\/+$/, "");
  if (!origin) {
    return json(
      {
        code: 503,
        msg: "BACKEND_ORIGIN 未配置：请在 wrangler.toml 的 [vars] 或 Cloudflare Dashboard → Worker → Settings → Variables 中设置后端 Tunnel 域名",
      },
      503,
    );
  }
  const url = new URL(request.url);
  // /api/business/task/list?pageNum=1 -> {BACKEND_ORIGIN}/business/task/list?pageNum=1
  const targetPath = url.pathname.replace(/^\/api/, "") || "/";
  const target = new URL(targetPath + url.search, origin);

  const headers = new Headers(request.headers);
  const isWsUpgrade = (request.headers.get("upgrade") || "").toLowerCase() === "websocket";
  for (const h of HOP_BY_HOP) headers.delete(h);
  if (isWsUpgrade) {
    // WebSocket 升级：保留 Upgrade / Connection 头，由 Workers 与后端完成握手并透传双向帧
    headers.set("upgrade", "websocket");
    headers.set("connection", "Upgrade");
  }
  headers.set("X-Forwarded-Host", url.host);
  headers.set("X-Forwarded-Proto", url.protocol.replace(":", ""));
  // 可选：若配置了 WORKER_SHARED_SECRET，可配合后端网关校验来源（默认不启用）
  if (env.WORKER_SHARED_SECRET) headers.set("X-Ruoyi-Worker-Secret", env.WORKER_SHARED_SECRET);

  const init = /** @type {any} */ ({
    method: request.method,
    headers,
    redirect: "manual",
  });
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = request.body;
    // 流式请求体：Workers 运行时与 Node/undici 都要求（或接受）duplex: "half"
    init.duplex = "half";
  }

  try {
    const upstream = /** @type {any} */ (await fetch(new Request(target.toString(), init)));
    if (isWsUpgrade) {
      if (upstream.webSocket) {
        return new Response(null, /** @type {any} */ ({ status: 101, webSocket: upstream.webSocket }));
      }
      return upstream;
    }
    const outHeaders = new Headers(upstream.headers);
    // Workers 的 fetch 会自动解压响应体，需去掉原始编码/长度头
    outHeaders.delete("content-encoding");
    outHeaders.delete("content-length");
    return new Response(upstream.body, { status: upstream.status, headers: outHeaders });
  } catch (/** @type {any} */ err) {
    return json(
      {
        code: 502,
        msg: "后端不可达：请确认 GitHub Actions 的 backend-tunnel workflow 正在运行且 Cloudflare Tunnel 已连接",
        detail: String(err && err.message ? err.message : err),
      },
      502,
    );
  }
}

export default {
  /** @param {Request} request @param {any} env @param {any} ctx */
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/healthz") {
      return json({
        status: "ok",
        role: "cloudflare-worker-frontend",
        backendOrigin: env.BACKEND_ORIGIN || null,
        proxyPrefix: "/api",
        time: new Date().toISOString(),
      });
    }

    if (url.pathname.startsWith("/api/")) {
      return proxyToBackend(request, env);
    }

    // 其余路径交给 Workers Static Assets（public/ 目录）
    if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
      return env.ASSETS.fetch(request);
    }
    return json({ code: 404, msg: "静态资源未绑定（请检查 wrangler.toml 的 [assets] 配置）" }, 404);
  },
};
