#!/usr/bin/env node
// 本地开发服务器：行为与 Cloudflare Worker 一致（静态资源 + /api 同源代理），无需 wrangler 即可预览前端。
// 用法：BACKEND_ORIGIN=http://127.0.0.1:8080 node dev-server.mjs [port]

import http from "node:http";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, "public");
const PORT = Number(process.env.PORT || process.argv[2] || 8787);
const BACKEND_ORIGIN = (process.env.BACKEND_ORIGIN || "http://127.0.0.1:8080").replace(/\/+$/, "");
// 前端 API 基址（可选）：留空时前端走同源 /api（由本服务器反代到 BACKEND_ORIGIN）；
// 设置为独立 API 域名（如 https://api.monoi.us.ci）时通过 /runtime-config.js 注入前端直连。
const API_BASE = String(process.env.API_BASE || process.env.RUOYI_API_BASE || "").trim();
// 静态资源缓存：JS/CSS/图片等允许 Cloudflare 边缘与浏览器缓存 10 分钟；
// HTML 入口不缓存，保证重新部署后能立即拿到最新资源列表。
const STATIC_CACHE = "public, max-age=600";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(body);
}

async function proxy(req, res) {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const targetPath = url.pathname.replace(/^\/api/, "") || "/";
  const target = BACKEND_ORIGIN + targetPath + url.search;
  try {
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (["host", "connection", "content-length", "transfer-encoding"].includes(k.toLowerCase())) continue;
      headers[k] = v;
    }
    headers["x-forwarded-host"] = url.host;
    headers["x-forwarded-proto"] = "http";
    const init = { method: req.method, headers, redirect: "manual" };
    if (req.method !== "GET" && req.method !== "HEAD") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      init.body = Buffer.concat(chunks);
    }
    const upstream = await fetch(target, init);
    const outHeaders = {};
    upstream.headers.forEach((v, k) => {
      if (["content-encoding", "content-length", "transfer-encoding", "connection"].includes(k.toLowerCase())) return;
      outHeaders[k] = v;
    });
    res.writeHead(upstream.status, outHeaders);
    // 流式转发（SSE / 长连接 / 大文件下载）：逐块写出，避免整体缓冲导致日志流与活动流永远收不到数据
    const isStream = String(outHeaders["content-type"] || "").includes("text/event-stream") || !upstream.body;
    if (!upstream.body) return res.end();
    const reader = upstream.body.getReader();
    res.flushHeaders?.();
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length) {
          if (!res.write(Buffer.from(value))) {
            await new Promise((resolve) => res.once("drain", resolve));
          }
          if (isStream) res.flushHeaders?.();
        }
      }
    } catch (e) {
      // 客户端提前断开或上游中断：结束响应即可
    }
    res.end();
  } catch (err) {
    sendJson(res, 502, { code: 502, msg: "后端不可达（本地 dev-server）：" + String(err), backend: BACKEND_ORIGIN });
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  if (url.pathname === "/healthz") {
    return sendJson(res, 200, { status: "ok", role: "dev-server", backendOrigin: BACKEND_ORIGIN });
  }
  if (url.pathname === "/runtime-config.js") {
    res.writeHead(200, { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-store" });
    return res.end("window.RUOYI_API_BASE = " + JSON.stringify(API_BASE) + ";\n");
  }
  if (url.pathname.startsWith("/api/")) {
    return proxy(req, res);
  }
  let rel = decodeURIComponent(url.pathname);
  if (rel === "/") rel = "/index.html";
  const filePath = path.join(PUBLIC_DIR, path.normalize(rel));
  if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    const index = path.join(PUBLIC_DIR, "index.html");
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    return res.end(fs.readFileSync(index));
  }
  const ext = path.extname(filePath).toLowerCase();
  const cacheControl = ext === ".html" ? "no-store" : STATIC_CACHE;
  res.writeHead(200, { "content-type": MIME[ext] || "application/octet-stream", "cache-control": cacheControl });
  res.end(fs.readFileSync(filePath));
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`ruoyi-console dev server: http://127.0.0.1:${PORT}  (backend: ${BACKEND_ORIGIN})`);
});

// WebSocket 升级代理（任务终端 /business/task/{id}/terminal/ws 等）：
// fetch 无法转发 Upgrade 握手，这里用裸 TCP 把请求头原样透传给后端并双向 pipe。
server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  if (!url.pathname.startsWith("/api/")) {
    socket.destroy();
    return;
  }
  const targetPath = url.pathname.replace(/^\/api/, "") || "/";
  let backend;
  try {
    backend = new URL(BACKEND_ORIGIN);
  } catch {
    socket.destroy();
    return;
  }
  const port = Number(backend.port) || (backend.protocol === "https:" ? 443 : 80);
  const upstream = net.connect(port, backend.hostname, () => {
    let reqHead = `${req.method} ${targetPath}${url.search} HTTP/1.1\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const k = req.rawHeaders[i];
      const v = req.rawHeaders[i + 1];
      if (k.toLowerCase() === "host") continue;
      reqHead += `${k}: ${v}\r\n`;
    }
    reqHead += `Host: ${backend.host}\r\n\r\n`;
    upstream.write(reqHead);
    if (head && head.length) upstream.write(head);
    upstream.pipe(socket);
    socket.pipe(upstream);
  });
  upstream.on("error", () => socket.destroy());
  socket.on("error", () => upstream.destroy());
});
