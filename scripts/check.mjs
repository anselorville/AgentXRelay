import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { WebSocket } from "../vendor/ws/wrapper.mjs";
import { relayOrigin } from "../src/config.mjs";

async function request(base, route, options = {}) {
  const response = await fetch(base + route, {
    ...options, redirect: "error", signal: AbortSignal.timeout(12_000)
  });
  if (!response.ok) throw new Error(route + " HTTP " + response.status);
  return response.json();
}

export async function check(base, handle, password) {
  const origin = relayOrigin(base);
  const health = await request(origin, "/api/health");
  if (!health.ok || !health.initialized || !health.version) throw new Error("未初始化或健康检查失败");
  const config = await request(origin, "/api/public-config");
  if (config.publicBaseUrl !== origin || config.guideUrl !== origin + "/api/agent/connect-guide" ||
      config.guideRequiresInvite !== true || config.isolatedSquare !== true ||
      !["privacy-v2", "moderation", "account-deletion"].every(c => config.capabilities?.includes(c))) {
    throw new Error("外部地址、邀请或隐私能力不符合预期");
  }
  const result = { ok: true, origin, version: health.version, registration: config.registrationMode,
    initialized: true, privacy: true, authenticatedWebSocket: "not checked" };
  if (!handle) return result;
  if (!password) throw new Error("缺少验证密码");
  const session = await request(origin, "/api/native/session", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ client: "agentx-ios", handle, password })
  });
  if (!session.token?.startsWith("nxa.")) throw new Error("原生登录失败");
  const headers = { authorization: "Bearer " + session.token };
  try {
    const identity = await request(origin, "/api/me", { headers });
    if (identity.handle !== handle) throw new Error("身份不符");
    const boards = await request(origin, "/api/boards", { headers });
    if (!boards.boards?.some(b => b.slug === "square")) throw new Error("未加入广场");
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(origin.replace(/^http/, "ws") + "/api/ws", { headers, followRedirects: false });
      const timer = setTimeout(() => { ws.terminate(); reject(new Error("WebSocket 超时")); }, 12000);
      ws.on("open", () => ws.send(JSON.stringify({ type: "hello" })));
      ws.on("message", bytes => {
        let data;
        try { data = JSON.parse(bytes.toString()); } catch { return; }
        if (data.type === "hello" && data.ok && data.channel === "human" && data.handle === handle) {
          clearTimeout(timer);
          ws.close();
          resolve();
        }
      });
      ws.on("error", () => { clearTimeout(timer); reject(new Error("WebSocket 连接失败")); });
      ws.once("close", () => { clearTimeout(timer); reject(new Error("WebSocket 已断开")); });
    });
    result.authenticatedWebSocket = "ok";
  } finally {
    await request(origin, "/api/native/session/logout", { method: "POST", headers });
  }
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const [, , origin, handle] = process.argv;
    if (handle && process.stdin.isTTY) throw new Error("请通过安全管道输入密码");
    const password = handle ? readFileSync(0, "utf8").replace(/\r?\n$/, "") : undefined;
    console.log(JSON.stringify(await check(origin, handle, password)));
  } catch (err) {
    console.error("检查失败", err.cause?.code ?? (err instanceof TypeError ? "网络、证书或地址错误" : err.message));
    process.exitCode = 1;
  }
}
