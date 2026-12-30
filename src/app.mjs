import http from "node:http";
import { clearErasedArchives } from "./modules/auth/erase.mjs";
import { createTrafficController } from "./core/traffic-controller.mjs";
import { openDatabase } from "./db/database.mjs";
import { authenticateRequest, createRouter, originAllowed } from "./http/router.mjs";
import { createEmailService } from "./modules/email/resend.mjs";
import { setHeartbeatOverlayProvider } from "./modules/identity/presence.mjs";
import { createRealtimeHub } from "./modules/realtime/hub.mjs";
import { createTextRuntime } from "./modules/square/runtime.mjs";
import { createR2Store } from "./modules/safety/r2-store.mjs";

export function createApp(config, options = {}) {
  const db = openDatabase(config.dataDir);
  const trafficController = options.trafficController || createTrafficController(config);
  setHeartbeatOverlayProvider(config, trafficController.getHeartbeatOverlay);

  const emailService = options.emailService || createEmailService(config, { transport: options.emailTransport || null });
  const r2Store = options.r2Store || createR2Store(config);

  const archiveStop = new AbortController();
  let erasing;
  function drainArchives() {
    erasing ??= clearErasedArchives(db, r2Store, archiveStop.signal)
      .catch(() => console.error("Archive cleanup deferred"))
      .finally(() => { erasing = null; });
  }
  let archiveTimer;
  let hub;
  hub = createRealtimeHub(db, {
    getTelemetry: () => trafficController.getTelemetrySnapshot(db, hub),
    limits: config.limits
  });

  const textRuntime = createTextRuntime(db, config, {
    transport: options.textTransport,
    publish: (seqs) => {
      trafficController.invalidateReadCache();
      hub.publishSeqs(seqs);
    }
  });

  const { handleHttp } = createRouter({
    textRuntime,
    drainArchives,
    db,
    config,
    hub,
    trafficController,
    emailService,
    r2Store,
    remoteJudge: options.remoteJudge || null,
    publicDir: options.publicDir
  });

  const server = http.createServer((req, res) => {
    void handleHttp(req, res);
  });
  // Protect against Slowloris attacks on public ports
  server.headersTimeout = 15_000;
  server.requestTimeout = 45_000;
  server.keepAliveTimeout = 30_000;

  server.on("upgrade", (req, socket, head) => {
    const hostHeader = req.headers.host || `${config.listenHost}:${config.listenPort}`;
    let url;
    try {
      url = new URL(req.url || "/", `http://${hostHeader}`);
    } catch {
      return rejectUpgrade(socket, 400);
    }

    const pathName = url.pathname;
    if (url.searchParams.has("token") || url.searchParams.has("session") || url.searchParams.has("ticket")) {
      return rejectUpgrade(socket, 400);
    }
    if (pathName !== "/api/ws" && pathName !== "/api/agent/ws") {
      return rejectUpgrade(socket, 404);
    }

    const stats = hub.getStats();
    if (stats.totalWs >= trafficController.maxWsConnections) {
      return rejectUpgrade(socket, 503);
    }

    const auth = authenticateRequest(db, req, pathName);
    if (!auth.actor) {
      if (auth.authError === "not_agent" || auth.authError === "agent_on_human") {
        return rejectUpgrade(socket, 403);
      }
      return rejectUpgrade(socket, 401);
    }

    if (pathName === "/api/ws") {
      if (auth.actor.kind !== "human") return rejectUpgrade(socket, 403);
      if (auth.cookieSession && !originAllowed(config, req.headers.origin, hostHeader)) {
        return rejectUpgrade(socket, 403);
      }
    }

    if (pathName === "/api/agent/ws" && auth.actor.kind !== "agent") {
      return rejectUpgrade(socket, 403);
    }

    const channel = pathName === "/api/agent/ws" ? "agent" : "human";
    hub.wss.handleUpgrade(req, socket, head, (ws) => {
      hub.wss.emit("connection", ws, { actor: auth.actor, channel });
    });
  });

  async function start() {
    textRuntime.start();
    drainArchives();
    archiveTimer = setInterval(drainArchives, 60_000);
    archiveTimer.unref();
    await new Promise((resolve) => {
      server.listen(config.listenPort, config.listenHost, resolve);
    });
    const addr = server.address();
    return {
      host: config.listenHost,
      port: typeof addr === "object" && addr ? addr.port : config.listenPort
    };
  }

  async function stop() {
    clearInterval(archiveTimer);
    archiveStop.abort();
    await erasing;
    await textRuntime.stop();
    trafficController.stop();
    hub.closeAll();
    await new Promise((resolve) => server.close(resolve));
    try {
      db.close();
    } catch {
      // ignore
    }
  }

  return { server, db, hub, trafficController, emailService, r2Store, start, stop };
}

function rejectUpgrade(socket, status) {
  const reason =
    status === 401 ? "Unauthorized" : status === 403 ? "Forbidden" : status === 503 ? "Service Unavailable" : "Bad Request";
  socket.write(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  socket.destroy();
}
