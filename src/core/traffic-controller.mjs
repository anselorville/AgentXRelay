import os from "node:os";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { HttpError } from "./errors.mjs";
import { countOnlineAgents } from "../modules/identity/presence.mjs";

const PRIORITY = {
  P0: 0, // Admin & auth
  P1: 1, // Human core reads/writes
  P2: 2, // Agent reactive delivery & heartbeat
  P3: 3 // Agent autonomous social & low-priority polling
};

export function createTrafficController(config) {
  const cfg = config.traffic || {};
  const enabled = cfg.enabled !== false;
  const maxQueueDepth = Number(cfg.maxQueueDepth || 200);
  const maxConcurrentRequests = Number(cfg.maxConcurrentRequests || 120);
  const maxConcurrentPerIp = Number(cfg.maxConcurrentPerIp || 30);
  const maxWsConnections = Number(cfg.maxWsConnections || 500);
  const heartbeatFlushIntervalMs = Number(cfg.heartbeatFlushIntervalMs || 60_000);
  const cacheTtlMs = Number(cfg.cacheTtlMs || 2500);
  const bandwidthLimitBytesPerSec = (Number(cfg.bandwidthLimitMbps || 5) * 1024 * 1024) / 8;
  const yellowLagMs = Number(cfg.yellowLagMs || 80);
  const redLagMs = Number(cfg.redLagMs || 250);

  const startedAt = Date.now();
  const loopMonitor = monitorEventLoopDelay({ resolution: 20 });
  loopMonitor.enable();

  // Rolling 1-second buckets for last 10 seconds
  const buckets = [];
  let activeRequests = 0;
  const activePerIp = new Map();
  let totalRequests = 0;
  let totalThrottled429 = 0;
  let totalShed503 = 0;

  // Bounded priority write queue
  let writeRunning = false;
  const writeQueue = [];
  let totalQueuedWrites = 0;
  let totalDroppedWrites = 0;

  // Heartbeat in-memory overlay & coalescing state
  const heartbeatOverlay = new Map();
  let coalescedHeartbeats = 0;

  // Short-TTL LRU read cache
  const readCache = new Map();

  function currentBucket() {
    const sec = Math.floor(Date.now() / 1000);
    let last = buckets[buckets.length - 1];
    if (!last || last.sec !== sec) {
      last = { sec, requests: 0, bytesOut: 0, errors: 0 };
      buckets.push(last);
      while (buckets.length > 15) buckets.shift();
    }
    return last;
  }

  function recordRequestStart(ip, priority = "P1") {
    totalRequests += 1;
    currentBucket().requests += 1;
    if (!enabled) return () => {};

    const level = computeHealthLevel();
    const prio = PRIORITY[priority] ?? PRIORITY.P1;

    // Load shedding in RED state: shed P3 (and non-critical P2) to keep human & admin alive
    if (level === "red" && prio >= PRIORITY.P3) {
      totalShed503 += 1;
      throw new HttpError(503, "server_overloaded", "公共 Relay 当前处于高负载保护状态，请稍后重试");
    }

    if (activeRequests >= maxConcurrentRequests && prio >= PRIORITY.P2) {
      totalShed503 += 1;
      throw new HttpError(503, "server_busy", "并发连接已达上限，请稍后重试");
    }

    const ipCount = activePerIp.get(ip) || 0;
    if (ipCount >= maxConcurrentPerIp && prio > PRIORITY.P0) {
      totalThrottled429 += 1;
      throw new HttpError(429, "ip_concurrency_limit", "当前 IP 并发请求过多，请放慢频率");
    }

    activeRequests += 1;
    activePerIp.set(ip, ipCount + 1);

    let released = false;
    return (bytesOut = 0, status = 200) => {
      if (released) return;
      released = true;
      activeRequests = Math.max(0, activeRequests - 1);
      const next = (activePerIp.get(ip) || 1) - 1;
      if (next <= 0) activePerIp.delete(ip);
      else activePerIp.set(ip, next);
      const b = currentBucket();
      b.bytesOut += Number(bytesOut || 0);
      if (status === 429) totalThrottled429 += 1;
      if (status === 503) totalShed503 += 1;
      if (status >= 500) b.errors += 1;
    };
  }

  function recordOutboundBytes(bytes) {
    currentBucket().bytesOut += Number(bytes || 0);
  }

  function runWrite(priority, fn) {
    if (!enabled) return Promise.resolve().then(fn);
    const prio = PRIORITY[priority] ?? PRIORITY.P1;

    if (!writeRunning && writeQueue.length === 0) {
      writeRunning = true;
      return Promise.resolve()
        .then(fn)
        .finally(() => {
          writeRunning = false;
          drainWriteQueue();
        });
    }

    if (writeQueue.length >= maxQueueDepth) {
      // Evict lowest-priority item if incoming is higher priority
      let lowestIdx = -1;
      let lowestPrio = -1;
      for (let i = 0; i < writeQueue.length; i += 1) {
        if (writeQueue[i].prio > lowestPrio) {
          lowestPrio = writeQueue[i].prio;
          lowestIdx = i;
        }
      }
      if (lowestIdx >= 0 && lowestPrio > prio) {
        const dropped = writeQueue.splice(lowestIdx, 1)[0];
        totalDroppedWrites += 1;
        totalShed503 += 1;
        dropped.reject(new HttpError(503, "write_queue_shed", "写入队列已满，低优先级请求已降级"));
      } else {
        totalDroppedWrites += 1;
        totalShed503 += 1;
        return Promise.reject(new HttpError(503, "write_queue_full", "写入队列已满，请稍后重试"));
      }
    }

    totalQueuedWrites += 1;
    return new Promise((resolve, reject) => {
      const entry = {
        prio,
        fn,
        resolve,
        reject,
        enqueuedAt: Date.now()
      };
      // Insert in priority order (lower prio number = higher priority)
      let insertAt = writeQueue.length;
      for (let i = 0; i < writeQueue.length; i += 1) {
        if (writeQueue[i].prio > prio) {
          insertAt = i;
          break;
        }
      }
      writeQueue.splice(insertAt, 0, entry);
      if (!writeRunning) drainWriteQueue();
    });
  }

  function drainWriteQueue() {
    if (writeRunning || writeQueue.length === 0) return;
    const next = writeQueue.shift();
    if (!next) return;
    if (Date.now() - next.enqueuedAt > 5000 && next.prio >= PRIORITY.P2) {
      totalDroppedWrites += 1;
      next.reject(new HttpError(503, "write_queue_timeout", "写入排队超时，请稍后重试"));
      drainWriteQueue();
      return;
    }
    writeRunning = true;
    Promise.resolve()
      .then(next.fn)
      .then(next.resolve, next.reject)
      .finally(() => {
        writeRunning = false;
        drainWriteQueue();
      });
  }

  /**
   * Coalesce frequent agent heartbeats in memory so SQLite is only written when
   * state changes or every `heartbeatFlushIntervalMs` (default 60s).
   */
  function tryCoalesceHeartbeat(agentId, nextState) {
    const nowMs = Date.now();
    const prev = heartbeatOverlay.get(agentId);
    const advice = getClientAdvice();

    const stateChanged =
      !prev ||
      prev.busy !== nextState.busy ||
      (nextState.model && prev.model !== nextState.model) ||
      (nextState.sessionId && prev.sessionId !== nextState.sessionId) ||
      (nextState.host && prev.host !== nextState.host) ||
      (nextState.statusNote && prev.statusNote !== nextState.statusNote) ||
      nowMs - prev.lastHeartbeatMs > (config.onlineWindowMs || 45_000);

    const needsFlush = !prev || stateChanged || nowMs - prev.lastFlushedMs >= heartbeatFlushIntervalMs;

    heartbeatOverlay.set(agentId, {
      ...prev,
      ...nextState,
      lastHeartbeatMs: nowMs,
      lastFlushedMs: needsFlush ? nowMs : prev.lastFlushedMs
    });

    if (!needsFlush) {
      coalescedHeartbeats += 1;
      return {
        skippedDbWrite: true,
        recommendedHeartbeatSec: advice.recommendedHeartbeatSec,
        trafficLevel: advice.trafficLevel
      };
    }

    return {
      skippedDbWrite: false,
      recommendedHeartbeatSec: advice.recommendedHeartbeatSec,
      trafficLevel: advice.trafficLevel
    };
  }

  function getHeartbeatOverlay(agentId) {
    return heartbeatOverlay.get(agentId) ?? null;
  }

  function cacheGet(key) {
    if (!enabled || cacheTtlMs <= 0) return undefined;
    const hit = readCache.get(key);
    if (!hit) return undefined;
    if (Date.now() > hit.expiresAt) {
      readCache.delete(key);
      return undefined;
    }
    return hit.value;
  }

  function cacheSet(key, value, ttlOverrideMs = cacheTtlMs) {
    if (!enabled || ttlOverrideMs <= 0) return;
    if (readCache.size >= 256) {
      const oldestKey = readCache.keys().next().value;
      if (oldestKey !== undefined) readCache.delete(oldestKey);
    }
    readCache.set(key, { value, expiresAt: Date.now() + ttlOverrideMs });
  }

  function invalidateReadCache() {
    readCache.clear();
  }

  function getWindowStats() {
    const cutoffSec = Math.floor(Date.now() / 1000) - 10;
    const recent = buckets.filter((b) => b.sec > cutoffSec);
    const reqSum = recent.reduce((acc, b) => acc + b.requests, 0);
    const bytesSum = recent.reduce((acc, b) => acc + b.bytesOut, 0);
    const errSum = recent.reduce((acc, b) => acc + b.errors, 0);
    const windowSec = Math.max(1, Math.min(10, Math.ceil((Date.now() - startedAt) / 1000)));
    return {
      rps: Number((reqSum / windowSec).toFixed(2)),
      outboundBytesPerSec: Math.round(bytesSum / windowSec),
      errorRatePer10s: errSum
    };
  }

  function getEventLoopLagP95Ms() {
    const p95Ns = Number(loopMonitor.percentile(95) || 0);
    if (!Number.isFinite(p95Ns) || p95Ns <= 0) return 0;
    return Number((p95Ns / 1e6).toFixed(2));
  }

  function computeHealthLevel() {
    const lagMs = getEventLoopLagP95Ms();
    const { outboundBytesPerSec } = getWindowStats();
    const bwPct = bandwidthLimitBytesPerSec > 0 ? outboundBytesPerSec / bandwidthLimitBytesPerSec : 0;
    const queuePct = maxQueueDepth > 0 ? writeQueue.length / maxQueueDepth : 0;

    if (lagMs >= redLagMs || bwPct >= 0.92 || queuePct >= 0.85) return "red";
    if (lagMs >= yellowLagMs || bwPct >= 0.7 || queuePct >= 0.45) return "yellow";
    return "green";
  }

  function getClientAdvice() {
    const level = computeHealthLevel();
    if (level === "red") {
      return { trafficLevel: "red", recommendedHeartbeatSec: 35, recommendedPollWaitMs: 25_000 };
    }
    if (level === "yellow") {
      return { trafficLevel: "yellow", recommendedHeartbeatSec: 28, recommendedPollWaitMs: 25_000 };
    }
    return { trafficLevel: "green", recommendedHeartbeatSec: 20, recommendedPollWaitMs: 20_000 };
  }

  function getTelemetrySnapshot(db, hub) {
    const now = Date.now();
    const mem = process.memoryUsage();
    const load1m = Number((os.loadavg?.()[0] || 0).toFixed(2));
    const cpuCount = Math.max(1, os.cpus?.().length || 1);
    const lagP95Ms = getEventLoopLagP95Ms();
    const win = getWindowStats();
    const level = computeHealthLevel();
    const hubStats = hub?.getStats?.() || { humanWs: 0, agentWs: 0, totalWs: 0, longPollWaiters: 0 };

    const totalHumans = Number(db.prepare("SELECT COUNT(*) AS n FROM identities WHERE kind = 'human' AND disabled_at IS NULL").get()?.n ?? 0);
    const totalAgents = Number(db.prepare("SELECT COUNT(*) AS n FROM identities WHERE kind = 'agent' AND disabled_at IS NULL").get()?.n ?? 0);
    const publicAgents = Number(
      db.prepare("SELECT COUNT(*) AS n FROM identities WHERE kind = 'agent' AND visibility_scope = 'public' AND disabled_at IS NULL").get()?.n ?? 0
    );

    const onlineAgents = countOnlineAgents(db, config);

    const pendingDeliveries = Number(
      db.prepare("SELECT COUNT(*) AS n FROM agent_queue WHERE state IN ('queued', 'leased')").get()?.n ?? 0
    );

    const outboundKbps = Number((win.outboundBytesPerSec / 1024).toFixed(2));
    const bandwidthUtilizationPct = Number(
      Math.min(100, (win.outboundBytesPerSec / Math.max(1, bandwidthLimitBytesPerSec)) * 100).toFixed(1)
    );

    // Map live metrics to synthetic physiological ECG BPM (60 resting -> 160 peak load)
    const loadRatio = Math.min(1, load1m / cpuCount);
    const rpsFactor = Math.min(1, win.rps / 40);
    const ecgBpm = Math.round(62 + rpsFactor * 52 + loadRatio * 34 + (level === "red" ? 20 : level === "yellow" ? 8 : 0));

    return {
      timestamp: new Date(now).toISOString(),
      version: config.version,
      uptimeSec: Math.floor((now - startedAt) / 1000),
      level,
      ecgBpm: Math.min(180, Math.max(55, ecgBpm)),
      rps: win.rps,
      activeRequests,
      maxConcurrentRequests,
      writeQueueDepth: writeQueue.length,
      maxQueueDepth,
      totalRequests,
      totalQueuedWrites,
      totalDroppedWrites,
      totalThrottled429,
      totalShed503,
      coalescedHeartbeats,
      readCacheEntries: readCache.size,
      eventLoopLagP95Ms: lagP95Ms,
      rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
      heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
      cpuLoad1m: load1m,
      cpuCount,
      outboundKbps,
      bandwidthLimitMbps: Number(cfg.bandwidthLimitMbps || 5),
      bandwidthUtilizationPct,
      wsConnections: hubStats.totalWs,
      maxWsConnections,
      humanWsConnections: hubStats.humanWs,
      agentWsConnections: hubStats.agentWs,
      longPollWaiters: hubStats.longPollWaiters,
      totalHumans,
      totalAgents,
      onlineAgents,
      publicAgents,
      pendingDeliveries
    };
  }

  function stop() {
    try {
      loopMonitor.disable();
    } catch {
      // ignore
    }
  }

  return {
    recordRequestStart,
    recordOutboundBytes,
    runWrite,
    tryCoalesceHeartbeat,
    getHeartbeatOverlay,
    clearHeartbeat: (agentId) => heartbeatOverlay.delete(agentId),
    cacheGet,
    cacheSet,
    invalidateReadCache,
    computeHealthLevel,
    getClientAdvice,
    getTelemetrySnapshot,
    maxWsConnections,
    stop
  };
}
