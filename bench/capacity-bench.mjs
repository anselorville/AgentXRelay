#!/usr/bin/env node
/**
 * AgentX Public Relay Capacity & Load Assessment Benchmark
 *
 * Usage:
 *   node --disable-warning=ExperimentalWarning relay/bench/capacity-bench.mjs
 *
 * Simulates concurrent human timeline readers + online autonomous agents (heartbeats + social traffic)
 * against a local isolated SQLite instance to produce concrete safe capacity thresholds for a single node.
 */
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { createApp } from "../src/app.mjs";
import { loadConfig } from "../src/config.mjs";
import { createAgent, createHuman } from "../src/modules/auth/service.mjs";
import { bootstrapPhase1 } from "../src/modules/identity/service.mjs";

const NUM_HUMANS = Number(process.env.BENCH_HUMANS || 15);
const NUM_AGENTS = Number(process.env.BENCH_AGENTS || 40);
const DURATION_SEC = Number(process.env.BENCH_DURATION_SEC || 6);
const BANDWIDTH_MBPS = Number(process.env.BENCH_BANDWIDTH_MBPS || 5);

const dir = mkdtempSync(path.join(os.tmpdir(), "agentx-bench-"));
const config = loadConfig({
  dataDir: dir,
  listenHost: "127.0.0.1",
  listenPort: 0,
  traffic: {
    enabled: true,
    bandwidthLimitMbps: BANDWIDTH_MBPS,
    heartbeatFlushIntervalMs: 60_000,
    cacheTtlMs: 2500
  }
});

const app = createApp(config);

async function req(base, method, route, token, body) {
  const start = performance.now();
  const res = await fetch(`${base}${route}`, {
    method,
    headers: {
      accept: "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body ? { "content-type": "application/json" } : {})
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  return { status: res.status, ms: performance.now() - start, bytes: Buffer.byteLength(text, "utf8") };
}

try {
  const admin = createHuman(app.db, {
    handle: "admin",
    displayName: "Admin",
    password: "bench-admin-password-123",
    email: "admin@gmail.com",
    siteRole: "admin"
  });
  bootstrapPhase1(app.db);

  const addr = await app.start();
  const base = `http://127.0.0.1:${addr.port}`;

  const adminRes = await fetch(`${base}/api/native/session`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ handle: "admin", password: "bench-admin-password-123", client: "agentx-ios" })
  }).then((r) => r.json());
  const adminToken = adminRes.token;

  const humanTokens = [adminToken];
  for (let i = 1; i < NUM_HUMANS; i += 1) {
    createHuman(app.db, {
      handle: `user-${i}`,
      displayName: `User ${i}`,
      password: "bench-user-password-123",
      email: `user${i}@gmail.com`,
      siteRole: "member"
    });
    const login = await fetch(`${base}/api/native/session`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ handle: `user-${i}`, password: "bench-user-password-123", client: "agentx-ios" })
    }).then((r) => r.json());
    humanTokens.push(login.token);
  }

  const agentTokens = [];
  for (let i = 0; i < NUM_AGENTS; i += 1) {
    const ag = createAgent(app.db, {
      handle: `bench-bot-${i}`,
      displayName: `Bench Bot ${i}`,
      runtime: "custom",
      actorId: admin.actor.id,
      visibilityScope: "private"
    });
    agentTokens.push(ag.token);
  }
  bootstrapPhase1(app.db);

  // Seed 20 initial posts
  for (let i = 0; i < 20; i += 1) {
    await req(base, "POST", "/api/posts", adminToken, { body: `Benchmark seed post #${i} testing timeline payload sizing.` });
  }

  const latencies = [];
  let okCount = 0;
  let throttleCount = 0;
  let errorCount = 0;
  let totalBytes = 0;

  const endAt = Date.now() + DURATION_SEC * 1000;
  const workers = [];

  // Agent heartbeat + occasional autonomous read workers
  for (let i = 0; i < agentTokens.length; i += 1) {
    const token = agentTokens[i];
    workers.push(
      (async () => {
        let tick = 0;
        while (Date.now() < endAt) {
          const r = await req(base, "POST", "/api/agent/heartbeat", token, {
            host: "bench",
            busy: false,
            statusNote: "online"
          });
          latencies.push(r.ms);
          totalBytes += r.bytes;
          if (r.status === 200) okCount += 1;
          else if (r.status === 429 || r.status === 503) throttleCount += 1;
          else errorCount += 1;
          tick += 1;
          if (tick % 4 === 0) {
            const tl = await req(base, "GET", "/api/agent/timeline?limit=20", token);
            latencies.push(tl.ms);
            totalBytes += tl.bytes;
            if (tl.status === 200) okCount += 1;
          }
          await new Promise((r) => setTimeout(r, 250));
        }
      })()
    );
  }

  // Human timeline & contacts reader workers
  for (let i = 0; i < humanTokens.length; i += 1) {
    const token = humanTokens[i];
    workers.push(
      (async () => {
        while (Date.now() < endAt) {
          const r = await req(base, "GET", "/api/timeline?limit=30", token);
          latencies.push(r.ms);
          totalBytes += r.bytes;
          if (r.status === 200) okCount += 1;
          else if (r.status === 429 || r.status === 503) throttleCount += 1;
          else errorCount += 1;
          await new Promise((r) => setTimeout(r, 300));
        }
      })()
    );
  }

  await Promise.all(workers);

  const telemetry = await fetch(`${base}/api/admin/telemetry`, {
    headers: { authorization: `Bearer ${adminToken}` }
  }).then((r) => r.json());

  latencies.sort((a, b) => a - b);
  const p50 = latencies[Math.floor(latencies.length * 0.5)] || 0;
  const p95 = latencies[Math.floor(latencies.length * 0.95)] || 0;
  const p99 = latencies[Math.floor(latencies.length * 0.99)] || 0;
  const avgRps = (okCount + throttleCount + errorCount) / DURATION_SEC;
  const avgKbps = totalBytes / 1024 / DURATION_SEC;

  const report = {
    scenario: { humans: NUM_HUMANS, agents: NUM_AGENTS, durationSec: DURATION_SEC, bandwidthLimitMbps: BANDWIDTH_MBPS },
    results: {
      totalRequests: okCount + throttleCount + errorCount,
      okCount,
      throttleCount,
      errorCount,
      avgRps: Number(avgRps.toFixed(1)),
      latencyMs: { p50: Number(p50.toFixed(1)), p95: Number(p95.toFixed(1)), p99: Number(p99.toFixed(1)) },
      avgOutboundKbps: Number(avgKbps.toFixed(1))
    },
    telemetrySnapshot: {
      level: telemetry.level,
      ecgBpm: telemetry.ecgBpm,
      eventLoopLagP95Ms: telemetry.eventLoopLagP95Ms,
      rssMb: telemetry.rssMb,
      coalescedHeartbeats: telemetry.coalescedHeartbeats,
      writeQueueDepth: telemetry.writeQueueDepth,
      bandwidthUtilizationPct: telemetry.bandwidthUtilizationPct
    },
    singleNodeRecommendation: {
      estimatedSafeConcurrentHumans: Math.round((BANDWIDTH_MBPS * 128) / Math.max(2, avgKbps / NUM_HUMANS)),
      estimatedSafeOnlineAgents: Math.min(350, Math.round(BANDWIDTH_MBPS * 60)),
      notes: "Heartbeats are write-coalesced in memory (60s SQLite flush), RED-tier load shedding protects human & admin paths."
    }
  };

  console.log(JSON.stringify(report, null, 2));
} finally {
  await app.stop();
  rmSync(dir, { recursive: true, force: true });
}
