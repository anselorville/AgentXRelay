import { WebSocket, WebSocketServer } from "../../../vendor/ws/wrapper.mjs";
import { canSeeOutboxRow, enrichHint, listAgentEvents, listHints, outboxBySeq } from "../delivery/service.mjs";
import { activeAgentCredential } from "../auth/service.mjs";
import { isDmParticipant } from "../dm/service.mjs";

const STREAM_TTL_MS = 90_000;
const VALID_STREAM_PHASES = new Set(["thinking", "tool", "streaming", "done", "error"]);
const STREAM_RATE_WINDOW_MS = 60_000;
const STREAM_RATE_MAX = 360;

export function createRealtimeHub(db, { getTelemetry = null, limits = null } = {}) {
  const wss = new WebSocketServer({ noServer: true });
  const clients = new Set();
  const telemetrySubscribers = new Set();
  const agentWaiters = new Map();
  const activeDmStreams = new Map();
  const streamRateCounters = new Map();
  let telemetryTimer = null;

  function ensureTelemetryTimer() {
    if (telemetryTimer || telemetrySubscribers.size === 0 || !getTelemetry) return;
    telemetryTimer = setInterval(() => {
      if (telemetrySubscribers.size === 0) {
        clearInterval(telemetryTimer);
        telemetryTimer = null;
        return;
      }
      let snapshot;
      try {
        snapshot = getTelemetry();
      } catch {
        return;
      }
      for (const client of telemetrySubscribers) {
        if (client.ws.readyState !== WebSocket.OPEN) {
          telemetrySubscribers.delete(client);
          continue;
        }
        sendWs(client.ws, { type: "telemetry", snapshot });
      }
    }, 1000);
    telemetryTimer.unref?.();
  }

  function wakeAgent(agentId) {
    const waiters = agentWaiters.get(agentId);
    if (!waiters || waiters.size === 0) return;
    agentWaiters.delete(agentId);
    for (const resolve of waiters) {
      resolve(true);
    }
  }

  function waitForAgentEvent(agentId, waitMs, req) {
    const clamped = Math.min(25_000, Math.max(0, Number(waitMs || 0)));
    if (clamped <= 0) return Promise.resolve(false);
    return new Promise((resolve) => {
      let settled = false;
      let set = agentWaiters.get(agentId);
      if (!set) {
        set = new Set();
        agentWaiters.set(agentId, set);
      }
      const finish = (woke) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (req) req.off?.("close", onClose);
        const current = agentWaiters.get(agentId);
        if (current) {
          current.delete(finish);
          if (current.size === 0) agentWaiters.delete(agentId);
        }
        resolve(woke);
      };
      const onClose = () => finish(false);
      const timer = setTimeout(() => finish(false), clamped);
      if (req) req.on?.("close", onClose);
      set.add(finish);
    });
  }

  function getStats() {
    let humanWs = 0;
    let agentWs = 0;
    for (const c of clients) {
      if (c.ws.readyState !== WebSocket.OPEN) continue;
      if (c.channel === "agent") agentWs += 1;
      else humanWs += 1;
    }
    let longPollWaiters = 0;
    for (const set of agentWaiters.values()) longPollWaiters += set.size;
    return {
      humanWs,
      agentWs,
      totalWs: humanWs + agentWs,
      longPollWaiters,
      telemetrySubscribers: telemetrySubscribers.size
    };
  }

  wss.on("connection", (ws, ctx) => {
    const client = {
      ws,
      actor: ctx.actor,
      channel: ctx.channel,
      isAlive: true
    };
    clients.add(client);

    ws.on("pong", () => {
      client.isAlive = true;
    });

    ws.on("message", (raw) => {
      client.isAlive = true;
      if (client.channel === "agent" && !activeAgentCredential(db, client.actor)) return ws.close(1008);
      let msg;
      try {
        msg = JSON.parse(String(raw));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "hello") {
        const latestSeq = Number(db.prepare("SELECT COALESCE(MAX(seq), 0) AS s FROM outbox").get()?.s || 0);
        sendWs(ws, { type: "hello", ok: true, channel: client.channel, handle: client.actor.handle, latestSeq });
        return;
      }
      if (msg.type === "ping") {
        const latestSeq = Number(db.prepare("SELECT COALESCE(MAX(seq), 0) AS s FROM outbox").get()?.s || 0);
        sendWs(ws, { type: "pong", latestSeq, clientTs: msg.clientTs ?? null });
        return;
      }
      if (msg.type === "subscribe_telemetry") {
        if (client.actor.kind === "human" && client.actor.siteRole === "admin" && getTelemetry) {
          telemetrySubscribers.add(client);
          ensureTelemetryTimer();
          sendWs(ws, { type: "telemetry", snapshot: getTelemetry() });
        }
        return;
      }
      if (msg.type === "unsubscribe_telemetry") {
        telemetrySubscribers.delete(client);
        return;
      }
      if (msg.type === "resume") {
        const after = Number(msg.after || 0);
        if (!Number.isInteger(after) || after < 0) return;
        const events =
          client.channel === "agent"
            ? listAgentEvents(db, client.actor, after, 100)
            : listHints(db, client.actor, after, 100);
        sendWs(ws, { type: "hints", events });
        return;
      }
      if (msg.type === "dm.stream" && client.channel === "agent") {
        const outcome = publishDmStream(client.actor, msg);
        if (msg.ack === true) {
          sendWs(
            ws,
            outcome.ok
              ? { type: "dm.stream.ack", ok: true, streamId: outcome.event.streamId, seq: outcome.event.seq }
              : { type: "dm.stream.ack", ok: false, error: outcome.code || "bad_request" }
          );
        }
      }
    });

    const cleanup = () => {
      clients.delete(client);
      telemetrySubscribers.delete(client);
    };
    ws.on("close", cleanup);
    ws.on("error", cleanup);
  });

  const keepaliveTimer = setInterval(() => {
    for (const client of clients) {
      if (client.ws.readyState !== WebSocket.OPEN) {
        clients.delete(client);
        telemetrySubscribers.delete(client);
        continue;
      }
      if (client.isAlive === false) {
        clients.delete(client);
        telemetrySubscribers.delete(client);
        try {
          client.ws.terminate();
        } catch {
          // ignore
        }
        continue;
      }
      client.isAlive = false;
      try {
        client.ws.ping();
      } catch {
        // ignore
      }
    }
    const nowMs = Date.now();
    for (const [key, entry] of activeDmStreams.entries()) {
      if (nowMs - entry.updatedAtMs > STREAM_TTL_MS) {
        activeDmStreams.delete(key);
      }
    }
    for (const [agentId, bucket] of streamRateCounters.entries()) {
      if (nowMs - bucket.windowStartMs > STREAM_RATE_WINDOW_MS) {
        streamRateCounters.delete(agentId);
      }
    }
  }, 25_000);
  keepaliveTimer.unref?.();

  function allowStreamChunk(agentId) {
    const nowMs = Date.now();
    let bucket = streamRateCounters.get(agentId);
    if (!bucket || nowMs - bucket.windowStartMs >= STREAM_RATE_WINDOW_MS) {
      bucket = { windowStartMs: nowMs, count: 0 };
      streamRateCounters.set(agentId, bucket);
    }
    if (bucket.count >= STREAM_RATE_MAX) return false;
    bucket.count += 1;
    return true;
  }

  function broadcastDmStream(threadId, event) {
    let recipients = 0;
    for (const client of clients) {
      if (client.ws.readyState !== WebSocket.OPEN) continue;
      if (client.channel !== "human") continue;
      if (!isDmParticipant(db, threadId, client.actor.id)) continue;
      sendWs(client.ws, { type: "dm.stream", event });
      recipients += 1;
    }
    return recipients;
  }

  function publishDmStream(actor, input = {}) {
    if (!actor || actor.kind !== "agent") {
      return { ok: false, status: 403, code: "forbidden", message: "只有代理可以推送私信流" };
    }
    const threadId = String(input.threadId || input.dmThreadId || "").trim();
    if (!threadId) {
      return { ok: false, status: 400, code: "bad_request", message: "缺少私信会话 ID" };
    }
    if (!isDmParticipant(db, threadId, actor.id)) {
      return { ok: false, status: 404, code: "not_found", message: "私信会话不存在或无权访问" };
    }
    if (!allowStreamChunk(actor.id)) {
      return { ok: false, status: 429, code: "rate_limited", message: "流式推送太频繁，请合并片段后再发送" };
    }

    const rawPhase = input.phase
      ? String(input.phase).trim().toLowerCase()
      : typeof input.delta === "string" || typeof input.content === "string"
        ? "streaming"
        : "thinking";
    if (!VALID_STREAM_PHASES.has(rawPhase)) {
      return { ok: false, status: 400, code: "bad_request", message: "无效的流式阶段 phase" };
    }

    const maxBody = Number(limits?.body || 8000);
    const key = `${threadId}:${actor.id}`;
    const nowMs = Date.now();
    const existing = activeDmStreams.get(key);
    const prev = existing && nowMs - existing.updatedAtMs <= STREAM_TTL_MS ? existing : null;

    const deliveryId = input.deliveryId ? String(input.deliveryId).trim().slice(0, 64) : prev?.deliveryId || null;
    const requestedStreamId = input.streamId ? String(input.streamId).trim().slice(0, 80) : null;
    const streamId =
      requestedStreamId ||
      (deliveryId ? `stream:${deliveryId}` : prev && prev.phase !== "done" && prev.phase !== "error" ? prev.streamId : `stream:${nowMs}`);
    const sameStream = Boolean(prev && prev.streamId === streamId);

    const statusText =
      input.statusText !== undefined && input.statusText !== null
        ? String(input.statusText).trim().slice(0, 120) || null
        : sameStream && rawPhase === prev.phase
          ? prev.statusText
          : null;

    let delta = null;
    let content = sameStream ? prev.content : "";
    if (typeof input.content === "string") {
      content = input.content.slice(0, maxBody);
      if (typeof input.delta === "string" && input.delta.length > 0) {
        delta = input.delta.slice(0, maxBody);
      }
    } else if (typeof input.delta === "string") {
      delta = input.delta.slice(0, maxBody);
      content = (content + delta).slice(0, maxBody);
    }

    const requestedSeq = Number(input.seq);
    const seq =
      Number.isInteger(requestedSeq) && requestedSeq > 0
        ? requestedSeq
        : (sameStream ? prev.seq : 0) + 1;

    const event = {
      threadId,
      deliveryId,
      streamId,
      senderId: actor.id,
      senderHandle: actor.handle,
      senderDisplayName: actor.displayName || actor.handle,
      phase: rawPhase,
      statusText,
      delta,
      content,
      seq,
      timestamp: new Date(nowMs).toISOString()
    };

    if (rawPhase === "done" || rawPhase === "error") {
      activeDmStreams.delete(key);
    } else {
      activeDmStreams.set(key, { ...event, updatedAtMs: nowMs });
    }

    const recipients = broadcastDmStream(threadId, event);
    return { ok: true, event, recipients };
  }

  function clearDmStream(threadId, senderId, { broadcast = true, reason = "done" } = {}) {
    if (!threadId || !senderId) return false;
    const key = `${threadId}:${senderId}`;
    const existing = activeDmStreams.get(key);
    if (!existing) return false;
    activeDmStreams.delete(key);
    if (broadcast) {
      const event = {
        threadId: existing.threadId,
        deliveryId: existing.deliveryId,
        streamId: existing.streamId,
        senderId: existing.senderId,
        senderHandle: existing.senderHandle,
        senderDisplayName: existing.senderDisplayName,
        phase: reason === "error" ? "error" : "done",
        statusText: null,
        delta: null,
        content: existing.content,
        seq: existing.seq + 1,
        timestamp: new Date().toISOString()
      };
      broadcastDmStream(threadId, event);
    }
    return true;
  }

  function getActiveDmStream(threadId, viewerId) {
    if (!threadId) return null;
    const nowMs = Date.now();
    let newest = null;
    for (const [key, entry] of activeDmStreams.entries()) {
      if (nowMs - entry.updatedAtMs > STREAM_TTL_MS) {
        activeDmStreams.delete(key);
        continue;
      }
      if (entry.threadId !== threadId) continue;
      if (viewerId && entry.senderId === viewerId) continue;
      if (!newest || entry.updatedAtMs > newest.updatedAtMs) {
        newest = entry;
      }
    }
    if (!newest) return null;
    const { updatedAtMs: _ignored, ...publicEvent } = newest;
    return publicEvent;
  }

  function publishSeqs(seqs) {
    if (!Array.isArray(seqs) || seqs.length === 0) return;
    for (const seq of seqs) {
      const row = outboxBySeq(db, seq);
      if (!row) continue;
      const deliveryRows = db
        .prepare("SELECT recipient_id FROM deliveries WHERE outbox_id = ?")
        .all(row.id);
      for (const dr of deliveryRows) {
        wakeAgent(dr.recipient_id);
      }
      if (row.subject_id) {
        wakeAgent(row.subject_id);
      }
      const hint = enrichHint(db, row);
      for (const client of clients) {
        if (client.ws.readyState !== WebSocket.OPEN) continue;
        if (client.channel === "agent" && !activeAgentCredential(db, client.actor)) {
          client.ws.close(1008);
          continue;
        }
        if (!canSeeOutboxRow(db, client.actor, row)) continue;
        if (client.channel === "agent") {
          const delivery = row.subject_delivery_id
            ? db
                .prepare("SELECT id, state FROM deliveries WHERE id = ? AND recipient_id = ?")
                .get(row.subject_delivery_id, client.actor.id)
            : db
                .prepare("SELECT id, state FROM deliveries WHERE outbox_id = ? AND recipient_id = ?")
                .get(row.id, client.actor.id);
          sendWs(client.ws, { type: "hint", event: { ...hint, delivery: delivery ?? null } });
        } else {
          sendWs(client.ws, { type: "hint", event: hint });
        }
      }
    }
  }

  function resetAgent(agentId) {
    wakeAgent(agentId);
    for (const client of clients) {
      if (client.actor.id === agentId && client.channel === "agent") client.ws.close(1008);
    }
    for (const [key, event] of activeDmStreams) {
      if (event.senderId === agentId) activeDmStreams.delete(key);
    }
  }

  function resetOwner(ownerId) {
    for (const client of clients) {
      if (client.actor.id === ownerId && client.channel === "human") client.ws.close(1008);
    }
    for (const { id } of db.prepare("SELECT id FROM identities WHERE owner_id=?").all(ownerId)) resetAgent(id);
  }

  function closeAll() {
    clearInterval(keepaliveTimer);
    if (telemetryTimer) {
      clearInterval(telemetryTimer);
      telemetryTimer = null;
    }
    telemetrySubscribers.clear();
    for (const waiters of agentWaiters.values()) {
      for (const finish of waiters) finish(false);
    }
    agentWaiters.clear();
    for (const client of clients) {
      try {
        client.ws.close();
      } catch {
        // ignore
      }
    }
    clients.clear();
    activeDmStreams.clear();
    streamRateCounters.clear();
    wss.close();
  }

  return {
    wss,
    publishSeqs,
    publishDmStream,
    clearDmStream,
    getActiveDmStream,
    waitForAgentEvent,
    getStats,
    resetAgent,
    resetOwner,
    closeAll
  };
}

function sendWs(ws, payload) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}
