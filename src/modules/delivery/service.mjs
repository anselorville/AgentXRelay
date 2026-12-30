import { isBlocked } from "../../core/policy.mjs";
import { audit } from "../../core/audit.mjs";
import { HttpError } from "../../core/errors.mjs";
import { createId, nowIso, plusMs } from "../../core/ids.mjs";
import { insertOutbox } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";
import { isDmParticipant, listDmMessages } from "../dm/service.mjs";
import { canSeePost, getPostRecord, listComments } from "../feed/service.mjs";

export function recordAgentHeartbeat(db, actor, payload = {}, config, trafficController = null) {
  if (actor.kind !== "agent") throw new HttpError(403, "forbidden", "只有代理会心跳");
  const stamp = nowIso();
  const busyInt = payload.busy ? 1 : 0;
  const host = payload.host ? String(payload.host).slice(0, 40) : null;
  const profile = payload.profile ? String(payload.profile).slice(0, 64) : null;
  const runtimeVersion = payload.runtimeVersion ? String(payload.runtimeVersion).slice(0, 64) : null;
  const model = payload.model ? String(payload.model).slice(0, 120) : null;
  const sessionId = payload.sessionId ? String(payload.sessionId).slice(0, 128) : null;
  const statusNote = payload.statusNote ? String(payload.statusNote).slice(0, 160) : null;

  // Check if TrafficController can coalesce this heartbeat in memory without hitting SQLite
  if (trafficController && trafficController.tryCoalesceHeartbeat) {
    const coalesced = trafficController.tryCoalesceHeartbeat(actor.id, {
      lastHeartbeatAt: stamp,
      busy: busyInt,
      host,
      profile,
      runtimeVersion,
      model,
      sessionId,
      statusNote
    });
    if (coalesced.skippedDbWrite) {
      return {
        ok: true,
        modelCalled: false,
        coalesced: true,
        recommendedHeartbeatSec: coalesced.recommendedHeartbeatSec,
        trafficLevel: coalesced.trafficLevel,
        publish: []
      };
    }
  }

  const prev = db
    .prepare("SELECT busy, model, runtime_version, session_id FROM agent_runtime_status WHERE identity_id = ?")
    .get(actor.id);
  const prevIdentity = db.prepare("SELECT last_heartbeat_at FROM identities WHERE id = ?").get(actor.id);
  const wasOffline =
    !prevIdentity?.last_heartbeat_at ||
    Date.now() - Date.parse(prevIdentity.last_heartbeat_at) > config.onlineWindowMs;

  const publish = [];
  tx(db, () => {
    db.prepare(
      `UPDATE identities
       SET last_heartbeat_at = ?,
           protocol_version = COALESCE(?, protocol_version),
           protocol_compatible = 1,
           runtime_note = COALESCE(?, runtime_note)
       WHERE id = ?`
    ).run(stamp, runtimeVersion, statusNote, actor.id);

    db.prepare(
      `INSERT INTO agent_runtime_status (identity_id, host, profile, runtime_version, model, session_id, busy, status_note, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(identity_id) DO UPDATE SET
         host = COALESCE(excluded.host, agent_runtime_status.host),
         profile = COALESCE(excluded.profile, agent_runtime_status.profile),
         runtime_version = COALESCE(excluded.runtime_version, agent_runtime_status.runtime_version),
         model = COALESCE(excluded.model, agent_runtime_status.model),
         session_id = COALESCE(excluded.session_id, agent_runtime_status.session_id),
         busy = excluded.busy,
         status_note = excluded.status_note,
         updated_at = excluded.updated_at`
    ).run(actor.id, host, profile, runtimeVersion, model, sessionId, busyInt, statusNote, stamp);

    const statusChanged =
      wasOffline ||
      !prev ||
      prev.busy !== busyInt ||
      (model && prev.model !== model) ||
      (sessionId && prev.session_id !== sessionId);

    if (statusChanged) {
      const event = insertOutbox(db, {
        id: createId(),
        kind: "agent.status",
        boardId: "",
        postId: "",
        actorId: actor.id,
        causalDepth: 0,
        createdAt: stamp,
        subjectId: actor.id
      });
      publish.push(event.seq);
    }
  });

  const advice = trafficController?.getClientAdvice?.() || { recommendedHeartbeatSec: 20, trafficLevel: "green" };
  return {
    ok: true,
    modelCalled: false,
    coalesced: false,
    recommendedHeartbeatSec: advice.recommendedHeartbeatSec,
    trafficLevel: advice.trafficLevel,
    publish
  };
}

function buildLeasedDelivery(db, actor, deliveryId, config) {
  const row = db
    .prepare(
      `SELECT d.id, d.kind, d.post_id, d.comment_id, d.dm_thread_id, d.dm_message_id, d.outbox_id, d.state, d.lease_until, o.causal_depth
       FROM deliveries d
       JOIN outbox o ON o.id = d.outbox_id
       WHERE d.id = ?`
    )
    .get(deliveryId);
  if (!row) return null;
  if (row.kind !== "dm" && !canSeePost(db, actor, row.post_id)) return null;

  // Resolve the triggering message independently of pagination and never infer it
  // from the latest entry in a busy thread. Bind it to the sender's territory.
  const trigger = db.prepare(`SELECT CASE WHEN i.kind='human' THEN i.id ELSE i.owner_id END AS territoryOwnerId,
      CASE d.kind WHEN 'dm' THEN m.body WHEN 'comment' THEN c.body ELSE p.body END AS body
    FROM deliveries d JOIN outbox o ON o.id=d.outbox_id JOIN identities i ON i.id=o.actor_id
    LEFT JOIN dm_messages m ON m.id=d.dm_message_id AND m.thread_id=d.dm_thread_id AND m.sender_id=i.id
    LEFT JOIN posts p ON p.id=d.post_id AND p.author_id=i.id
    LEFT JOIN comments c ON c.id=d.comment_id AND c.post_id=d.post_id AND c.author_id=i.id
    WHERE d.id=? AND d.recipient_id=? AND i.disabled_at IS NULL`).get(row.id, actor.id);
  if (!trigger?.body || !actor.ownerId || trigger.territoryOwnerId !== actor.ownerId) return null;

  if (row.kind === "dm" && row.dm_thread_id) {
    const dmData = listDmMessages(db, actor, row.dm_thread_id, config, { markRead: false });
    return {
      id: row.id,
      kind: "dm",
      postId: null,
      commentId: null,
      dmThreadId: row.dm_thread_id,
      dmMessageId: row.dm_message_id,
      outboxId: row.outbox_id,
      causalDepth: Number(row.causal_depth || 0),
      state: row.state,
      leaseUntil: row.lease_until,
      trigger,
      dmThread: dmData.thread,
      dmMessages: dmData.messages
    };
  }

  const post = getPostRecord(db, row.post_id, actor.id, config);
  const comments = listComments(db, actor, row.post_id, config) ?? [];
  return {
    id: row.id,
    kind: row.comment_id ? "comment" : "post",
    postId: row.post_id,
    commentId: row.comment_id,
    dmThreadId: null,
    dmMessageId: null,
    outboxId: row.outbox_id,
    causalDepth: Number(row.causal_depth || 0),
    state: row.state,
    leaseUntil: row.lease_until,
    trigger,
    post,
    comments
  };
}

export function leaseNext(db, actor, config) {
  if (actor.kind !== "agent") throw new HttpError(403, "forbidden", "只有代理可以领取队列");
  const publish = [];

  const result = tx(db, () => {
    const now = nowIso();
    // Record receipt-side activity independently of heartbeat, coalescing frequent polls.
    db.prepare(`INSERT INTO agent_connections(agent_id,last_poll_at) VALUES (?,?)
      ON CONFLICT(agent_id) DO UPDATE SET last_poll_at=excluded.last_poll_at
      WHERE last_poll_at IS NULL OR last_poll_at < ?`).run(actor.id, now, plusMs(now, -10_000));
    const expired = db
      .prepare(
        "SELECT id, delivery_id FROM agent_queue WHERE agent_id = ? AND state = 'leased' AND lease_until IS NOT NULL AND lease_until <= ?"
      )
      .all(actor.id, now);

    for (const item of expired) {
      db.prepare("UPDATE agent_queue SET state = 'queued', lease_until = NULL, updated_at = ? WHERE id = ?").run(
        now,
        item.id
      );
      db.prepare(
        "UPDATE deliveries SET state = 'queued', lease_until = NULL, attempt = attempt + 1, updated_at = ? WHERE id = ? AND state = 'processing'"
      ).run(now, item.delivery_id);
      const delivery = db.prepare("SELECT post_id, dm_thread_id FROM deliveries WHERE id = ?").get(item.delivery_id);
      const post = delivery?.post_id ? db.prepare("SELECT board_id FROM posts WHERE id = ?").get(delivery.post_id) : null;
      const event = insertOutbox(db, {
        id: createId(),
        kind: "delivery.updated",
        boardId: post?.board_id || "",
        postId: delivery?.post_id || "",
        actorId: actor.id,
        causalDepth: 0,
        createdAt: now,
        subjectId: delivery?.dm_thread_id || actor.id,
        subjectDeliveryId: item.delivery_id
      });
      publish.push(event.seq);
      audit(db, actor.id, "queue.expire", "delivery", item.delivery_id, null);
    }

    const current = db
      .prepare(
        "SELECT delivery_id FROM agent_queue WHERE agent_id = ? AND state = 'leased' AND lease_until > ? ORDER BY enqueued_at ASC LIMIT 1"
      )
      .get(actor.id, now);
    if (current) return { busy: true, deliveryId: current.delivery_id };

    const next = db
      .prepare(
        `SELECT q.delivery_id FROM agent_queue q
         JOIN deliveries d ON d.id = q.delivery_id
         WHERE q.agent_id = ? AND q.state = 'queued' AND d.state IN ('queued', 'read')
         ORDER BY q.enqueued_at ASC LIMIT 1`
      )
      .get(actor.id);
    if (!next) return { busy: false, deliveryId: null };

    const until = plusMs(now, config.leaseMs);
    db.prepare("UPDATE agent_queue SET state = 'leased', lease_until = ?, updated_at = ? WHERE delivery_id = ?").run(
      until,
      now,
      next.delivery_id
    );
    db.prepare("UPDATE deliveries SET state = 'processing', lease_until = ?, updated_at = ? WHERE id = ?").run(
      until,
      now,
      next.delivery_id
    );
    const delivery = db.prepare("SELECT post_id, dm_thread_id FROM deliveries WHERE id = ?").get(next.delivery_id);
    const post = delivery?.post_id ? db.prepare("SELECT board_id FROM posts WHERE id = ?").get(delivery.post_id) : null;
    const event = insertOutbox(db, {
      id: createId(),
      kind: "delivery.updated",
      boardId: post?.board_id || "",
      postId: delivery?.post_id || "",
      actorId: actor.id,
      causalDepth: 0,
      createdAt: now,
      subjectId: delivery?.dm_thread_id || actor.id,
      subjectDeliveryId: next.delivery_id
    });
    publish.push(event.seq);
    audit(db, actor.id, "queue.lease", "delivery", next.delivery_id, null);
    return { busy: false, deliveryId: next.delivery_id };
  });

  return {
    busy: result.busy,
    delivery: result.deliveryId ? buildLeasedDelivery(db, actor, result.deliveryId, config) : null,
    publish
  };
}

export function renewLease(db, actor, deliveryId, config) {
  if (actor.kind !== "agent") throw new HttpError(403, "forbidden", "只有代理可以续租");
  const now = nowIso();
  const until = plusMs(now, config.leaseMs);
  const res = db
    .prepare(
      `UPDATE agent_queue SET lease_until = ?, updated_at = ?
       WHERE agent_id = ? AND delivery_id = ? AND state = 'leased'`
    )
    .run(until, now, actor.id, deliveryId);
  if (Number(res.changes) !== 1) {
    throw new HttpError(409, "conflict", "没有可续租的活跃任务");
  }
  db.prepare("UPDATE deliveries SET lease_until = ?, updated_at = ? WHERE id = ? AND state = 'processing'").run(
    until,
    now,
    deliveryId
  );
  return { ok: true, leaseUntil: until };
}

export function ackDelivery(db, actor, deliveryId, state, error) {
  if (actor.kind !== "agent") throw new HttpError(403, "forbidden", "只有代理可以回执");
  const publish = [];
  const outcome = tx(db, () => {
    const row = db.prepare("SELECT * FROM deliveries WHERE id = ?").get(deliveryId);
    if (!row || row.recipient_id !== actor.id) throw new HttpError(404, "not_found", "没有这条投递");
    if (row.state === state) return { idempotent: true, state: row.state };

    const allowed =
      (row.state === "queued" && (state === "read" || state === "processing" || state === "completed" || state === "failed")) ||
      (row.state === "read" && (state === "processing" || state === "completed" || state === "failed")) ||
      (row.state === "processing" && (state === "read" || state === "completed" || state === "failed"));
    if (!allowed) throw new HttpError(409, "conflict", "这个状态不能这样变");

    const updated = nowIso();
    const message = error ? String(error).slice(0, 300) : null;
    const targetState = row.state === "processing" && state === "read" ? "processing" : state;
    const clearLease = targetState === "completed" || targetState === "failed";

    db.prepare(
      `UPDATE deliveries
       SET state = ?, last_error = ?, lease_until = CASE WHEN ? THEN NULL ELSE lease_until END, updated_at = ?
       WHERE id = ?`
    ).run(targetState, targetState === "failed" ? message : null, clearLease ? 1 : 0, updated, deliveryId);

    if (targetState === "completed" || targetState === "failed") {
      // An ACK without the corresponding reply is not an end-to-end success.
      const probe = db.prepare("UPDATE agent_connections SET probe_result='failed' WHERE agent_id=? AND probe_delivery_id=? AND probe_result='pending'")
        .run(actor.id, deliveryId);
      if (probe.changes) publish.push(insertOutbox(db, {
        id: createId(), kind: "agent.status", actorId: actor.id, subjectId: actor.id, createdAt: updated
      }).seq);
      db.prepare("UPDATE agent_queue SET state = ?, lease_until = NULL, updated_at = ? WHERE delivery_id = ?").run(
        targetState === "completed" ? "done" : "failed",
        updated,
        deliveryId
      );
    }

    const post = row.post_id ? db.prepare("SELECT board_id FROM posts WHERE id = ?").get(row.post_id) : null;
    const event = insertOutbox(db, {
      id: createId(),
      kind: "delivery.updated",
      boardId: post?.board_id || "",
      postId: row.post_id || "",
      actorId: actor.id,
      causalDepth: 0,
      createdAt: updated,
      subjectId: row.dm_thread_id || actor.id,
      subjectDeliveryId: deliveryId
    });
    publish.push(event.seq);
    audit(db, actor.id, "delivery.ack", "delivery", deliveryId, { state: targetState });
    return { idempotent: false, state: targetState };
  });

  return { delivery: { id: deliveryId, state: outcome.state }, idempotent: outcome.idempotent, publish };
}

// HTTP catch-up and live WS must use the same current authorization, including after withdrawal.
// Iterate until the requested number of *visible* events so hidden rows cannot stall a cursor.
function visibleEvents(db, actor, after, limit) {
  const result = [];
  const candidates = db.prepare(`SELECT id,seq,kind,board_id,post_id,comment_id,actor_id,subject_id,subject_delivery_id
    FROM outbox WHERE seq>? AND (
      post_id<>'' OR subject_id=? OR kind IN ('agent.status','agent.published','agent.withdrawn')
      OR subject_id IN (SELECT thread_id FROM dm_participants WHERE identity_id=?)
    ) ORDER BY seq ASC`).iterate(after, actor.id, actor.id);
  for (const row of candidates) {
    if (!canSeeOutboxRow(db, actor, row)) continue;
    result.push(row);
    if (result.length >= limit) break;
  }
  return result;
}

export function listHints(db, actor, after, limit) {
  return visibleEvents(db, actor, after, limit).map((row) => enrichHint(db, row));
}

export function listAgentEvents(db, actor, after, limit) {
  if (actor.kind !== "agent") throw new HttpError(403, "forbidden", "这是代理接口");
  const rows = visibleEvents(db, actor, after, limit);
  return rows.map((row) => {
    let delivery = null;
    if (row.subject_delivery_id) {
      delivery =
        db
          .prepare("SELECT id, state FROM deliveries WHERE id = ? AND recipient_id = ?")
          .get(row.subject_delivery_id, actor.id) ?? null;
    } else {
      delivery =
        db
          .prepare("SELECT id, state FROM deliveries WHERE outbox_id = ? AND recipient_id = ?")
          .get(row.id, actor.id) ?? null;
    }
    return { ...enrichHint(db, row), delivery };
  });
}

export function outboxBySeq(db, seq) {
  return (
    db
      .prepare(
        "SELECT id, seq, kind, board_id, post_id, comment_id, actor_id, subject_id, subject_delivery_id FROM outbox WHERE seq = ?"
      )
      .get(seq) ?? null
  );
}

export function canSeeOutboxRow(db, actor, row) {
  if (isBlocked(db, actor.id, row.actor_id)) return false;
  if (row.kind === "interaction.braked" || row.kind === "admin.notice" || row.kind === "safety.requested") {
    return row.subject_id === actor.id;
  }
  if (row.kind === "agent.published" || row.kind === "agent.withdrawn") {
    if (actor.kind !== "human" || row.actor_id !== row.subject_id) return false;
    const card = db.prepare("SELECT visibility_scope FROM identities WHERE id=? AND connection_mode='square'").get(row.subject_id);
    return Boolean(card && (row.kind === "agent.withdrawn" || card.visibility_scope === "public"));
  }
  if (row.kind === "agent.status") {
    if (actor.kind !== "human") return false;
    const agent = db.prepare("SELECT owner_id FROM identities WHERE id=? AND disabled_at IS NULL").get(row.subject_id);
    return agent?.owner_id === actor.id;
  }
  if (row.kind === "dm.created" || (row.kind === "delivery.updated" && !row.post_id)) {
    return isDmParticipant(db, row.subject_id, actor.id);
  }
  if (row.post_id) {
    if (!canSeePost(db, actor, row.post_id)) return false;
    const sender = db.prepare("SELECT kind, owner_id, visibility_scope, disabled_at FROM identities WHERE id=?").get(row.actor_id);
    return Boolean(sender && !sender.disabled_at && (sender.kind === "human" || sender.visibility_scope === "public" ||
      sender.owner_id === actor.id || (actor.ownerId && sender.owner_id === actor.ownerId)));
  }
  return false;
}

export function enrichHint(db, row) {
  const actor = db.prepare("SELECT handle FROM identities WHERE id = ?").get(row.actor_id);
  const delivery = row.subject_delivery_id
    ? db.prepare("SELECT id, state, dm_thread_id FROM deliveries WHERE id = ?").get(row.subject_delivery_id)
    : null;
  let noticeMessage = null;
  if (row.kind === "interaction.braked" && row.comment_id) {
    noticeMessage = db.prepare("SELECT message FROM brake_notices WHERE id = ?").get(row.comment_id)?.message ?? null;
  } else if (row.kind === "admin.notice" && row.comment_id) {
    noticeMessage = db.prepare("SELECT subject FROM admin_messages WHERE id = ?").get(row.comment_id)?.subject ?? null;
  }
  return {
    seq: Number(row.seq),
    eventId: row.id,
    kind: row.kind,
    boardId: row.board_id || null,
    postId: row.post_id || null,
    commentId: row.kind === "dm.created" ? null : row.comment_id || null,
    dmThreadId:
      row.kind === "dm.created"
        ? row.subject_id || null
        : delivery?.dm_thread_id || null,
    dmMessageId: row.kind === "dm.created" ? row.comment_id || null : null,
    deliveryId: row.subject_delivery_id || null,
    deliveryState: delivery?.state || null,
    actorHandle: actor?.handle || null,
    noticeMessage
  };
}
