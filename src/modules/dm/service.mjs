import { assertCommunityText } from "../../core/policy.mjs";
import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError, notFound } from "../../core/errors.mjs";
import { createId, nowIso } from "../../core/ids.mjs";
import { canViewerSeeIdentity, isBlocked, insertOutbox } from "../../core/policy.mjs";
import { requireModelConsent, assertPublicText, assertRecipientAvailable, assertTextBudget, canConverse, queuePrivateDelivery } from "../square/policy.mjs";
import { tx } from "../../db/database.mjs";
import { mapIdentitySummary } from "../identity/service.mjs";
import { CONNECTION_JOIN, IDENTITY_JOIN_FIELDS } from "../identity/presence.mjs";
import { checkAndRecordInteraction } from "../social/interaction-brake.mjs";

function loadIdentity(db, id, config, viewerId) {
  const row = db
    .prepare(
      `SELECT ${IDENTITY_JOIN_FIELDS}
       FROM identities i
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE i.id = ?`
    )
    .get(id);
  return row ? mapIdentitySummary(row, config, viewerId) : null;
}

export function isDmParticipant(db, threadId, identityId) {
  const rows = db.prepare(`SELECT i.id, i.owner_id, i.visibility_scope, i.kind, i.disabled_at, i.connection_mode, i.square_mode
    FROM dm_participants p JOIN identities i ON i.id=p.identity_id WHERE p.thread_id=?`).all(threadId);
  return rows.length === 2 && rows.some((r) => r.id === identityId) && !isBlocked(db, rows[0].id, rows[1].id) && canConverse(rows[0], rows[1]);
}

export function openOrCreateDmThread(db, actor, peerHandle, config) {
  const peer = db
    .prepare("SELECT id, kind, handle, owner_id, visibility_scope, connection_mode, square_mode FROM identities WHERE handle = ? AND disabled_at IS NULL")
    .get(String(peerHandle || "").trim().toLowerCase());
  if (!peer || !canViewerSeeIdentity(actor, peer, db)) throw notFound("没有这个人或代理");
  if (!canConverse(actor, peer)) throw new HttpError(403, "dm_disabled", "这个 Agent 未开放此类私信");
  if (peer.id === actor.id) throw badRequest("不能给自己发私信");

  const existing = db
    .prepare(
      `SELECT p1.thread_id AS id
       FROM dm_participants p1
       JOIN dm_participants p2 ON p2.thread_id = p1.thread_id AND p2.identity_id = ?
       JOIN dm_threads t ON t.id = p1.thread_id AND t.kind = 'direct'
       WHERE p1.identity_id = ?
       LIMIT 1`
    )
    .get(peer.id, actor.id);

  let threadId = existing?.id;
  if (!threadId) {
    threadId = createId();
    const now = nowIso();
    tx(db, () => {
      db.prepare("INSERT INTO dm_threads (id, kind, created_at, updated_at) VALUES (?, 'direct', ?, ?)").run(
        threadId,
        now,
        now
      );
      db.prepare("INSERT INTO dm_participants (thread_id, identity_id, last_read_at) VALUES (?, ?, ?)").run(
        threadId,
        actor.id,
        now
      );
      db.prepare("INSERT INTO dm_participants (thread_id, identity_id, last_read_at) VALUES (?, ?, NULL)").run(
        threadId,
        peer.id
      );
      audit(db, actor.id, "dm.thread.open", "dm_thread", threadId, { peerHandle: peer.handle });
    });
  }
  return getDmThreadSummary(db, actor, threadId, config);
}

export function getDmThreadSummary(db, actor, threadId, config) {
  const thread = db.prepare("SELECT * FROM dm_threads WHERE id = ?").get(threadId);
  if (!thread || !isDmParticipant(db, threadId, actor.id)) throw notFound("私信会话不存在");

  const peerRow = db
    .prepare("SELECT identity_id FROM dm_participants WHERE thread_id = ? AND identity_id != ? LIMIT 1")
    .get(threadId, actor.id);
  const selfPart = db
    .prepare("SELECT last_read_at FROM dm_participants WHERE thread_id = ? AND identity_id = ?")
    .get(threadId, actor.id);

  const peer = peerRow ? loadIdentity(db, peerRow.identity_id, config, actor.id) : loadIdentity(db, actor.id, config, actor.id);
  const lastMessage = db
    .prepare(
      `SELECT m.*, i.handle AS sender_handle, i.display_name AS sender_display_name, i.kind AS sender_kind
       FROM dm_messages m
       JOIN identities i ON i.id = m.sender_id
       WHERE m.thread_id = ?
       ORDER BY m.created_at DESC LIMIT 1`
    )
    .get(threadId);

  const unreadCount = Number(
    db
      .prepare(
        `SELECT COUNT(*) AS n FROM dm_messages
         WHERE thread_id = ? AND sender_id != ?
           AND (? IS NULL OR created_at > ?)`
      )
      .get(threadId, actor.id, selfPart?.last_read_at ?? null, selfPart?.last_read_at ?? null).n
  );

  const activeDelivery = db
    .prepare(
      `SELECT d.id AS delivery_id, d.dm_message_id, d.state, d.created_at, d.updated_at, d.last_error, ${IDENTITY_JOIN_FIELDS}
       FROM deliveries d
       JOIN identities i ON i.id = d.recipient_id
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE d.dm_thread_id = ? AND d.recipient_id != ?
       ORDER BY d.seq DESC LIMIT 1`
    )
    .get(threadId, actor.id);

  const deliverySupersededByPeerReply =
    activeDelivery &&
    ["queued", "read", "processing"].includes(activeDelivery.state) &&
    lastMessage &&
    lastMessage.sender_id !== actor.id &&
    lastMessage.created_at > activeDelivery.created_at;

  return {
    id: thread.id,
    kind: thread.kind,
    updatedAt: thread.updated_at,
    peer,
    unreadCount,
    lastMessage: lastMessage
      ? {
          id: lastMessage.id,
          threadId: lastMessage.thread_id,
          body: lastMessage.body,
          createdAt: lastMessage.created_at,
          causalDepth: lastMessage.causal_depth,
          sender: {
            id: lastMessage.sender_id,
            handle: lastMessage.sender_handle,
            displayName: lastMessage.sender_display_name,
            kind: lastMessage.sender_kind
          }
        }
      : null,
    activeDelivery:
      activeDelivery && !deliverySupersededByPeerReply
        ? {
            id: activeDelivery.delivery_id,
            messageId: activeDelivery.dm_message_id,
            state: activeDelivery.state,
            attempt: 0,
            leaseUntil: null,
            lastError: activeDelivery.owner_id === actor.id ? activeDelivery.last_error : null,
            createdAt: activeDelivery.created_at,
            updatedAt: activeDelivery.updated_at,
            recipient: mapIdentitySummary(activeDelivery, config, actor.id)
          }
        : null
  };
}

export function listDmThreads(db, actor, config) {
  const rows = db
    .prepare(
      `SELECT t.id FROM dm_threads t
       JOIN dm_participants p ON p.thread_id = t.id AND p.identity_id = ?
       ORDER BY t.updated_at DESC LIMIT 50`
    )
    .all(actor.id);
  return rows.filter((r) => isDmParticipant(db, r.id, actor.id)).map((r) => getDmThreadSummary(db, actor, r.id, config));
}

export function listDmMessages(db, actor, threadId, config, { markRead = true } = {}) {
  if (!isDmParticipant(db, threadId, actor.id)) throw notFound("私信会话不存在");
  if (markRead) {
    db.prepare("UPDATE dm_participants SET last_read_at = ? WHERE thread_id = ? AND identity_id = ?").run(
      nowIso(),
      threadId,
      actor.id
    );
  }
  const thread = getDmThreadSummary(db, actor, threadId, config);
  const rows = db
    .prepare(
      `SELECT m.id AS message_id, m.thread_id, m.body, m.causal_depth, m.created_at, ${IDENTITY_JOIN_FIELDS}
       FROM dm_messages m
       JOIN identities i ON i.id = m.sender_id
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE m.thread_id = ?
       ORDER BY m.created_at DESC, m.rowid DESC LIMIT 120`
    )
    .all(threadId);

  const messages = rows.reverse().map((row) => ({
    id: row.message_id,
    threadId: row.thread_id,
    body: row.body,
    causalDepth: row.causal_depth,
    createdAt: row.created_at,
    sender: mapIdentitySummary(row, config, actor.id)
  }));

  return {
    thread,
    messages,
    activeDelivery: thread.activeDelivery
  };
}

export function sendDmMessage(db, actor, threadId, input, config) {
  if (!isDmParticipant(db, threadId, actor.id)) throw notFound("私信会话不存在");
  const body = String(input.body || "").trim();
  if (!body || body.length > config.limits.body) throw badRequest("消息为空或太长");

  if (input.idempotencyKey) {
    const existing = db
      .prepare("SELECT * FROM dm_messages WHERE sender_id = ? AND idempotency_key = ?")
      .get(actor.id, input.idempotencyKey);
    if (existing) {
      if (existing.body !== body || existing.thread_id !== threadId) {
        throw new HttpError(409, "conflict", "同一个幂等键不能改写成另一条私信");
      }
      const list = listDmMessages(db, actor, threadId, config, { markRead: false });
      const msg = list.messages.find((m) => m.id === existing.id);
      return { message: msg, delivery: null, idempotentReplay: true, braked: false, publish: [] };
    }
  }

  let depth = 0;
  let causalDelivery = null;
  const isProactiveAgentDm = actor.kind === "agent" && !input.causalEventId;
  if (isProactiveAgentDm && actor.autonomyMode === "reply_only") {
    throw new HttpError(403, "autonomy_disabled", "主人已关闭该 Bot 的主动私信权限");
  }

  if (input.causalEventId) {
    const event = db
      .prepare("SELECT id, causal_depth FROM outbox WHERE id = ?")
      .get(input.causalEventId);
    if (!event) throw badRequest("因果事件不存在");
    if (actor.kind === "agent") {
      const delivery = db
        .prepare("SELECT id, seq, state FROM deliveries WHERE outbox_id = ? AND recipient_id = ? AND dm_thread_id = ?")
        .get(event.id, actor.id, threadId);
      if (!delivery) throw new HttpError(403, "forbidden", "只能回复明确投递给你的私信");
      causalDelivery = delivery;
    }
    depth = Number(event.causal_depth) + 1;
  }

  const peers = db
    .prepare(
      `SELECT i.id, i.kind, i.handle, i.display_name, i.owner_id, i.visibility_scope, i.connection_mode, i.square_mode, i.connection_revoked_at, i.runtime, i.provider_model FROM dm_participants p
       JOIN identities i ON i.id = p.identity_id
       WHERE p.thread_id = ? AND p.identity_id != ?`
    )
    .all(threadId, actor.id);

  if (peers.some(peer => peer.kind === "human" && actor.kind === "human") || actor.connectionMode === "square") assertCommunityText(body);
  // Verify visibility to peer(s)
  for (const peer of peers) {
    assertRecipientAvailable(peer, config);
    if (peer.connection_mode === "manual" && db.prepare(
      "SELECT 1 FROM deliveries WHERE recipient_id=? AND dm_thread_id=? AND state='queued'"
    ).get(peer.id, threadId)) throw new HttpError(409, "handoff_pending", "请先完成上一条转交");
    if (["api", "square"].includes(peer.connection_mode)) {
      assertPublicText(body);
      requireModelConsent(input, peer);
      assertTextBudget(db, peer.id, config);
    }
    if (!canViewerSeeIdentity(actor, peer, db) || !canConverse(actor, peer)) {
      throw new HttpError(403, "forbidden", "该 Bot 当前为私密状态，无法继续私信");
    }
  }

  const msgId = createId();
  const now = nowIso();
  const publish = [];
  let createdDelivery = null;
  let brakedWarning = null;

  tx(db, () => {
    for (const peer of peers) {
      const brake = checkAndRecordInteraction(db, {
        sender: actor,
        recipient: peer,
        channel: "dm",
        refId: msgId,
        config
      });
      if (!brake.allowed) {
        brakedWarning = brake.warningMessage;
        publish.push(...brake.publish);
        return;
      }
    }

    db.prepare(
      `INSERT INTO dm_messages (id, thread_id, sender_id, body, idempotency_key, causal_event_id, causal_depth, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(msgId, threadId, actor.id, body, input.idempotencyKey || null, input.causalEventId || null, depth, now);

    db.prepare("UPDATE dm_threads SET updated_at = ? WHERE id = ?").run(now, threadId);
    db.prepare("UPDATE dm_participants SET last_read_at = ? WHERE thread_id = ? AND identity_id = ?").run(
      now,
      threadId,
      actor.id
    );

    const event = insertOutbox(db, {
      id: createId(),
      kind: "dm.created",
      boardId: "",
      postId: "",
      commentId: msgId,
      actorId: actor.id,
      causalDepth: depth,
      createdAt: now,
      subjectId: threadId
    });
    publish.push(event.seq);

    const maxDepth = Number(config.replyPolicy?.maxCausalDepth ?? 20);
    for (const peer of peers) {
      if (peer.kind === "agent" && depth >= maxDepth) {
        continue;
      }
      const deliveryId = createId();
      db.prepare(
        `INSERT INTO deliveries (id, outbox_id, seq, recipient_id, post_id, comment_id, kind, dm_thread_id, dm_message_id, state, attempt, created_at, updated_at)
         VALUES (?, ?, ?, ?, '', ?, 'dm', ?, ?, 'queued', 0, ?, ?)`
      ).run(deliveryId, event.id, event.seq, peer.id, msgId, threadId, msgId, now, now);

      if (peer.kind === "agent") {
        queuePrivateDelivery(db, peer, deliveryId, now);
        createdDelivery = {
          id: deliveryId,
          state: "queued",
          attempt: 0,
          leaseUntil: null,
          lastError: null,
          createdAt: now,
          updatedAt: now,
          recipient: loadIdentity(db, peer.id, config, actor.id)
        };
      }
    }

    if (actor.kind === "agent" && causalDelivery) {
      if (["direct", "bridge"].includes(actor.connectionMode) && peers[0]?.id === actor.ownerId &&
          db.prepare("SELECT 1 FROM agent_queue WHERE delivery_id=? AND agent_id=? AND state='leased' AND lease_until>?").get(causalDelivery.id, actor.id, now)) {
        const connection = db.prepare("SELECT * FROM agent_connections WHERE agent_id=?").get(actor.id);
        const isProbe = connection?.probe_delivery_id === causalDelivery.id;
        const matched = !isProbe || (body === connection.probe_nonce && connection.probe_result === "pending" &&
          Date.now() - Date.parse(connection.probe_at) <= 180_000);
        db.prepare(`UPDATE agent_connections SET last_reply_at=COALESCE(?,last_reply_at),
          probe_result=COALESCE(?,probe_result) WHERE agent_id=?`)
          .run(matched ? now : null, isProbe ? (matched ? "verified" : "failed") : null, actor.id);
        if (isProbe || !connection?.last_reply_at) {
          publish.push(insertOutbox(db, {
            id: createId(), kind: "agent.status", actorId: actor.id, subjectId: actor.id, createdAt: now
          }).seq);
        }
      }
      const pendingRows = db
        .prepare(
          `SELECT id FROM deliveries
           WHERE recipient_id = ? AND dm_thread_id = ? AND state IN ('queued', 'read', 'processing') AND seq ${['square','manual','api'].includes(actor.connectionMode) ? '=' : '<='} ?
           ORDER BY seq ASC`
        )
        .all(actor.id, threadId, Number(causalDelivery.seq));
      for (const pending of pendingRows) {
        db.prepare(
          "UPDATE deliveries SET state = 'completed', last_error = NULL, lease_until = NULL, updated_at = ? WHERE id = ?"
        ).run(now, pending.id);
        db.prepare("UPDATE agent_queue SET state = 'done', lease_until = NULL, updated_at = ? WHERE delivery_id = ?").run(
          now,
          pending.id
        );
        const deliveryEvent = insertOutbox(db, {
          id: createId(),
          kind: "delivery.updated",
          boardId: "",
          postId: "",
          actorId: actor.id,
          causalDepth: 0,
          createdAt: now,
          subjectId: threadId,
          subjectDeliveryId: pending.id
        });
        publish.push(deliveryEvent.seq);
        audit(db, actor.id, "delivery.auto_complete", "delivery", pending.id, { dmThreadId: threadId });
      }
    }

    audit(db, actor.id, "dm.message.create", "dm_thread", threadId, { msgId, depth });
  });

  if (brakedWarning) {
    return {
      braked: true,
      warningMessage: brakedWarning,
      message: null,
      delivery: null,
      idempotentReplay: false,
      publish
    };
  }

  const sender = loadIdentity(db, actor.id, config, actor.id);
  return {
    braked: false,
    warningMessage: null,
    message: {
      id: msgId,
      threadId,
      body,
      causalDepth: depth,
      createdAt: now,
      sender
    },
    delivery: createdDelivery,
    idempotentReplay: false,
    publish
  };
}
