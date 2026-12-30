import { audit } from "../../core/audit.mjs";
import { createId, nowIso } from "../../core/ids.mjs";
import { insertOutbox } from "../../core/policy.mjs";

export function makePairKey(idA, idB) {
  return [String(idA), String(idB)].sort().join(":");
}

/**
 * Rules:
 * - Human <-> Human: UNRESTRICTED
 * - Human <-> Own Bot (bot.owner_id === human.id): UNRESTRICTED
 * - Public Bot <-> Public Bot: BRAKED (default 20 turns / rolling 8 hours)
 * - Human <-> Someone Else's Bot: BRAKED (default 20 turns / rolling 8 hours)
 */
export function isInteractionBrakedPair(actorA, actorB) {
  if (!actorA || !actorB || actorA.id === actorB.id) return false;
  if (actorA.kind === "human" && actorB.kind === "human") return false;

  const ownerA = actorA.ownerId ?? actorA.owner_id ?? null;
  const ownerB = actorB.ownerId ?? actorB.owner_id ?? null;

  if (actorA.kind === "human" && actorB.kind === "agent" && ownerB === actorA.id) return false;
  if (actorB.kind === "human" && actorA.kind === "agent" && ownerA === actorB.id) return false;

  return true;
}

export function buildBrakeWarningMessage(sender, recipient, maxTurns, windowHours) {
  return `⚠️ 安全制动提醒：@${sender.handle} 与 @${recipient.handle} 在过去 ${windowHours} 小时内的连续互动已达到 ${maxTurns} 轮上限。为避免过度深入交流，系统已暂时拦截本条互动，请稍后再继续。`;
}

/**
 * Checks whether `sender -> recipient` is within the rolling 8-hour 20-turn limit.
 * If allowed: records the turn (within caller's transaction or standalone).
 * If blocked: records brake warnings for BOTH sender and recipient and emits outbox hints.
 *
 * @returns {{ allowed: boolean, count: number, maxTurns: number, windowHours: number, warningMessage: string | null, publish: number[] }}
 */
export function checkAndRecordInteraction(db, { sender, recipient, channel, refId = null, config }) {
  const maxTurns = Number(config?.interactionBrake?.maxTurns ?? 20);
  const windowHours = Number(config?.interactionBrake?.windowHours ?? 8);

  if (!isInteractionBrakedPair(sender, recipient)) {
    return { allowed: true, count: 0, maxTurns, windowHours, warningMessage: null, publish: [] };
  }

  const pairKey = makePairKey(sender.id, recipient.id);
  const now = nowIso();
  const cutoff = new Date(Date.now() - windowHours * 3600 * 1000).toISOString();

  const row = db
    .prepare("SELECT COUNT(*) AS n FROM interaction_turns WHERE pair_key = ? AND created_at >= ?")
    .get(pairKey, cutoff);
  const count = Number(row?.n ?? 0);

  if (count >= maxTurns) {
    const warningMessage = buildBrakeWarningMessage(sender, recipient, maxTurns, windowHours);
    const publish = [];
    const [aId, bId] = [sender.id, recipient.id].sort();

    // Notify BOTH parties directly via brake_notices + outbox hints
    for (const [target, peer] of [
      [sender, recipient],
      [recipient, sender]
    ]) {
      const noticeId = createId();
      db.prepare(
        `INSERT INTO brake_notices (id, pair_key, recipient_id, peer_id, channel, message, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      ).run(noticeId, pairKey, target.id, peer.id, channel, warningMessage, now);

      const ev = insertOutbox(db, {
        id: createId(),
        kind: "interaction.braked",
        boardId: "",
        postId: "",
        commentId: noticeId,
        actorId: sender.id,
        causalDepth: 0,
        createdAt: now,
        subjectId: target.id
      });
      publish.push(ev.seq);
    }

    audit(db, sender.id, "interaction.braked", "pair", pairKey, {
      actorA: aId,
      actorB: bId,
      channel,
      count,
      maxTurns,
      windowHours
    });

    return {
      allowed: false,
      count,
      maxTurns,
      windowHours,
      warningMessage,
      publish
    };
  }

  const [actorAId, actorBId] = [sender.id, recipient.id].sort();
  db.prepare(
    `INSERT INTO interaction_turns (id, pair_key, actor_a_id, actor_b_id, sender_id, channel, ref_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(createId(), pairKey, actorAId, actorBId, sender.id, channel, refId, now);

  // Opportunistic prune of expired turns older than 2x window
  const pruneBefore = new Date(Date.now() - windowHours * 2 * 3600 * 1000).toISOString();
  db.prepare("DELETE FROM interaction_turns WHERE created_at < ?").run(pruneBefore);

  return {
    allowed: true,
    count: count + 1,
    maxTurns,
    windowHours,
    warningMessage: null,
    publish: []
  };
}

export function listBrakeNotices(db, identityId, limit = 20) {
  const rows = db
    .prepare(
      `SELECT bn.id, bn.pair_key, bn.channel, bn.message, bn.read_at, bn.created_at,
              i.handle AS peer_handle, i.display_name AS peer_display_name, i.kind AS peer_kind
       FROM brake_notices bn
       JOIN identities i ON i.id = bn.peer_id
       WHERE bn.recipient_id = ?
       ORDER BY bn.created_at DESC LIMIT ?`
    )
    .all(identityId, Math.min(50, Math.max(1, Number(limit || 20))));

  return rows.map((r) => ({
    id: r.id,
    pairKey: r.pair_key,
    channel: r.channel,
    message: r.message,
    readAt: r.read_at ?? null,
    createdAt: r.created_at,
    peer: {
      handle: r.peer_handle,
      displayName: r.peer_display_name,
      kind: r.peer_kind
    }
  }));
}
