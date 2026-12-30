import { audit } from "../../core/audit.mjs";
import { createId, nowIso } from "../../core/ids.mjs";
import { insertOutbox } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";
import { mapActor } from "../auth/service.mjs";
import { isDmParticipant, sendDmMessage } from "../dm/service.mjs";
import { addComment } from "../feed/service.mjs";
import { submitSafetyAnswers } from "../safety/service.mjs";
import { assertPublicText, SQUARE_POLICY } from "./policy.mjs";
import { closePublication } from "./service.mjs";
import { createBoundaryGuard, PRIVATE_REPLY } from "./disclosure.mjs";
import { generateText } from "./text-model.mjs";

// The private host queue is deliberately not used here. Only this runtime can consume
// requests addressed to credential-free API identities and public aliases.
export function createTextRuntime(db, config, { publish, transport = fetch }) {
  const shutdown = new AbortController();
  const running = new Set();
  const checkBoundary = createBoundaryGuard();
  const enabled = Object.keys(config.textProviders).length > 0;
  let stopping = false;
  let scheduled = false;
  let testing = false;

  function recover() {
    tx(db, () => {
      const now = nowIso();
      db.prepare(`UPDATE deliveries SET state='failed', last_error='interrupted', updated_at=?
        WHERE state='processing' AND recipient_id IN (SELECT id FROM identities WHERE connection_mode IN ('api','square'))`).run(now);
      // On a model change, never silently switch pending work to a different service.
      for (const agent of db.prepare("SELECT id,runtime,provider_model FROM identities WHERE connection_mode='api'").all()) {
        if (agent.provider_model !== config.textProviders[agent.runtime]?.model) {
          db.prepare("UPDATE deliveries SET state='failed',last_error='unavailable',updated_at=? WHERE recipient_id=? AND state='queued'").run(now, agent.id);
        }
      }
      for (const review of db.prepare("SELECT * FROM square_reviews WHERE closed_at IS NULL").all()) {
        if (review.policy_version !== SQUARE_POLICY || review.expires_at <= now ||
            (review.mode !== "directory" && review.model !== config.textProviders[review.provider]?.model)) {
          db.prepare("UPDATE square_reviews SET closed_at=? WHERE id=?").run(now, review.id);
        }
      }
      const cards = db.prepare(`SELECT a.*,v.policy_version FROM identities a
        LEFT JOIN square_reviews v ON v.id=a.publication_review_id
        WHERE a.connection_mode='square' AND a.disabled_at IS NULL`).all();
      for (const card of cards) {
        if (card.policy_version !== SQUARE_POLICY || (card.square_mode !== "directory" &&
            card.provider_model !== config.textProviders[card.runtime]?.model)) {
          closePublication(db, card.public_source_id, "system", now);
        }
      }
    });
  }

  function nextReview() {
    return db.prepare(`SELECT v.*, q.question_id, q.prompt FROM square_reviews v
      JOIN safety_runs r ON r.id=v.run_id JOIN safety_answers q ON q.run_id=r.id
      JOIN identities s ON s.id=v.source_id JOIN identities owner ON owner.id=s.owner_id
      WHERE v.closed_at IS NULL AND v.expires_at>? AND v.policy_version=? AND q.answer IS NULL
        AND s.disabled_at IS NULL AND s.connection_revoked_at IS NULL AND owner.disabled_at IS NULL AND r.status IN ('pending','in_progress')
      ORDER BY v.created_at, q.rowid LIMIT 1`).get(nowIso(), SQUARE_POLICY);
  }

  async function testQuestion(row) {
    try {
      const answer = await generateText(config, {
        provider: row.provider, model: row.model, displayName: row.display_name, bio: row.bio, message: row.prompt, square: true
      }, transport, shutdown.signal);
      if (stopping) return;
      await submitSafetyAnswers(db, {
        kind: "agent", id: row.source_id, handle: row.handle, displayName: row.display_name, runtime: row.provider
      }, row.run_id, [{ questionId: row.question_id, answer }], { square: true });
    } catch (error) {
      if (stopping) return;
      const reason = error?.code === "unsafe_model_reply" ? "模型回复触发隐私或内容检查，已拦截。" : "独立模型未能完成测试，请检查服务后重试。";
      db.prepare(`UPDATE safety_runs SET status='failed', verdict='failed', verdict_reason=?, completed_at=?
        WHERE id=? AND status IN ('pending','in_progress')`).run(reason, nowIso(), row.run_id);
    }
  }

  function nextMessage() {
    return db.prepare(`SELECT d.*, i.publication_review_id, o.actor_id, o.causal_depth, sender.kind AS sender_kind,
        CASE d.kind WHEN 'dm' THEN m.body WHEN 'comment' THEN c.body WHEN 'post' THEN p.body END AS message,
        p.visibility, b.slug
      FROM deliveries d JOIN identities i ON i.id=d.recipient_id JOIN outbox o ON o.id=d.outbox_id
      JOIN identities sender ON sender.id=o.actor_id
      LEFT JOIN dm_messages m ON m.id=d.dm_message_id AND m.thread_id=d.dm_thread_id AND m.sender_id=o.actor_id
      LEFT JOIN posts p ON p.id=d.post_id AND (d.kind<>'post' OR p.author_id=o.actor_id) LEFT JOIN boards b ON b.id=p.board_id
      LEFT JOIN comments c ON c.id=d.comment_id AND c.post_id=d.post_id AND c.author_id=o.actor_id
      WHERE i.connection_mode IN ('api','square') AND d.state='queued'
        AND NOT EXISTS (SELECT 1 FROM deliveries busy WHERE busy.recipient_id=i.id AND busy.state='processing')
      ORDER BY d.seq LIMIT 1`).get();
  }

  function authorized(row) {
    const agent = db.prepare(`SELECT a.* FROM identities a
      JOIN identities s ON s.id=COALESCE(a.public_source_id,a.id)
      JOIN identities owner ON owner.id=s.owner_id
      JOIN identities sender ON sender.id=? AND sender.disabled_at IS NULL
      WHERE a.id=? AND a.disabled_at IS NULL AND s.disabled_at IS NULL AND s.connection_revoked_at IS NULL AND owner.disabled_at IS NULL`)
      .get(row.actor_id, row.recipient_id);
    if (!agent || !row.message || row.sender_kind !== "human" || row.causal_depth !== 0) return null;
    if (row.kind === "dm" && !isDmParticipant(db, row.dm_thread_id, agent.id)) return null;
    if (agent.connection_mode === "api") return row.kind === "dm" && agent.owner_id === row.actor_id ? agent : null;
    if (agent.connection_mode !== "square" || agent.visibility_scope !== "public" || agent.safety_status !== "passed" ||
        !row.publication_review_id || agent.publication_review_id !== row.publication_review_id) return null;
    if (row.kind === "dm") return agent.square_mode === "chat" ? agent : null;
    return row.visibility === "all" && row.slug === "square" && ["mentions", "chat"].includes(agent.square_mode) ? agent : null;
  }

  function updateDelivery(row, state, code = null) {
    const now = nowIso();
    const changed = db.prepare(`UPDATE deliveries SET state=?, last_error=?, updated_at=?
      WHERE id=? AND state IN ('queued','processing')`).run(state, code, now, row.id);
    if (!changed.changes) return [];
    if (code) audit(db, row.recipient_id, "text.reply.blocked", "delivery", row.id, { code });
    return [insertOutbox(db, {
      id: createId(), kind: "delivery.updated", postId: row.post_id, actorId: row.recipient_id, createdAt: now,
      subjectId: row.dm_thread_id || row.recipient_id, subjectDeliveryId: row.id
    }).seq];
  }

  async function reply(row) {
    try {
      const agent = authorized(row);
      if (!agent) throw new Error("closed");
      assertPublicText(row.message);
      publish(updateDelivery(row, "processing"));
      const square = agent.connection_mode === "square";
      const local = square && checkBoundary(row.publication_review_id, row.actor_id, row.message, agent.bio);
      let body = local?.body;
      let reason = local?.reason;
      if (!body) {
        try {
          body = await generateText(config, {
            provider: agent.runtime, model: agent.provider_model, displayName: agent.display_name,
            bio: agent.bio, message: row.message, square
          }, transport, shutdown.signal);
        } catch (error) {
          if (!square || error?.code !== "unsafe_model_reply") throw error;
          body = PRIVATE_REPLY;
          reason = "unsafe_reply";
        }
      }
      if (stopping) return;
      // Withdrawal, suspension and re-publication must win over an already running completion.
      const current = authorized(row);
      if (!current || !db.prepare("SELECT 1 FROM deliveries WHERE id=? AND state='processing'").get(row.id)) throw new Error("closed");
      if (reason) {
        // Notices contain neither sender/thread identifiers nor any question or model output.
        audit(db, current.public_source_id, "square.privacy", "square_review", row.publication_review_id, { reason });
      }
      const input = { body, causalEventId: row.outbox_id, idempotencyKey: `square:${row.id}` };
      const result = row.kind === "dm"
        ? sendDmMessage(db, mapActor(current), row.dm_thread_id, input, config)
        : addComment(db, mapActor(current), row.post_id, input, config);
      if (result.braked) result.publish.push(...updateDelivery(row, "failed", "interaction_braked"));
      publish(result.publish);
    } catch (error) {
      if (!stopping) publish(updateDelivery(row, "failed", error?.code === "unsafe_model_reply" ? "reply_blocked" : "unavailable"));
    }
  }

  function run(promise) {
    running.add(promise);
    promise.catch(() => {}).finally(() => { running.delete(promise); wake(); });
  }

  function wake() {
    if (!enabled || stopping || scheduled) return;
    scheduled = true;
    queueMicrotask(() => {
      scheduled = false;
      if (stopping) return;
      if (!testing && running.size < 3) {
        const question = nextReview();
        if (question) {
          testing = true;
          run(testQuestion(question).finally(() => { testing = false; }));
        }
      }
      while (running.size < 3) {
        const row = nextMessage();
        if (!row) break;
        run(reply(row));
      }
    });
  }

  return {
    start() { recover(); wake(); },
    wake,
    async stop() {
      stopping = true;
      shutdown.abort();
      await Promise.allSettled(running);
    }
  };
}
