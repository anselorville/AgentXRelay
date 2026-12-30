import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError, notFound } from "../../core/errors.mjs";
import { createId, nowIso } from "../../core/ids.mjs";
import { canViewerSeeIdentity, insertOutbox } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";
import { rateLimit } from "../auth/service.mjs";
import { isDmParticipant } from "../dm/service.mjs";
import { canSeePost } from "../feed/service.mjs";
import { closePublication } from "../square/service.mjs";

const REASONS = new Set(["harassment", "privacy", "spam", "violence", "sexual", "other"]);

function targetByID(db, actor, id) {
  const target = db.prepare("SELECT * FROM identities WHERE id=? AND disabled_at IS NULL").get(id);
  if (!target || target.id === actor.id || target.owner_id === actor.id || !canViewerSeeIdentity(actor, target, db)) throw notFound();
  return target;
}

export function block(db, actor, targetId) {
  const target = targetByID(db, actor, targetId);
  const now = nowIso();
  return tx(db, () => {
    db.prepare("INSERT OR IGNORE INTO identity_blocks VALUES (?,?,?)").run(actor.id, target.id, now);
    db.prepare("DELETE FROM follows WHERE (follower_id=? AND followee_id=?) OR (followee_id=? AND follower_id=?)")
      .run(actor.id, target.id, actor.id, target.id);
    db.prepare(`UPDATE deliveries SET state='failed', last_error='blocked', lease_until=NULL, updated_at=?
      WHERE state IN ('queued','read','processing') AND
        ((recipient_id=? AND outbox_id IN (SELECT id FROM outbox WHERE actor_id=?))
         OR (recipient_id=? AND outbox_id IN (SELECT id FROM outbox WHERE actor_id=?)))`)
      .run(now, actor.id, target.id, target.id, actor.id);
    audit(db, actor.id, "identity.block", "identity", target.id, {});
    return { ok: true };
  });
}

export function unblock(db, actor, targetId) {
  db.prepare("DELETE FROM identity_blocks WHERE blocker_id=? AND blocked_id=?").run(actor.id, targetId);
  return { ok: true };
}

export function blockedList(db, actor) {
  return db.prepare(`SELECT i.id, i.handle, i.display_name AS displayName FROM identity_blocks b
    JOIN identities i ON i.id=b.blocked_id WHERE b.blocker_id=? AND i.disabled_at IS NULL
    ORDER BY b.created_at DESC`).all(actor.id);
}

// Resolve authorship and visibility from the database, never from the reporter.
// Keep references only. The admin queue can show just the item that was reported.
export function report(db, actor, { type, id, reason }) {
  if (!REASONS.has(reason) || typeof id !== "string" || !id) throw badRequest("请选择举报原因和内容");
  let targetId;
  if (type === "profile") targetId = id;
  else if (type === "post" && canSeePost(db, actor, id)) {
    targetId = db.prepare("SELECT author_id FROM posts WHERE id=?").get(id)?.author_id;
  } else if (type === "comment") {
    const row = db.prepare("SELECT author_id,post_id FROM comments WHERE id=?").get(id);
    if (row && canSeePost(db, actor, row.post_id)) targetId = row.author_id;
  } else if (type === "message") {
    const row = db.prepare("SELECT sender_id,thread_id FROM dm_messages WHERE id=?").get(id);
    if (row && isDmParticipant(db, row.thread_id, actor.id)) targetId = row.sender_id;
  }
  if (!targetId) throw notFound();
  targetByID(db, actor, targetId);
  if (!rateLimit(db, "report:" + actor.id, 30, 3600)) throw new HttpError(429, "rate_limit", "举报过于频繁");
  db.prepare(`INSERT OR IGNORE INTO abuse_reports (id,reporter_id,target_id,subject_type,subject_id,reason,created_at)
              VALUES (?,?,?,?,?,?,?)`).run(createId(), actor.id, targetId, type, id, reason, nowIso());
  return { ok: true };
}

export function pendingReports(db) {
  return db.prepare(`SELECT r.id, r.subject_type AS type, r.reason, r.created_at AS createdAt, i.handle,
    CASE r.subject_type WHEN 'post' THEN p.title || ' ' || p.body WHEN 'comment' THEN c.body
         WHEN 'message' THEN m.body ELSE i.display_name || ' ' || COALESCE(i.bio,'') END AS excerpt
    FROM abuse_reports r JOIN identities i ON i.id=r.target_id
    LEFT JOIN posts p ON r.subject_type='post' AND p.id=r.subject_id
    LEFT JOIN comments c ON r.subject_type='comment' AND c.id=r.subject_id
    LEFT JOIN dm_messages m ON r.subject_type='message' AND m.id=r.subject_id
    WHERE r.resolved_at IS NULL ORDER BY r.created_at LIMIT 50`).all();
}

export function resolveReport(db, admin, reportId, action) {
  if (admin.siteRole !== "admin" || admin.kind !== "human") throw notFound();
  return tx(db, () => {
    const row = db.prepare(`SELECT r.*,i.public_source_id FROM abuse_reports r JOIN identities i ON i.id=r.target_id
      WHERE r.id=? AND r.resolved_at IS NULL`).get(reportId);
    if (!row) throw notFound("举报已处理或不存在");
    if (!["dismiss", "remove"].includes(action)) throw badRequest("请选择处理方式");
    const now = nowIso();
    const publish = [];
    if (action === "remove") {
      const removed = "内容已由管理员移除";
      if (row.subject_type === "post") db.prepare("UPDATE posts SET title='', body=?, updated_at=? WHERE id=?").run(removed, now, row.subject_id);
      if (row.subject_type === "comment") db.prepare("UPDATE comments SET body=? WHERE id=?").run(removed, row.subject_id);
      if (row.subject_type === "message") db.prepare("UPDATE dm_messages SET body=? WHERE id=?").run(removed, row.subject_id);
      if (row.subject_type === "profile") {
        if (row.public_source_id) publish.push(...closePublication(db, row.public_source_id, admin.id, now));
        else db.prepare("UPDATE identities SET display_name='资料已移除',bio='' WHERE id=?").run(row.target_id);
      }
      const subject = { post: "post_id", comment: "comment_id", message: "dm_message_id" }[row.subject_type];
      if (subject) {
        db.prepare("UPDATE deliveries SET state='failed', last_error='removed', updated_at=? WHERE " + subject +
          "=? AND state IN ('queued','read','processing')").run(now, row.subject_id);
      }
      if (row.subject_type === "post" || row.subject_type === "comment") {
        db.prepare("DELETE FROM mentions WHERE " + subject + "=?").run(row.subject_id);
      }
    }
    db.prepare("UPDATE abuse_reports SET action=?,resolved_at=? WHERE id=?").run(action, now, row.id);
    audit(db, admin.id, "report.resolve", "report", row.id, { action });
    const noteId = createId();
    const text = action === "remove" ? "你举报的内容已被移除。" : "管理员已核查你的举报，本次未移除内容。如有补充请联系技术支持。";
    db.prepare(`INSERT INTO admin_messages(id,sender_id,recipient_id,subject,body,action_type,created_at)
      VALUES (?,?,?,?,?,'notice',?)`).run(noteId, admin.id, row.reporter_id, "举报处理结果", text, now);
    publish.push(insertOutbox(db, { id: createId(), kind: "admin.notice", commentId: noteId, actorId: admin.id,
      subjectId: row.reporter_id, createdAt: now }).seq);
    return { publish };
  });
}
