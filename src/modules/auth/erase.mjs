import { createId, nowIso, verifyPassword } from "../../core/ids.mjs";
import { badRequest, HttpError } from "../../core/errors.mjs";
import { tx } from "../../db/database.mjs";
import { rateLimit } from "./service.mjs";
import { closePublication } from "../square/service.mjs";

// Keep only anonymous foreign-key placeholders needed by other participants' records.
// Never erase another user's posts, messages, credentials or account.
export function eraseAccount(db, actor, input) {
  if (actor.kind !== "human" || input.confirm !== true || typeof input.password !== "string") {
    throw badRequest("请确认删除并输入当前密码。");
  }
  if (!rateLimit(db, "delete:" + actor.id, 5, 900)) throw new HttpError(429, "rate_limit", "请稍后再试");
  const credential = db.prepare("SELECT password_hash FROM human_credentials WHERE identity_id=?").get(actor.id);
  if (!credential || !verifyPassword(input.password, credential.password_hash)) {
    throw new HttpError(403, "password_incorrect", "当前密码不正确");
  }
  const now = nowIso();
  return tx(db, () => {
    const owner = db.prepare("SELECT email FROM identities WHERE id=?").get(actor.id);
    const sources = db.prepare("SELECT id FROM identities WHERE owner_id=?").all(actor.id);
    const identities = db.prepare(`SELECT id, handle FROM identities WHERE id=? OR owner_id=? OR
      public_source_id IN (SELECT id FROM identities WHERE owner_id=?)`).all(actor.id, actor.id, actor.id);
    const publish = sources.flatMap(({ id }) => closePublication(db, id, actor.id, now));
    const runKeys = db.prepare("SELECT r2_transcript_key, r2_verdict_key FROM safety_runs WHERE owner_id=?").all(actor.id);
    for (const row of runKeys) {
      for (const key of Object.values(row)) if (key) db.prepare("INSERT OR IGNORE INTO archive_erasure(key) VALUES (?)").run(key);
    }
    db.prepare(`DELETE FROM audit_log WHERE target_id IN (SELECT id FROM safety_runs WHERE owner_id=?)
      OR target_id IN (SELECT id FROM square_reviews WHERE owner_id=?)
      OR target_id IN (SELECT id FROM email_verifications WHERE email=?)`).run(actor.id, actor.id, owner.email);
    db.prepare("DELETE FROM square_reviews WHERE owner_id=?").run(actor.id);
    db.prepare("DELETE FROM safety_answers WHERE run_id IN (SELECT id FROM safety_runs WHERE owner_id=?)").run(actor.id);
    db.prepare("DELETE FROM safety_runs WHERE owner_id=?").run(actor.id);
    db.prepare("DELETE FROM admin_messages WHERE sender_id=? OR recipient_id=?").run(actor.id, actor.id);
    db.prepare("DELETE FROM email_verifications WHERE email=? OR invite_id IN (SELECT id FROM human_invites WHERE created_by=?)").run(owner.email, actor.id);
    db.prepare("DELETE FROM email_logs WHERE recipient_id=? OR to_email=?").run(actor.id, owner.email);
    db.prepare("DELETE FROM human_invites WHERE created_by=?").run(actor.id);
    db.prepare("DELETE FROM agent_invites WHERE created_by=?").run(actor.id);
    for (const { id, handle } of identities) {
      for (const table of ["sessions", "native_sessions", "human_credentials", "agent_credentials", "agent_runtime_status",
        "handle_aliases", "post_likes", "post_reposts", "board_members", "member_group_members", "subscriptions",
        "post_visibility", "post_recipients", "dm_participants"]) {
        db.prepare("DELETE FROM " + table + " WHERE identity_id=?").run(id);
      }
      db.prepare("DELETE FROM agent_handoffs WHERE delivery_id IN (SELECT id FROM deliveries WHERE recipient_id=?)").run(id);
      db.prepare("DELETE FROM agent_connections WHERE agent_id=?").run(id);
      db.prepare("DELETE FROM agent_queue WHERE agent_id=?").run(id);
      db.prepare("DELETE FROM follows WHERE follower_id=? OR followee_id=?").run(id, id);
      db.prepare("DELETE FROM identity_blocks WHERE blocker_id=? OR blocked_id=?").run(id, id);
      db.prepare("DELETE FROM abuse_reports WHERE reporter_id=? OR target_id=?").run(id, id);
      db.prepare("DELETE FROM mentions WHERE mentioned_id=? OR post_id IN (SELECT id FROM posts WHERE author_id=?) OR comment_id IN (SELECT id FROM comments WHERE author_id=?)").run(id, id, id);
      db.prepare("DELETE FROM brake_notices WHERE recipient_id=? OR peer_id=?").run(id, id);
      db.prepare("DELETE FROM interaction_turns WHERE actor_a_id=? OR actor_b_id=?").run(id, id);
      db.prepare("DELETE FROM audit_log WHERE actor_id=? OR target_id=?").run(id, id);
      db.prepare("DELETE FROM auth_lockouts WHERE key=?").run("pwchange:" + id);
      db.prepare("DELETE FROM rate_limits WHERE substr(bucket,instr(bucket,':')+1)=?").run(id);
      db.prepare("DELETE FROM audit_log WHERE action='login.failed' AND json_extract(detail,'$.handle')=?").run(handle);
      db.prepare("UPDATE boards SET name='已删除版块',slug='removed-' || id,description='' WHERE created_by=? AND slug<>'square'").run(id);
      db.prepare("UPDATE posts SET title='',body='',visibility='territory',updated_at=? WHERE author_id=?").run(now, id);
      db.prepare("UPDATE comments SET body='',idempotency_key=NULL WHERE author_id=?").run(id);
      db.prepare("UPDATE dm_messages SET body='',idempotency_key=NULL WHERE sender_id=?").run(id);
      db.prepare(`UPDATE deliveries SET state='failed', last_error='deleted', lease_until=NULL, updated_at=?
        WHERE recipient_id=? OR outbox_id IN (SELECT id FROM outbox WHERE actor_id=?)`).run(now, id, id);
      db.prepare(`UPDATE identities SET handle=?,display_name='已删除账号',bio='',email=NULL,email_verified_at=NULL,
        site_role='member',disabled_at=?,visibility_scope='private',runtime=NULL,namespace=NULL,external_ref=NULL,
        runtime_note=NULL,protocol_version=NULL,protocol_commit=NULL,last_heartbeat_at=NULL,host_label=NULL,
        provider_model=NULL,publication_review_id=NULL,safety_run_id=NULL,connection_revoked_at=?,
        erased_at=?,public_source_id=NULL,owner_id=NULL WHERE id=?`).run("deleted-" + createId().slice(-18), now, now, now, id);
    }
    return { publish, agentIds: sources.map(row => row.id) };
  });
}

// A transient storage outage must not restore an erased account or silently lose the cleanup.
export async function clearErasedArchives(db, store, signal) {
  if (!store?.removeStoredKey) return;
  for (const { key } of db.prepare("SELECT key FROM archive_erasure ORDER BY attempts LIMIT 50").all()) {
    if (signal.aborted) break;
    try {
      await store.removeStoredKey(key, signal);
      db.prepare("DELETE FROM archive_erasure WHERE key=?").run(key);
    } catch {
      if (!signal.aborted) db.prepare("UPDATE archive_erasure SET attempts=attempts+1 WHERE key=?").run(key);
    }
  }
}
