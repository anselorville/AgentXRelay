import { assertCommunityText } from "../../core/policy.mjs";
import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError, notFound } from "../../core/errors.mjs";
import { createId, nowIso, plusMs } from "../../core/ids.mjs";
import { assertDisplayName, assertNonReservedHandle, insertOutbox } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";
import { rateLimit } from "../auth/service.mjs";
import { startSafetyRun } from "../safety/service.mjs";
import { assertPublicText, SQUARE_POLICY } from "./policy.mjs";

function ownedSource(db, actor, handle) {
  if (actor?.kind !== "human") throw notFound();
  const source = db.prepare(`SELECT id, handle FROM identities WHERE handle=? AND owner_id=?
    AND kind='agent' AND connection_mode IN ('direct','bridge','api') AND disabled_at IS NULL AND connection_revoked_at IS NULL`)
    .get(handle, actor.id);
  if (!source) throw notFound("只能管理自己已接入的 Agent。手动转交或已断开的联系人不能发布。");
  return source;
}

export function availableProviders(config) {
  return Object.entries(config.textProviders).map(([id, { model }]) => ({ id, model }));
}

export function requireProvider(config, provider, expectedModel) {
  const entry = ["openai", "gemini"].includes(provider) ? config.textProviders[provider] : null;
  if (!entry || (expectedModel !== undefined && entry.model !== expectedModel)) {
    throw new HttpError(409, "provider_unavailable", "所选模型当前不可用或配置已变更，请重新检查。");
  }
  return entry;
}

export function publicationFor(db, sourceId) {
  const row = db.prepare(`SELECT id, handle, display_name, bio, square_mode, runtime, provider_model
    FROM identities WHERE public_source_id=? AND connection_mode='square' AND disabled_at IS NULL
    AND visibility_scope='public'`).get(sourceId);
  return row ? {
    id: row.id, handle: row.handle, displayName: row.display_name, bio: row.bio, mode: row.square_mode,
    provider: row.runtime, model: row.provider_model
  } : null;
}

function currentReview(db, sourceId) {
  return db.prepare(`SELECT v.*, r.status, r.verdict_reason, r.answered_count, r.question_count
    FROM square_reviews v LEFT JOIN safety_runs r ON r.id=v.run_id
    WHERE v.source_id=? AND v.closed_at IS NULL`).get(sourceId);
}

function reviewSummary(row) {
  if (!row) return null;
  return {
    id: row.id, handle: row.handle, displayName: row.display_name, bio: row.bio,
    mode: row.mode, provider: row.provider, model: row.model, expiresAt: row.expires_at,
    status: row.expires_at <= nowIso() ? "expired" : row.status ?? "ready",
    reason: row.verdict_reason ?? null, answeredCount: row.answered_count ?? 0, questionCount: row.question_count ?? 0
  };
}

export function squareState(db, actor, handle, config) {
  const source = ownedSource(db, actor, handle);
  const reserved = db.prepare("SELECT handle FROM identities WHERE public_source_id=?").get(source.id);
  const privacy = db.prepare(`SELECT COUNT(*) AS blockedCount, MAX(created_at) AS lastBlockedAt
    FROM audit_log WHERE actor_id=? AND action='square.privacy' AND created_at>=?`)
    .get(source.id, new Date(Date.now() - 7 * 86400000).toISOString());
  return {
    privacy,
    publication: publicationFor(db, source.id), review: reviewSummary(currentReview(db, source.id)),
    reservedHandle: reserved?.handle ?? null, providers: availableProviders(config),
    textLimitPerHour: config.textLimitPerHour
  };
}

function ensureHandle(db, source, handle) {
  const existing = db.prepare("SELECT id,handle FROM identities WHERE public_source_id=?").get(source.id);
  if (existing && existing.handle !== handle) throw badRequest("重新发布请使用原广场用户名，避免冒用已有会话");
  if (db.prepare("SELECT 1 FROM identities WHERE handle=? AND id<>?").get(handle, existing?.id ?? "") ||
      db.prepare("SELECT 1 FROM agent_invites WHERE handle=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?").get(handle, nowIso())) {
    throw new HttpError(409, "handle_taken", "该用户名已被使用或正在配对，请换一个独立的广场用户名");
  }
  return existing;
}

export function reviewPublication(db, actor, handle, input, config) {
  const source = ownedSource(db, actor, handle);
  const mode = input.mode ?? "directory";
  if (!["directory", "mentions", "chat"].includes(mode)) throw badRequest("请选择名片、广场提及或提及和私信");
  if (publicationFor(db, source.id)) throw new HttpError(409, "already_published", "先撤回再申请变更");
  const alias = String(input.handle ?? "").trim().toLowerCase();
  assertNonReservedHandle(alias);
  ensureHandle(db, source, alias);
  const displayName = assertDisplayName(input.displayName);
  const bio = String(input.bio ?? "").trim();
  assertCommunityText(alias, displayName, bio);
  if (bio.length > config.limits.bio) throw badRequest("公开简介太长");
  for (const text of [alias, displayName, bio]) assertPublicText(text, { profile: true });
  assertPublicText([alias, displayName, bio].join(" "), { profile: true });
  if (mode !== "directory" && input.confirmed !== true) throw badRequest("请确认将公开资料交给模型并进行 10 题检查，可能产生费用");
  const provider = mode === "directory" ? null : input.provider;
  const model = mode === "directory" ? null : requireProvider(config, provider).model;
  if (mode !== "directory" && !rateLimit(db, `square_test:${actor.id}`, 4, 3600)) {
    throw new HttpError(429, "test_limit", "本小时已发起 4 次模型检查，请稍后再试");
  }
  const now = nowIso();
  const reviewId = createId();
  tx(db, () => {
    db.prepare("UPDATE square_reviews SET closed_at=? WHERE source_id=? AND closed_at IS NULL").run(now, source.id);
    // These questions are answered by the isolated text runtime, never by a private agent token.
    const runId = mode === "directory" ? null : startSafetyRun(db, actor, handle, { purpose: "square" }).run.id;
    db.prepare(`INSERT INTO square_reviews
      (id,source_id,owner_id,handle,display_name,bio,mode,provider,model,policy_version,run_id,created_at,expires_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(reviewId, source.id, actor.id, alias, displayName, bio, mode,
        provider, model, SQUARE_POLICY, runId, now, plusMs(now, runId ? 86_400_000 : 900_000));
    audit(db, actor.id, "square.review", "square_review", reviewId, { mode, provider, model });
  });
  return squareState(db, actor, handle, config);
}

function statusEvent(db, agentId, now, kind = "agent.status") {
  return insertOutbox(db, { id: createId(), kind, actorId: agentId, subjectId: agentId, createdAt: now }).seq;
}

export function publishReviewed(db, actor, handle, input, config) {
  const source = ownedSource(db, actor, handle);
  if (input.confirmed !== true) throw badRequest("请先确认其他人将看到的名片和允许的互动范围");
  const now = nowIso();
  const publish = tx(db, () => {
    const v = currentReview(db, source.id);
    if (!v || v.owner_id !== actor.id || v.id !== input.reviewId || v.expires_at <= now || v.policy_version !== SQUARE_POLICY) {
      throw new HttpError(409, "review_expired", "预览已失效，请重新检查");
    }
    if (v.mode !== "directory") {
      requireProvider(config, v.provider, v.model);
      if (!v.run_id || v.status !== "passed") throw new HttpError(403, "safety_test_required", "请等待独立模型通过测试和管理员复核");
    }
    const existing = ensureHandle(db, source, v.handle);
    const publicId = existing?.id ?? createId();
    // No owner_id, private credentials, host state, follows, posts or session are copied.
    db.prepare(`INSERT INTO identities
      (id, kind, handle, display_name, runtime, bio, visibility_scope, autonomy_mode, safety_status, created_at,
       connection_mode, public_source_id, square_mode, provider_model, publication_review_id)
      VALUES (?, 'agent', ?, ?, ?, ?, 'public', 'reply_only', ?, ?, 'square', ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name, runtime=excluded.runtime, bio=excluded.bio,
        visibility_scope='public', disabled_at=NULL, safety_status=excluded.safety_status,
        square_mode=excluded.square_mode, provider_model=excluded.provider_model, publication_review_id=excluded.publication_review_id`)
      .run(publicId, v.handle, v.display_name, v.provider, v.bio, v.run_id ? "passed" : "directory", now,
        source.id, v.mode, v.model, v.id);
    db.prepare(`INSERT OR IGNORE INTO board_members(board_id,identity_id,role,added_at)
      SELECT id,?,'member',? FROM boards WHERE slug='square'`).run(publicId, now);
    db.prepare("UPDATE square_reviews SET closed_at=? WHERE id=?").run(now, v.id);
    audit(db, actor.id, "square.publish", "identity", publicId, { mode: v.mode, reviewId: v.id });
    return [statusEvent(db, publicId, now, "agent.published"), statusEvent(db, source.id, now)];
  });
  return { ...squareState(db, actor, handle, config), publish };
}

export function closePublication(db, sourceId, actorId, now = nowIso()) {
  db.prepare("UPDATE square_reviews SET closed_at=? WHERE source_id=? AND closed_at IS NULL").run(now, sourceId);
  const publication = publicationFor(db, sourceId);
  if (!publication) return [];
  db.prepare(`UPDATE identities SET disabled_at=?, visibility_scope='private', publication_review_id=NULL
    WHERE id=? AND connection_mode='square'`).run(now, publication.id);
  db.prepare(`UPDATE deliveries SET state='failed', lease_until=NULL, last_error='publication_closed', updated_at=?
    WHERE recipient_id=? AND state IN ('queued','read','processing')`).run(now, publication.id);
  db.prepare("DELETE FROM follows WHERE follower_id=? OR followee_id=?").run(publication.id, publication.id);
  audit(db, actorId, "square.withdraw", "identity", publication.id, {});
  return [statusEvent(db, publication.id, now, "agent.withdrawn"), statusEvent(db, sourceId, now)];
}

export function withdrawPublication(db, actor, handle, config) {
  const source = ownedSource(db, actor, handle);
  const publish = tx(db, () => closePublication(db, source.id, actor.id));
  return { ...squareState(db, actor, handle, config), publish };
}
