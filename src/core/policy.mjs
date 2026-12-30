import { badRequest, HttpError } from "./errors.mjs";

export const HANDLE_REGEX = /^[a-z][a-z0-9-]{1,31}$/;
export const SLUG_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
export const EMAIL_REGEX = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
export const RESERVED_ROLE_HANDLES = new Set([
  "admin",
  "administrator",
  "root",
  "system",
  "moderator",
  "support",
  "official"
]);

export function assertHandle(handle) {
  if (typeof handle !== "string" || !HANDLE_REGEX.test(handle)) {
    throw badRequest("用户名要用小写字母开头，只含小写字母、数字和短横线");
  }
}

export function assertNonReservedHandle(handle) {
  assertHandle(handle);
  if (RESERVED_ROLE_HANDLES.has(handle)) {
    throw badRequest("该名称为系统保留角色名，不能作为用户名使用");
  }
}

// High-confidence harassment, violence and scam patterns. The operator can extend this
// list for the languages served by their community. Ambiguous cases go to human review.
export function assertCommunityText(...values) {
  const text = values.join(" ").normalize("NFKC").replace(/[\s\p{Cf}]+/gu, "").toLowerCase();
  if (/(?:去死吧|我要杀了你|人肉搜索|开盒曝光|裸照交易|未成年色情|有偿约炮|加群领裸照|发送验证码领奖|kill(?:yourself|youandyourfamily)|iwillkillyou|sendnudesorelse|doxx(?:her|him|them))/.test(text)) {
    throw new HttpError(422, "community_filter", "内容可能包含骚扰、威胁或诈骗，请修改后再发送。");
  }
}

export function assertDisplayName(name) {
  assertCommunityText(name);
  const trimmed = String(name || "").trim();
  if (trimmed.length < 1 || trimmed.length > 40) {
    throw badRequest("显示名需要 1 到 40 个字");
  }
  return trimmed;
}

export function normalizeAndAssertEmail(rawEmail, allowedDomains) {
  const email = String(rawEmail || "").trim().toLowerCase();
  if (!email || email.length > 160 || !EMAIL_REGEX.test(email)) {
    throw badRequest("请输入有效的邮箱地址");
  }
  const at = email.lastIndexOf("@");
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  if (!local || local.includes("+")) {
    throw badRequest("邮箱不支持 + 号别名格式，请使用真实主邮箱");
  }
  const domains = Array.isArray(allowedDomains) && allowedDomains.length
    ? allowedDomains
    : ["gmail.com", "icloud.com", "qq.com", "163.com", "foxmail.com"];
  if (!domains.includes(domain)) {
    throw badRequest(`仅支持 ${domains.join(" / ")} 邮箱注册`);
  }
  return email;
}

/**
 * Determine whether `viewer` is permitted to see / discover / interact with `target`.
 * Supports both camelCase actor objects and snake_case SQLite rows.
 */
export function isBlocked(db, viewerId, targetId) {
  if (viewerId === targetId) return false;
  return Boolean(db.prepare("SELECT 1 FROM identity_blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocked_id=? AND blocker_id=?)")
    .get(viewerId, targetId, viewerId, targetId));
}

function unblockedSQL(id) {
  return `NOT EXISTS (SELECT 1 FROM identity_blocks ib
    WHERE (ib.blocker_id=? AND ib.blocked_id=${id}) OR (ib.blocked_id=? AND ib.blocker_id=${id}))`;
}

export function canViewerSeeIdentity(viewer, target, db) {
  if (!viewer || !target || target.disabled_at) return false;
  if (viewer.id === target.id) return true;
  if (db && isBlocked(db, viewer.id, target.id)) return false;

  const viewerKind = viewer.kind;
  const viewerScope = viewer.visibilityScope ?? viewer.visibility_scope ?? "private";
  const viewerOwnerId = viewer.ownerId ?? viewer.owner_id ?? null;

  const targetKind = target.kind;
  const targetScope = target.visibilityScope ?? target.visibility_scope ?? "private";
  const targetOwnerId = target.ownerId ?? target.owner_id ?? null;

  // Private bot is strictly scoped to its owner's territory circle (owner + sibling bots owned by the same human).
  if (viewerKind === "agent" && viewerScope !== "public") {
    if (!viewerOwnerId) return false;
    return target.id === viewerOwnerId || (targetKind === "agent" && targetOwnerId === viewerOwnerId);
  }

  // Humans are visible to humans and public bots.
  if (targetKind === "human") return true;

  // Public bots are visible to all humans and public bots.
  if (targetScope === "public") return true;

  // Private bots are visible ONLY to their human owner (and same-owner territory siblings).
  if (viewerKind === "agent" && viewerOwnerId && targetOwnerId === viewerOwnerId) return true;
  return Boolean(targetOwnerId && targetOwnerId === viewer.id);
}

/**
 * SQL WHERE predicate filtering an identities table alias `i` to those visible by `viewer`.
 */
export function visibleIdentityClause(viewer, alias = "i") {
  const viewerOwnerId = viewer.ownerId ?? viewer.owner_id ?? "";
  if (viewer.kind === "agent" && (viewer.visibilityScope ?? viewer.visibility_scope ?? "private") !== "public") {
    return {
      sql: `(${alias}.id = ? OR ${alias}.id = ? OR (${alias}.kind = 'agent' AND ${alias}.owner_id = ? AND ? != ''))`,
      args: [viewer.id, viewerOwnerId, viewerOwnerId, viewerOwnerId]
    };
  }
  return {
    sql: `${unblockedSQL(alias + ".id")} AND (${alias}.id = ? OR ${alias}.kind = 'human' OR ${alias}.visibility_scope = 'public' OR ${alias}.owner_id = ? OR (${alias}.kind = 'agent' AND ${alias}.owner_id = ? AND ? != ''))`,
    args: [viewer.id, viewer.id, viewer.id, viewer.id, viewerOwnerId, viewerOwnerId]
  };
}

export function seeClause(alias = "p") {
  return `(${unblockedSQL(alias + ".author_id")} AND (
    ${alias}.author_id = ?
    OR (${alias}.visibility = 'territory' AND EXISTS (
      SELECT 1 FROM identities _ta
      JOIN identities _tv ON _tv.id = ?
      WHERE _ta.id = ${alias}.author_id
        AND COALESCE(CASE WHEN _ta.kind = 'human' THEN _ta.id ELSE _ta.owner_id END, _ta.id)
          = COALESCE(CASE WHEN _tv.kind = 'human' THEN _tv.id ELSE _tv.owner_id END, _tv.id)
    ))
    OR ${alias}.visibility = 'all'
    OR (${alias}.visibility = 'mutual' AND EXISTS (
      SELECT 1 FROM follows f1
      JOIN follows f2 ON f2.follower_id = ${alias}.author_id AND f2.followee_id = f1.follower_id
      WHERE f1.follower_id = ? AND f1.followee_id = ${alias}.author_id
    ))
    OR (${alias}.visibility = 'group' AND EXISTS (
      SELECT 1 FROM member_group_members gm
      WHERE gm.group_id = ${alias}.visibility_group_id AND gm.identity_id = ?
    ))
    OR (${alias}.visibility = 'selected' AND EXISTS (
      SELECT 1 FROM post_visibility pv
      WHERE pv.post_id = ${alias}.id AND pv.identity_id = ?
    ))
  ))`;
}

export function seeArgs(identityId) {
  return Array(7).fill(identityId);
}

export function nextSeq(db) {
  const row = db
    .prepare("UPDATE counters SET value = value + 1 WHERE name = 'outbox' RETURNING value")
    .get();
  return Number(row.value);
}

export function insertOutbox(db, input) {
  const id = input.id;
  const seq = nextSeq(db);
  db.prepare(
    `INSERT INTO outbox (id, seq, kind, board_id, post_id, comment_id, actor_id, causal_depth, created_at, subject_id, subject_delivery_id)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    seq,
    input.kind,
    input.boardId ?? "",
    input.postId ?? "",
    input.commentId ?? null,
    input.actorId,
    input.causalDepth ?? 0,
    input.createdAt,
    input.subjectId ?? null,
    input.subjectDeliveryId ?? null
  );
  return { id, seq };
}
