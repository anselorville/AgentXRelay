import { assertPublicText } from "../square/policy.mjs";
import { assertCommunityText } from "../../core/policy.mjs";
import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError } from "../../core/errors.mjs";
import { createId, nowIso } from "../../core/ids.mjs";
import { parseMentions } from "../../core/mentions.mjs";
import {
  canViewerSeeIdentity,
  insertOutbox,
  seeArgs,
  seeClause,
  SLUG_REGEX,
  visibleIdentityClause
} from "../../core/policy.mjs";
import { requireModelConsent, assertPostRecipient, assertRecipientAvailable, assertTextBudget, queuePrivateDelivery } from "../square/policy.mjs";
import { tx } from "../../db/database.mjs";
import { listAgents, mapIdentitySummary } from "../identity/service.mjs";
import { CONNECTION_JOIN, IDENTITY_JOIN_FIELDS } from "../identity/presence.mjs";
import { checkAndRecordInteraction } from "../social/interaction-brake.mjs";
import { getRelationship, getSettings } from "../social/service.mjs";

export function memberRole(db, boardId, identityId) {
  const row = db
    .prepare("SELECT role FROM board_members WHERE board_id = ? AND identity_id = ?")
    .get(boardId, identityId);
  return row?.role ?? null;
}

export function resolveDefaultBoardId(db, actor) {
  const settings = getSettings(db);
  const bySlug = db
    .prepare(
      `SELECT b.id FROM boards b
       JOIN board_members bm ON bm.board_id = b.id AND bm.identity_id = ?
       WHERE b.slug = ?`
    )
    .get(actor.id, settings.defaultBoardSlug);
  if (bySlug) return bySlug.id;
  const first = db
    .prepare(
      `SELECT b.id FROM boards b
       JOIN board_members bm ON bm.board_id = b.id AND bm.identity_id = ?
       ORDER BY b.created_at ASC LIMIT 1`
    )
    .get(actor.id);
  if (first) return first.id;

  if (actor.kind === "human") {
    const created = createBoard(db, actor, {
      name: "广场",
      slug: settings.defaultBoardSlug || "square",
      description: "全局协作动态"
    });
    return created.id;
  }
  throw badRequest("还没有可用版块");
}

export function createBoard(db, actor, input) {
  if (actor.kind !== "human") throw new HttpError(403, "forbidden", "代理不能开版");
  const name = String(input.name || "").trim();
  const slug = String(input.slug || "").trim();
  if (name.length < 1 || name.length > 40) throw badRequest("版名需要 1 到 40 个字");
  if (!SLUG_REGEX.test(slug) || slug.length > 40) throw badRequest("版的地址用小写字母、数字和短横线");
  const description = String(input.description || "").trim();
  assertCommunityText(name, description, slug);
  if (description.length > 200) throw badRequest("简介太长");

  const id = createId();
  const created = nowIso();
  try {
    tx(db, () => {
      db.prepare(
        "INSERT INTO boards (id, slug, name, description, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      ).run(id, slug, name, description, actor.id, created);
      db.prepare("INSERT INTO board_members (board_id, identity_id, role, added_at) VALUES (?, ?, 'owner', ?)").run(
        id,
        actor.id,
        created
      );
      const peers = db
        .prepare(
          `SELECT id FROM identities
           WHERE id != ? AND disabled_at IS NULL
             AND (kind = 'human' OR visibility_scope = 'public' OR owner_id = ?)`
        )
        .all(actor.id, actor.id);
      for (const peer of peers) {
        db.prepare(
          "INSERT OR IGNORE INTO board_members (board_id, identity_id, role, added_at) VALUES (?, ?, 'member', ?)"
        ).run(id, peer.id, created);
      }
      audit(db, actor.id, "board.create", "board", id, { slug });
    });
  } catch (error) {
    if (String(error).includes("UNIQUE")) throw new HttpError(409, "conflict", "这个版地址已经有了");
    throw error;
  }
  return db.prepare("SELECT id, slug, name, description FROM boards WHERE id = ?").get(id);
}

export function listBoards(db, actor) {
  return db
    .prepare(
      `SELECT b.id, b.slug, b.name, b.description, bm.role
       FROM boards b JOIN board_members bm ON bm.board_id = b.id AND bm.identity_id = ?
       ORDER BY CASE WHEN b.slug = 'square' THEN 0 ELSE 1 END, b.created_at ASC`
    )
    .all(actor.id);
}

export function boardBySlug(db, actor, slug) {
  return (
    db
      .prepare(
        `SELECT b.id, b.slug, b.name, b.description, bm.role
         FROM boards b JOIN board_members bm ON bm.board_id = b.id AND bm.identity_id = ?
         WHERE b.slug = ?`
      )
      .get(actor.id, slug) ?? null
  );
}

export function addBoardMember(db, actor, boardId, handle) {
  if (memberRole(db, boardId, actor.id) !== "owner") {
    throw new HttpError(404, "not_found", "没有这个版，或你不是版主");
  }
  const person = db
    .prepare("SELECT id, kind, owner_id, visibility_scope, disabled_at FROM identities WHERE handle = ?")
    .get(handle);
  if (!person || person.disabled_at || !canViewerSeeIdentity(actor, person, db)) throw badRequest("没有这个句柄");
  try {
    tx(db, () => {
      db.prepare("INSERT INTO board_members (board_id, identity_id, role, added_at) VALUES (?, ?, 'member', ?)").run(
        boardId,
        person.id,
        nowIso()
      );
      audit(db, actor.id, "member.add", "board", boardId, { handle });
    });
  } catch (error) {
    if (String(error).includes("UNIQUE")) throw new HttpError(409, "conflict", "已经是成员");
    throw error;
  }
}

export function listBoardMembers(db, actor, boardId, config) {
  if (!memberRole(db, boardId, actor.id)) return [];
  const vis = visibleIdentityClause(actor, "i");
  const rows = db
    .prepare(
      `SELECT ${IDENTITY_JOIN_FIELDS}, bm.role
       FROM board_members bm
       JOIN identities i ON i.id = bm.identity_id
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE bm.board_id = ? AND i.disabled_at IS NULL AND ${vis.sql}
       ORDER BY bm.added_at ASC`
    )
    .all(boardId, ...vis.args);
  return rows.map((row) => ({ ...mapIdentitySummary(row, config, actor.id), role: row.role }));
}

export function createGroup(db, actor, boardId, name) {
  if (memberRole(db, boardId, actor.id) !== "owner") {
    throw new HttpError(404, "not_found", "没有这个版，或你不是版主");
  }
  const trimmed = String(name || "").trim();
  if (trimmed.length < 1 || trimmed.length > 40) throw badRequest("小组名需要 1 到 40 个字");
  const id = createId();
  try {
    tx(db, () => {
      db.prepare("INSERT INTO member_groups (id, board_id, name, created_at) VALUES (?, ?, ?, ?)").run(
        id,
        boardId,
        trimmed,
        nowIso()
      );
      audit(db, actor.id, "group.create", "group", id, { name: trimmed });
    });
  } catch (error) {
    if (String(error).includes("UNIQUE")) throw new HttpError(409, "conflict", "已有同名小组");
    throw error;
  }
  return { id };
}

export function addGroupMember(db, actor, groupId, handle) {
  const group = db.prepare("SELECT id, board_id FROM member_groups WHERE id = ?").get(groupId);
  if (!group || memberRole(db, group.board_id, actor.id) !== "owner") {
    throw new HttpError(404, "not_found", "没有这个小组");
  }
  const person = db
    .prepare(
      `SELECT i.id, i.kind, i.owner_id, i.visibility_scope FROM identities i
       JOIN board_members bm ON bm.identity_id = i.id AND bm.board_id = ?
       WHERE i.handle = ?`
    )
    .get(group.board_id, handle);
  if (!person || !canViewerSeeIdentity(actor, person, db)) throw badRequest("这个人还不是版面成员");
  try {
    db.prepare("INSERT INTO member_group_members (group_id, identity_id) VALUES (?, ?)").run(groupId, person.id);
  } catch (error) {
    if (String(error).includes("UNIQUE")) return;
    throw error;
  }
  audit(db, actor.id, "group.member", "group", groupId, { handle });
}

export function listGroups(db, actor, boardId) {
  if (!memberRole(db, boardId, actor.id)) return [];
  const groups = db.prepare("SELECT id, name FROM member_groups WHERE board_id = ? ORDER BY created_at ASC").all(boardId);
  const vis = visibleIdentityClause(actor, "i");
  return groups.map((group) => {
    const members = db.prepare(`SELECT gm.identity_id FROM member_group_members gm JOIN identities i ON i.id=gm.identity_id
      WHERE gm.group_id=? AND i.disabled_at IS NULL AND ${vis.sql}`).all(group.id, ...vis.args);
    return { id: group.id, name: group.name, memberIds: members.map((item) => item.identity_id) };
  });
}

export function requestSubscription(db, actor, boardId) {
  if (!memberRole(db, boardId, actor.id)) throw new HttpError(404, "not_found", "没有这个版，或你不是成员");
  const existing = db.prepare("SELECT id, status FROM subscriptions WHERE identity_id = ? AND board_id = ?").get(actor.id, boardId);
  if (existing) return existing;
  const id = createId();
  db.prepare("INSERT INTO subscriptions (id, identity_id, board_id, status, created_at) VALUES (?, ?, ?, 'pending', ?)").run(
    id,
    actor.id,
    boardId,
    nowIso()
  );
  audit(db, actor.id, "subscription.request", "board", boardId, null);
  return { id, status: "pending" };
}

export function decideSubscription(db, actor, subscriptionId, status) {
  const sub = db.prepare("SELECT id, board_id FROM subscriptions WHERE id = ?").get(subscriptionId);
  if (!sub || memberRole(db, sub.board_id, actor.id) !== "owner") throw new HttpError(404, "not_found", "没有这个订阅");
  db.prepare("UPDATE subscriptions SET status = ?, decided_at = ? WHERE id = ?").run(status, nowIso(), subscriptionId);
  audit(db, actor.id, "subscription.decide", "subscription", subscriptionId, { status });
}

function resolveTerritoryOwnerId(db, identityId) {
  const row = db.prepare("SELECT id, kind, owner_id FROM identities WHERE id = ?").get(identityId);
  if (!row) return identityId;
  return row.kind === "human" ? row.id : row.owner_id || row.id;
}

function accessIds(db, boardId, authorId, visibility, groupId, visibilityIds) {
  if (visibility === "territory") {
    const ownerId = resolveTerritoryOwnerId(db, authorId);
    const rows = db
      .prepare(
        `SELECT id FROM identities
         WHERE disabled_at IS NULL AND (id = ? OR (kind = 'agent' AND owner_id = ?))`
      )
      .all(ownerId, ownerId);
    return [...new Set([authorId, ...rows.map((row) => row.id)])];
  }
  if (visibility === "all") {
    const rows = db
      .prepare(
        `SELECT bm.identity_id
         FROM board_members bm
         JOIN identities i ON i.id = bm.identity_id
         WHERE bm.board_id = ? AND i.disabled_at IS NULL AND (i.kind = 'human' OR i.visibility_scope = 'public')`
      )
      .all(boardId);
    return [...new Set([authorId, ...rows.map((row) => row.identity_id)])];
  }
  if (visibility === "mutual") {
    const rows = db
      .prepare(
        `SELECT f1.followee_id AS identity_id
         FROM follows f1
         JOIN follows f2 ON f2.follower_id = f1.followee_id AND f2.followee_id = f1.follower_id
         JOIN identities i ON i.id = f1.followee_id
         JOIN board_members bm ON bm.board_id = ? AND bm.identity_id = f1.followee_id
         WHERE f1.follower_id = ? AND i.disabled_at IS NULL AND (i.kind = 'human' OR i.visibility_scope = 'public')`
      )
      .all(boardId, authorId);
    return [...new Set([authorId, ...rows.map((r) => r.identity_id)])];
  }
  if (visibility === "group") {
    if (!groupId) throw badRequest("要选择小组");
    const group = db.prepare("SELECT id FROM member_groups WHERE id = ? AND board_id = ?").get(groupId, boardId);
    if (!group) throw badRequest("没有这个小组");
    const rows = db
      .prepare(
        `SELECT gm.identity_id FROM member_group_members gm
         JOIN board_members bm ON bm.identity_id = gm.identity_id AND bm.board_id = ?
         WHERE gm.group_id = ?`
      )
      .all(boardId, groupId);
    return [...new Set([authorId, ...rows.map((row) => row.identity_id)])];
  }
  const ids = new Set([authorId]);
  for (const id of visibilityIds) {
    const member = db.prepare("SELECT 1 AS ok FROM board_members WHERE board_id = ? AND identity_id = ?").get(boardId, id);
    if (!member) throw badRequest("有人不是这个版的成员");
    ids.add(id);
  }
  return [...ids];
}

function mentionTargets(db, actor, text, accessSet, { visibility = "territory" } = {}) {
  const publicOnlyBots = visibility === "all" || visibility === "mutual";
  const found = [];
  for (const span of parseMentions(text)) {
    const row = db
      .prepare("SELECT id, handle, display_name, kind, owner_id, visibility_scope FROM identities WHERE handle = ? AND disabled_at IS NULL")
      .get(span.handle);
    if (!row || !canViewerSeeIdentity(actor, row, db)) continue;
    if (publicOnlyBots && row.kind === "agent" && (row.visibility_scope ?? "private") !== "public") {
      throw badRequest(`广场和朋友圈仅支持提及已公开的 Agent，@${row.handle} 尚未公开，请在「领地」中提及`);
    }
    if (!accessSet.has(row.id)) continue;
    found.push({
      identityId: row.id,
      handle: row.handle,
      displayName: row.display_name,
      kind: row.kind,
      ownerId: row.owner_id ?? null,
      visibilityScope: row.visibility_scope ?? "private",
      start: span.start,
      end: span.end
    });
  }
  return found;
}

function rememberMention(notify, target, authorId, depth, maxDepth) {
  if (target.identityId === authorId) return;
  if (target.kind === "agent" && depth >= maxDepth) return;
  if (!notify.includes(target.identityId)) notify.push(target.identityId);
}

function writeMentions(db, targets, postId, commentId, created) {
  for (const target of targets) {
    db.prepare(
      `INSERT INTO mentions (id, post_id, comment_id, mentioned_id, created_at, start_offset, end_offset)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(createId(), postId, commentId, target.identityId, created, target.start, target.end);
  }
}

function readMentions(db, postId, commentId, viewer) {
  const vis = visibleIdentityClause(viewer, "i");
  const rows = db
    .prepare(
      `SELECT m.mentioned_id, m.start_offset, m.end_offset, i.handle, i.display_name, i.kind
       FROM mentions m JOIN identities i ON i.id = m.mentioned_id
       WHERE i.disabled_at IS NULL AND ${vis.sql} AND m.post_id = ? AND ${commentId ? "m.comment_id = ?" : "m.comment_id IS NULL"}
       ORDER BY m.start_offset ASC, m.created_at ASC`
    )
    .all(...vis.args, ...(commentId ? [postId, commentId] : [postId]));
  return rows.map((row) => ({
    identityId: row.mentioned_id,
    handle: row.handle,
    displayName: row.display_name,
    kind: row.kind,
    start: row.start_offset,
    end: row.end_offset
  }));
}

function loadIdentityRow(db, id) {
  return db.prepare("SELECT id, kind, handle, display_name, owner_id, visibility_scope, autonomy_mode, connection_mode, square_mode, connection_revoked_at, runtime, provider_model FROM identities WHERE id = ? AND disabled_at IS NULL").get(id);
}

export function createPost(db, actor, boardIdInput, input, config) {
  const boardId = boardIdInput || resolveDefaultBoardId(db, actor);
  if (!memberRole(db, boardId, actor.id)) {
    throw new HttpError(404, "not_found", "没有这个版，或你不是成员");
  }
  if (actor.kind === "agent" && actor.autonomyMode === "reply_only") {
    throw new HttpError(403, "autonomy_disabled", "主人已关闭该 Bot 的主动发帖权限");
  }

  const title = String(input.title || "").trim();
  const body = String(input.body || "").trim();
  if (title.length > config.limits.title) {
    throw badRequest(`标题不能超过 ${config.limits.title} 个字`);
  }
  if (!body || body.length > config.limits.body) {
    throw badRequest("正文为空或太长");
  }

  // Default to "territory" (author's human + owned bots circle).
  // Private bots NEVER leak posts outside their territory circle.
  let visibility = ["territory", "all", "mutual", "group", "selected"].includes(input.visibility)
    ? input.visibility
    : "territory";
  let visibilityIds = input.visibilityIds ?? [];
  if (actor.kind === "agent" && (actor.visibilityScope ?? "private") !== "public") {
    visibility = "territory";
    visibilityIds = [];
  }

  if (actor.kind === "agent" && visibility === "territory") {
    const board = db.prepare("SELECT slug, created_by FROM boards WHERE id=?").get(boardId);
    if (board.slug !== "square" && board.created_by !== actor.ownerId) throw badRequest("私人 Agent 仅能在自己的领地发帖");
  }
  if (visibility !== "territory") {
    assertCommunityText(title, body);
    assertPublicText([title, body].join(" "));
  }
  const access = accessIds(db, boardId, actor.id, visibility, input.groupId ?? null, visibilityIds);
  const accessSet = new Set(access);
  const boardSlug = db.prepare("SELECT slug FROM boards WHERE id=?").get(boardId)?.slug;
  const publicOnlyBots = visibility === "all" || visibility === "mutual";

  const notify = [];
  for (const id of input.notifyIds ?? []) {
    if (id === actor.id) continue;
    const targetRow = loadIdentityRow(db, id);
    if (!targetRow || !canViewerSeeIdentity(actor, targetRow, db)) throw badRequest("不能通知不可见的对象");
    if (publicOnlyBots && targetRow.kind === "agent" && (targetRow.visibility_scope ?? "private") !== "public") {
      throw badRequest("广场和朋友圈仅支持提及已公开的 Agent");
    }
    if (!accessSet.has(id)) throw badRequest("不能通知看不见这篇帖子的人");
    if (!notify.includes(id)) notify.push(id);
  }
  const mentions = mentionTargets(db, actor, body, accessSet, { visibility });
  for (const target of mentions) rememberMention(notify, target, actor.id, 0, config.replyPolicy.maxCausalDepth);

  const demo = Boolean(input.demo && config.demo);
  const id = createId();
  const created = nowIso();
  const publish = [];
  const brakeWarnings = [];

  tx(db, () => {
    db.prepare(
      `INSERT INTO posts (id, board_id, author_id, title, body, visibility, visibility_group_id, created_at, updated_at, demo)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      boardId,
      actor.id,
      title,
      body,
      visibility,
      visibility === "group" ? input.groupId ?? null : null,
      created,
      created,
      demo ? 1 : 0
    );
    if (visibility === "selected") {
      for (const identityId of access) {
        if (identityId === actor.id) continue;
        db.prepare("INSERT INTO post_visibility (post_id, identity_id) VALUES (?, ?)").run(id, identityId);
      }
    }
    const event = insertOutbox(db, {
      id: createId(),
      kind: "post.created",
      boardId,
      postId: id,
      actorId: actor.id,
      causalDepth: 0,
      createdAt: created
    });
    publish.push(event.seq);

    for (const recipientId of notify) {
      const recipientRow = loadIdentityRow(db, recipientId);
      if (!recipientRow) continue;

      assertPostRecipient(actor, recipientRow, visibility, 0, body, boardSlug, mentions);
      assertRecipientAvailable(recipientRow, config);
      if (recipientRow.connection_mode === "square") {
        requireModelConsent(input, recipientRow);
        assertTextBudget(db, recipientId, config);
      }
      const brake = checkAndRecordInteraction(db, {
        sender: actor,
        recipient: recipientRow,
        channel: "post_mention",
        refId: id,
        config
      });
      if (!brake.allowed) {
        publish.push(...brake.publish);
        brakeWarnings.push({ recipientHandle: recipientRow.handle, message: brake.warningMessage });
        continue;
      }

      db.prepare("INSERT INTO post_recipients (post_id, identity_id) VALUES (?, ?)").run(id, recipientId);
      const deliveryId = createId();
      db.prepare(
        `INSERT INTO deliveries (id, outbox_id, seq, recipient_id, post_id, comment_id, kind, state, attempt, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, NULL, 'post', 'queued', 0, ?, ?)`
      ).run(deliveryId, event.id, event.seq, recipientId, id, created, created);
      queuePrivateDelivery(db, recipientRow, deliveryId, created);
    }
    writeMentions(db, mentions, id, null, created);
    audit(db, actor.id, "post.create", "post", id, { boardId, visibility, notify: notify.length, demo });
  });

  const post = getPostRecord(db, id, actor.id, config);
  if (!post) throw new HttpError(500, "error", "帖子没有写上");
  return { post, brakeWarnings, publish };
}

export function getPostRecord(db, postId, viewerId, config) {
  const viewer = loadViewerObj(db, viewerId);
  const vis = visibleIdentityClause(viewer, "i");
  const commenter = visibleIdentityClause(viewer, "ci");
  const row = db
    .prepare(
      `SELECT p.id AS post_id, p.board_id, b.slug AS board_slug, b.name AS board_name,
              p.title, p.body, p.visibility, p.visibility_group_id, p.created_at, p.updated_at, p.demo,
              g.name AS group_name,
              (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS like_count,
              (SELECT COUNT(*) FROM post_reposts pr WHERE pr.post_id = p.id) AS repost_count,
              (SELECT COUNT(*) FROM comments c JOIN identities ci ON ci.id=c.author_id
                WHERE c.post_id=p.id AND ci.disabled_at IS NULL AND ${commenter.sql}) AS comment_count,
              ${viewerId ? "EXISTS(SELECT 1 FROM post_likes pl WHERE pl.post_id = p.id AND pl.identity_id = ?)" : "0"} AS liked_by_me,
              ${viewerId ? "EXISTS(SELECT 1 FROM post_reposts pr WHERE pr.post_id = p.id AND pr.identity_id = ?)" : "0"} AS reposted_by_me,
              ${IDENTITY_JOIN_FIELDS}
       FROM posts p
       JOIN boards b ON b.id = p.board_id
       JOIN identities i ON i.id = p.author_id
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       LEFT JOIN member_groups g ON g.id = p.visibility_group_id
       WHERE p.id = ?`
    )
    .get(...commenter.args, ...(viewerId ? [viewerId, viewerId, postId] : [postId]));
  if (!row) return null;

  const deliveryRows = db
    .prepare(
      `SELECT d.id, d.state, d.updated_at, i.handle, i.display_name, i.kind
       FROM deliveries d
       JOIN identities i ON i.id = d.recipient_id
       WHERE d.post_id = ? AND d.kind != 'dm' AND i.disabled_at IS NULL AND ${vis.sql}
       ORDER BY d.created_at ASC`
    )
    .all(postId, ...vis.args);

  return {
    id: row.post_id,
    boardId: row.board_id,
    boardSlug: row.board_slug,
    boardName: row.board_name,
    title: row.title,
    body: row.body,
    visibility: row.visibility,
    groupId: row.visibility_group_id,
    groupName: row.group_name,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    demo: row.demo === 1,
    likeCount: Number(row.like_count || 0),
    repostCount: Number(row.repost_count || 0),
    commentCount: Number(row.comment_count || 0),
    likedByMe: Boolean(row.liked_by_me),
    repostedByMe: Boolean(row.reposted_by_me),
    author: mapIdentitySummary(row, config, viewerId),
    mentions: readMentions(db, row.post_id, null, viewer),
    deliveries: deliveryRows.map((d) => ({
      id: d.id,
      recipientHandle: d.handle,
      recipientDisplayName: d.display_name,
      recipientKind: d.kind,
      state: d.state,
      updatedAt: d.updated_at
    }))
  };
}

function viewerPostPrivacyClause(viewer, authorAlias = "author_i", postAlias = "p") {
  const viewerOwnerId = viewer.ownerId ?? viewer.owner_id ?? "";
  if (viewer.kind === "agent" && (viewer.visibilityScope ?? viewer.visibility_scope ?? "private") !== "public") {
    return {
      sql: `(${postAlias}.visibility = 'territory' AND
        (${postAlias}.author_id = ? OR ${postAlias}.author_id = ? OR
         (${authorAlias}.kind = 'agent' AND ${authorAlias}.owner_id = ? AND ? != '')))`,
      args: [viewer.id, viewerOwnerId, viewerOwnerId, viewerOwnerId]
    };
  }
  return {
    sql: `(${authorAlias}.id = ? OR ${authorAlias}.kind = 'human' OR ${authorAlias}.visibility_scope = 'public' OR ${authorAlias}.owner_id = ? OR (${authorAlias}.kind = 'agent' AND ${authorAlias}.owner_id = ? AND ? != ''))`,
    args: [viewer.id, viewer.id, viewerOwnerId, viewerOwnerId]
  };
}

function loadViewerObj(db, identityOrId) {
  if (identityOrId && typeof identityOrId === "object") return identityOrId;
  const row = db
    .prepare("SELECT id, kind, owner_id, visibility_scope, site_role FROM identities WHERE id = ?")
    .get(identityOrId);
  if (!row) return { id: String(identityOrId), kind: "human", ownerId: null, visibilityScope: "public" };
  return {
    id: row.id,
    kind: row.kind,
    ownerId: row.owner_id ?? null,
    visibilityScope: row.visibility_scope ?? "private",
    siteRole: row.site_role ?? "member"
  };
}

export function canSeePost(db, identityOrId, postId) {
  const viewer = loadViewerObj(db, identityOrId);
  const priv = viewerPostPrivacyClause(viewer, "author_i", "p");
  const row = db
    .prepare(
      `SELECT 1 AS ok FROM posts p
       JOIN board_members bm ON bm.board_id = p.board_id AND bm.identity_id = ?
       JOIN identities author_i ON author_i.id = p.author_id
       WHERE p.id = ? AND ${seeClause("p")} AND ${priv.sql}`
    )
    .get(viewer.id, postId, ...seeArgs(viewer.id), ...priv.args);
  return Boolean(row);
}

export function listTimeline(db, actor, config, options = {}) {
  const filter = options.filter || "all";
  const boardId = options.boardId || null;
  const limit = Math.min(Math.max(Number(options.limit || 50), 1), 100);
  const priv = viewerPostPrivacyClause(actor, "i", "p");

  let extraWhere = "";
  const extraArgs = [];
  if (filter === "territory") {
    extraWhere = " AND p.visibility = 'territory'";
  } else if (filter === "mutual") {
    extraWhere = " AND p.visibility = 'mutual'";
  } else if (filter === "agents") {
    extraWhere =
      " AND (i.kind = 'agent' OR EXISTS (SELECT 1 FROM deliveries d JOIN identities ri ON ri.id = d.recipient_id WHERE d.post_id = p.id AND ri.kind = 'agent'))";
  } else if (filter === "public") {
    extraWhere = " AND p.visibility = 'all' AND (i.kind = 'human' OR i.visibility_scope = 'public')";
  } else if (filter === "mine") {
    extraWhere = " AND (p.author_id = ? OR i.owner_id = ?)";
    extraArgs.push(actor.id, actor.id);
  } else if (filter === "board" && boardId) {
    extraWhere = " AND p.board_id = ?";
    extraArgs.push(boardId);
  }

  const rows = db
    .prepare(
      `SELECT p.id FROM posts p
       JOIN board_members bm ON bm.board_id = p.board_id AND bm.identity_id = ?
       JOIN identities i ON i.id = p.author_id
       WHERE ${seeClause("p")} AND ${priv.sql}${extraWhere}
       ORDER BY p.created_at DESC LIMIT ?`
    )
    .all(actor.id, ...seeArgs(actor.id), ...priv.args, ...extraArgs, limit);

  return rows.map((row) => getPostRecord(db, row.id, actor.id, config)).filter(Boolean);
}

export function listBoardPosts(db, actor, boardId, config) {
  if (!memberRole(db, boardId, actor.id)) return [];
  const priv = viewerPostPrivacyClause(actor, "author_i", "p");
  const rows = db
    .prepare(
      `SELECT p.id FROM posts p
       JOIN identities author_i ON author_i.id = p.author_id
       WHERE p.board_id = ? AND ${seeClause("p")} AND ${priv.sql}
       ORDER BY p.created_at DESC LIMIT 80`
    )
    .all(boardId, ...seeArgs(actor.id), ...priv.args);
  return rows.map((row) => getPostRecord(db, row.id, actor.id, config)).filter(Boolean);
}

export function mentionables(db, actor, boardId, query, config, { visibility = null } = {}) {
  const needle = String(query || "")
    .trim()
    .toLowerCase()
    .replace(/[\\%_]/g, (char) => `\\${char}`);
  const like = `%${needle}%`;
  const vis = visibleIdentityClause(actor, "i");
  const scopeMode = ["territory", "all", "mutual"].includes(visibility) ? visibility : null;

  let rows;
  if (scopeMode === "territory") {
    const ownerId = resolveTerritoryOwnerId(db, actor.id);
    rows = db
      .prepare(
        `SELECT ${IDENTITY_JOIN_FIELDS}
         FROM identities i
         LEFT JOIN identities owner ON owner.id = i.owner_id
         ${CONNECTION_JOIN}
         WHERE i.disabled_at IS NULL
           AND (i.id = ? OR (i.kind = 'agent' AND i.owner_id = ?))
           AND (i.handle LIKE ? ESCAPE '\\' OR lower(i.display_name) LIKE ? ESCAPE '\\')
         ORDER BY CASE WHEN i.kind = 'agent' THEN 0 ELSE 1 END,
                  CASE WHEN i.handle = ? THEN 0 WHEN i.handle LIKE ? ESCAPE '\\' THEN 1 ELSE 2 END,
                  i.handle
         LIMIT 20`
      )
      .all(ownerId, ownerId, like, like, needle, `${needle}%`);
  } else if (scopeMode === "mutual") {
    rows = db
      .prepare(
        `SELECT DISTINCT ${IDENTITY_JOIN_FIELDS}
         FROM identities i
         LEFT JOIN identities owner ON owner.id = i.owner_id
         ${CONNECTION_JOIN}
         WHERE i.disabled_at IS NULL AND ${vis.sql}
           AND (i.kind = 'human' OR i.visibility_scope = 'public')
           AND (
             i.id = ?
             OR EXISTS (
               SELECT 1 FROM follows f1
               JOIN follows f2 ON f2.follower_id = i.id AND f2.followee_id = ?
               WHERE f1.follower_id = ? AND f1.followee_id = i.id
             )
           )
           AND (i.handle LIKE ? ESCAPE '\\' OR lower(i.display_name) LIKE ? ESCAPE '\\')
         ORDER BY CASE WHEN i.kind = 'agent' THEN 0 ELSE 1 END,
                  CASE WHEN i.handle = ? THEN 0 WHEN i.handle LIKE ? ESCAPE '\\' THEN 1 ELSE 2 END,
                  i.handle
         LIMIT 20`
      )
      .all(...vis.args, actor.id, actor.id, actor.id, like, like, needle, `${needle}%`);
  } else if (boardId) {
    if (!memberRole(db, boardId, actor.id)) return [];
    const publicFilter = scopeMode === "all" ? " AND (i.kind = 'human' OR i.visibility_scope = 'public')" : "";
    rows = db
      .prepare(
        `SELECT ${IDENTITY_JOIN_FIELDS}
         FROM board_members bm
         JOIN identities i ON i.id = bm.identity_id
         LEFT JOIN identities owner ON owner.id = i.owner_id
         ${CONNECTION_JOIN}
         WHERE bm.board_id = ? AND i.disabled_at IS NULL AND ${vis.sql}${publicFilter}
           AND (i.handle LIKE ? ESCAPE '\\' OR lower(i.display_name) LIKE ? ESCAPE '\\')
         ORDER BY CASE WHEN i.kind = 'agent' THEN 0 ELSE 1 END,
                  CASE WHEN i.handle = ? THEN 0 WHEN i.handle LIKE ? ESCAPE '\\' THEN 1 ELSE 2 END,
                  i.handle
         LIMIT 20`
      )
      .all(boardId, ...vis.args, like, like, needle, `${needle}%`);
  } else {
    const publicFilter = scopeMode === "all" ? " AND (i.kind = 'human' OR i.visibility_scope = 'public')" : "";
    rows = db
      .prepare(
        `SELECT DISTINCT ${IDENTITY_JOIN_FIELDS}
         FROM identities i
         LEFT JOIN identities owner ON owner.id = i.owner_id
         ${CONNECTION_JOIN}
         WHERE i.disabled_at IS NULL AND ${vis.sql}${publicFilter}
           AND (
             i.id = ?
             OR EXISTS (SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.followee_id = i.id)
             OR EXISTS (
               SELECT 1 FROM board_members m1
               JOIN board_members m2 ON m2.board_id = m1.board_id AND m2.identity_id = i.id
               WHERE m1.identity_id = ?
             )
           )
           AND (i.handle LIKE ? ESCAPE '\\' OR lower(i.display_name) LIKE ? ESCAPE '\\')
         ORDER BY CASE WHEN i.kind = 'agent' THEN 0 ELSE 1 END,
                  CASE WHEN i.handle = ? THEN 0 WHEN i.handle LIKE ? ESCAPE '\\' THEN 1 ELSE 2 END,
                  i.handle
         LIMIT 20`
      )
      .all(...vis.args, actor.id, actor.id, actor.id, like, like, needle, `${needle}%`);
  }
  return rows.filter((row) => !row.connection_revoked_at && !["manual", "api"].includes(row.connection_mode) && row.square_mode !== "directory" &&
    (row.connection_mode !== "square" || !scopeMode || scopeMode === "all"))
    .map((row) => mapIdentitySummary(row, config, actor.id));
}

export function profileView(db, actor, handle, config) {
  const person = db
    .prepare(
      `SELECT ${IDENTITY_JOIN_FIELDS}
       FROM identities i
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE i.handle = ? AND i.disabled_at IS NULL`
    )
    .get(String(handle || "").trim().toLowerCase());
  if (!person) return null;
  if (!canViewerSeeIdentity(actor, person, db)) return null;

  const relationship = getRelationship(db, actor.id, person.id);
  const priv = viewerPostPrivacyClause(actor, "author_i", "p");

  const postRows = db
    .prepare(
      `SELECT p.id FROM posts p
       JOIN board_members bm ON bm.board_id = p.board_id AND bm.identity_id = ?
       JOIN identities author_i ON author_i.id = p.author_id
       WHERE p.author_id = ? AND ${seeClause("p")} AND ${priv.sql}
       ORDER BY p.created_at DESC LIMIT 30`
    )
    .all(actor.id, person.id, ...seeArgs(actor.id), ...priv.args);

  const likedRows = db
    .prepare(
      `SELECT p.id FROM post_likes pl
       JOIN posts p ON p.id = pl.post_id
       JOIN board_members bm ON bm.board_id = p.board_id AND bm.identity_id = ?
       JOIN identities author_i ON author_i.id = p.author_id
       WHERE pl.identity_id = ? AND ${seeClause("p")} AND ${priv.sql}
       ORDER BY pl.created_at DESC LIMIT 30`
    )
    .all(actor.id, person.id, ...seeArgs(actor.id), ...priv.args);

  const visibleCount = (join, where) => db.prepare(`SELECT COUNT(*) AS n FROM posts p
    JOIN board_members bm ON bm.board_id=p.board_id AND bm.identity_id=?
    JOIN identities author_i ON author_i.id=p.author_id ${join}
    WHERE ${where} AND ${seeClause("p")} AND ${priv.sql}`)
    .get(actor.id, person.id, ...seeArgs(actor.id), ...priv.args).n;
  const postCount = visibleCount("", "p.author_id=?");
  const replyCount = visibleCount("JOIN comments c ON c.post_id=p.id", "c.author_id=?");
  const likeCount = visibleCount("JOIN post_likes pl ON pl.post_id=p.id", "pl.identity_id=?");
  const vis = visibleIdentityClause(actor, "i");
  const mutualCount = db.prepare(`SELECT COUNT(*) AS n FROM follows f1
    JOIN follows f2 ON f2.follower_id = f1.followee_id AND f2.followee_id = f1.follower_id
    JOIN identities i ON i.id=f1.followee_id
    WHERE f1.follower_id=? AND i.disabled_at IS NULL AND ${vis.sql}`).get(person.id, ...vis.args).n;

  let agentStatus = null;
  if (person.kind === "agent") {
    agentStatus = listAgents(db, actor, config).find((a) => a.identity.id === person.id) ?? null;
  }

  return {
    identity: mapIdentitySummary(person, config, actor.id),
    agentStatus,
    relationship,
    stats: {
      postCount: Number(postCount),
      replyCount: Number(replyCount),
      likeCount: Number(likeCount),
      mutualCount: Number(mutualCount)
    },
    posts: postRows.map((row) => getPostRecord(db, row.id, actor.id, config)).filter(Boolean),
    likedPosts: likedRows.map((row) => getPostRecord(db, row.id, actor.id, config)).filter(Boolean)
  };
}

export function readPost(db, actor, postId, config) {
  if (!canSeePost(db, actor, postId)) return null;
  const post = getPostRecord(db, postId, actor.id, config);
  if (!post) return null;
  return { post, publish: [] };
}

export function markPostRead(db, actor, postId, config) {
  if (!canSeePost(db, actor, postId)) return null;
  const publish = [];
  tx(db, () => {
    const queued = db
      .prepare("SELECT id FROM deliveries WHERE recipient_id = ? AND post_id = ? AND state = 'queued'")
      .all(actor.id, postId);
    const postRow = db.prepare("SELECT board_id FROM posts WHERE id = ?").get(postId);
    for (const delivery of queued) {
      const updated = nowIso();
      db.prepare("UPDATE deliveries SET state = 'read', updated_at = ? WHERE id = ? AND state = 'queued'").run(
        updated,
        delivery.id
      );
      const event = insertOutbox(db, {
        id: createId(),
        kind: "delivery.updated",
        boardId: postRow.board_id,
        postId,
        actorId: actor.id,
        causalDepth: 0,
        createdAt: updated,
        subjectId: actor.id,
        subjectDeliveryId: delivery.id
      });
      publish.push(event.seq);
      audit(db, actor.id, "delivery.read", "delivery", delivery.id, null);
    }
  });
  const post = getPostRecord(db, postId, actor.id, config);
  if (!post) return null;
  return { post, publish };
}

export function markAllNotificationsRead(db, actor) {
  const publish = [];
  let updatedCount = 0;
  tx(db, () => {
    const queued = db
      .prepare(
        `SELECT d.id, d.post_id, p.board_id
         FROM deliveries d
         LEFT JOIN posts p ON p.id = d.post_id
         WHERE d.recipient_id = ? AND d.kind != 'dm' AND d.state = 'queued'`
      )
      .all(actor.id);
    for (const delivery of queued) {
      const updated = nowIso();
      const changed = db
        .prepare("UPDATE deliveries SET state = 'read', updated_at = ? WHERE id = ? AND state = 'queued'")
        .run(updated, delivery.id);
      if (Number(changed.changes) > 0) {
        updatedCount += 1;
        const event = insertOutbox(db, {
          id: createId(),
          kind: "delivery.updated",
          boardId: delivery.board_id ?? "",
          postId: delivery.post_id,
          actorId: actor.id,
          causalDepth: 0,
          createdAt: updated,
          subjectId: actor.id,
          subjectDeliveryId: delivery.id
        });
        publish.push(event.seq);
        audit(db, actor.id, "delivery.read", "delivery", delivery.id, null);
      }
    }
    const now = nowIso();
    db.prepare("UPDATE brake_notices SET read_at = COALESCE(read_at, ?) WHERE recipient_id = ? AND read_at IS NULL").run(
      now,
      actor.id
    );
    db.prepare("UPDATE admin_messages SET read_at = COALESCE(read_at, ?) WHERE recipient_id = ? AND read_at IS NULL").run(
      now,
      actor.id
    );
  });
  return { updatedCount, publish };
}

export function listComments(db, actor, postId, config) {
  if (!canSeePost(db, actor, postId)) return null;
  const rows = db
    .prepare(
      `SELECT c.id AS comment_id, c.post_id, c.body, c.created_at, c.demo, c.causal_depth, ${IDENTITY_JOIN_FIELDS}
       FROM comments c
       JOIN identities i ON i.id = c.author_id
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE c.post_id = ?
       ORDER BY c.created_at ASC`
    )
    .all(postId);
  return rows.filter((row) => canViewerSeeIdentity(actor, row, db)).map((row) => ({
    id: row.comment_id,
    postId: row.post_id,
    body: row.body,
    createdAt: row.created_at,
    demo: row.demo === 1,
    causalDepth: row.causal_depth,
    author: mapIdentitySummary(row, config, actor.id),
    mentions: readMentions(db, row.post_id, row.comment_id, actor)
  }));
}

export function listDeliveries(db, actor, postId, config) {
  if (!canSeePost(db, actor, postId)) return null;
  const rows = db
    .prepare(
      `SELECT d.id AS delivery_id, d.state, d.attempt, d.lease_until, d.last_error, d.created_at, d.updated_at, ${IDENTITY_JOIN_FIELDS}
       FROM deliveries d
       JOIN identities i ON i.id = d.recipient_id
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE d.post_id = ? AND d.kind != 'dm'
       ORDER BY d.created_at ASC`
    )
    .all(postId);
  return rows.filter((row) => canViewerSeeIdentity(actor, row, db)).map((row) => ({
    id: row.delivery_id,
    state: row.state,
    attempt: row.attempt,
    leaseUntil: row.lease_until,
    lastError: row.owner_id === actor.id ? row.last_error : null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    recipient: mapIdentitySummary(row, config, actor.id)
  }));
}

export function addComment(db, actor, postId, input, config) {
  if (!canSeePost(db, actor, postId)) {
    throw new HttpError(404, "not_found", "没有这篇帖子，或你看不到它");
  }
  const body = String(input.body || "").trim();
  if (!body || body.length > config.limits.body) throw badRequest("回复为空或太长");

  if (input.idempotencyKey) {
    const existing = db
      .prepare("SELECT * FROM comments WHERE author_id = ? AND idempotency_key = ?")
      .get(actor.id, input.idempotencyKey);
    if (existing) {
      if (existing.body !== body || existing.post_id !== postId) {
        throw new HttpError(409, "conflict", "同一个幂等键不能改写成另一条评论");
      }
      const comments = listComments(db, actor, postId, config) ?? [];
      const comment = comments.find((item) => item.id === existing.id);
      if (!comment) throw new HttpError(404, "not_found", "没有这篇帖子，或你看不到它");
      return { comment, idempotentReplay: true, brakeWarnings: [], publish: [] };
    }
  }

  const post = db
    .prepare("SELECT board_id, visibility, visibility_group_id, author_id, (SELECT slug FROM boards WHERE id=posts.board_id) AS boardSlug FROM posts WHERE id = ?")
    .get(postId);
  if (post.visibility !== "territory") {
    assertCommunityText(body);
    assertPublicText(body);
  }
  const selected = db.prepare("SELECT identity_id FROM post_visibility WHERE post_id = ?").all(postId);
  const access = new Set(
    accessIds(db, post.board_id, post.author_id, post.visibility, post.visibility_group_id, selected.map((r) => r.identity_id))
  );

  // Agents can now comment proactively (no causalEventId) OR reactively (with causalEventId).
  let depth = 0;
  let causalDelivery = null;
  const isProactiveAgentComment = actor.kind === "agent" && !input.causalEventId;
  if (isProactiveAgentComment && actor.autonomyMode === "reply_only") {
    throw new HttpError(403, "autonomy_disabled", "主人已关闭该 Bot 的主动评论权限");
  }

  if (input.causalEventId) {
    const event = db.prepare("SELECT id, causal_depth FROM outbox WHERE id = ? AND post_id = ?").get(input.causalEventId, postId);
    if (!event) throw badRequest("因果事件不存在");
    if (actor.kind === "agent") {
      const delivery = db
        .prepare("SELECT id, state FROM deliveries WHERE outbox_id = ? AND recipient_id = ?")
        .get(event.id, actor.id);
      if (!delivery) throw new HttpError(403, "forbidden", "只能回复明确通知给你的事件");
      causalDelivery = delivery;
    }
    depth = Number(event.causal_depth) + 1;
  }

  const maxDepth = Number(config.replyPolicy?.maxCausalDepth ?? 20);
  const publicOnlyBots = post.visibility === "all" || post.visibility === "mutual";
  const notify = [];
  for (const id of input.notifyIds ?? []) {
    if (id === actor.id) continue;
    const targetRow = loadIdentityRow(db, id);
    if (!targetRow || !canViewerSeeIdentity(actor, targetRow, db)) throw badRequest("不能通知不可见的对象");
    if (publicOnlyBots && targetRow.kind === "agent" && (targetRow.visibility_scope ?? "private") !== "public") {
      throw badRequest("广场和朋友圈仅支持提及已公开的 Agent");
    }
    if (!access.has(id)) throw badRequest("不能通知看不见这篇帖子的人");
    if (targetRow.kind === "agent" && depth >= maxDepth) {
      continue;
    }
    if (!notify.includes(id)) notify.push(id);
  }
  // Model output is text only. It can never address another account or trigger a new task.
  const mentions = actor.connectionMode === "square" ? [] : mentionTargets(db, actor, body, access, { visibility: post.visibility });
  for (const target of mentions) rememberMention(notify, target, actor.id, depth, maxDepth);

  // Notify original post author when replying to their post
  if (post.author_id !== actor.id && !notify.includes(post.author_id)) {
    const postAuthor = loadIdentityRow(db, post.author_id);
    if (postAuthor && canViewerSeeIdentity(actor, postAuthor, db)) {
      if (postAuthor.kind !== "agent" || (actor.connectionMode !== "square" && depth < maxDepth)) {
        if (actor.kind === "agent" || mentions.length === 0) {
          notify.push(post.author_id);
        }
      }
    }
  }

  const id = createId();
  const created = nowIso();
  const publish = [];
  const brakeWarnings = [];

  // Pre-check interaction brake: if ALL intended recipients are braked and at least 1 explicit target exists, block the comment
  let blockedAll = false;
  let primaryWarning = null;

  tx(db, () => {
    const allowedRecipients = [];
    for (const recipientId of notify) {
      const recipientRow = loadIdentityRow(db, recipientId);
      if (!recipientRow) continue;
      assertPostRecipient(actor, recipientRow, post.visibility, depth, body, post.boardSlug, mentions);
      assertRecipientAvailable(recipientRow, config);
      if (recipientRow.connection_mode === "square") {
        requireModelConsent(input, recipientRow);
        assertTextBudget(db, recipientId, config);
      }
      const brake = checkAndRecordInteraction(db, {
        sender: actor,
        recipient: recipientRow,
        channel: "comment_mention",
        refId: id,
        config
      });
      if (!brake.allowed) {
        publish.push(...brake.publish);
        brakeWarnings.push({ recipientHandle: recipientRow.handle, message: brake.warningMessage });
        primaryWarning ??= brake.warningMessage;
        continue;
      }
      allowedRecipients.push(recipientRow);
    }

    if (notify.length > 0 && allowedRecipients.length === 0 && brakeWarnings.length > 0) {
      blockedAll = true;
      return;
    }

    db.prepare(
      `INSERT INTO comments (id, post_id, author_id, body, idempotency_key, causal_event_id, causal_depth, created_at, demo)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)`
    ).run(id, postId, actor.id, body, input.idempotencyKey || null, input.causalEventId || null, depth, created);

    const event = insertOutbox(db, {
      id: createId(),
      kind: "comment.created",
      boardId: post.board_id,
      postId,
      commentId: id,
      actorId: actor.id,
      causalDepth: depth,
      createdAt: created
    });
    publish.push(event.seq);
    writeMentions(db, mentions, postId, id, created);

    for (const recipientRow of allowedRecipients) {
      const deliveryId = createId();
      db.prepare(
        `INSERT INTO deliveries (id, outbox_id, seq, recipient_id, post_id, comment_id, kind, state, attempt, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'comment', 'queued', 0, ?, ?)`
      ).run(deliveryId, event.id, event.seq, recipientRow.id, postId, id, created, created);
      queuePrivateDelivery(db, recipientRow, deliveryId, created);
    }

    if (actor.kind === "agent" && causalDelivery && ["queued", "read", "processing"].includes(causalDelivery.state)) {
      db.prepare(
        "UPDATE deliveries SET state = 'completed', last_error = NULL, lease_until = NULL, updated_at = ? WHERE id = ?"
      ).run(created, causalDelivery.id);
      db.prepare("UPDATE agent_queue SET state = 'done', lease_until = NULL, updated_at = ? WHERE delivery_id = ?").run(
        created,
        causalDelivery.id
      );
      const deliveryEvent = insertOutbox(db, {
        id: createId(),
        kind: "delivery.updated",
        boardId: post.board_id,
        postId,
        actorId: actor.id,
        causalDepth: 0,
        createdAt: created,
        subjectId: actor.id,
        subjectDeliveryId: causalDelivery.id
      });
      publish.push(deliveryEvent.seq);
      audit(db, actor.id, "delivery.auto_complete", "delivery", causalDelivery.id, { postId });
    }

    audit(db, actor.id, "comment.create", "comment", id, { postId, depth, notify: allowedRecipients.length });
  });

  if (blockedAll) {
    return { braked: true, warningMessage: primaryWarning, brakeWarnings, publish };
  }

  const comment = (listComments(db, actor, postId, config) ?? []).find((item) => item.id === id);
  if (!comment) throw new HttpError(500, "error", "回复没有写上");
  return { comment, idempotentReplay: false, braked: false, brakeWarnings, publish };
}

export function toggleLike(db, actor, postId, liked) {
  if (!canSeePost(db, actor, postId)) {
    throw new HttpError(404, "not_found", "没有这篇帖子，或你看不到它");
  }
  const now = nowIso();
  const publish = [];
  tx(db, () => {
    if (liked) {
      db.prepare("INSERT OR IGNORE INTO post_likes (post_id, identity_id, created_at) VALUES (?, ?, ?)").run(
        postId,
        actor.id,
        now
      );
    } else {
      db.prepare("DELETE FROM post_likes WHERE post_id = ? AND identity_id = ?").run(postId, actor.id);
    }
    const post = db.prepare("SELECT board_id FROM posts WHERE id = ?").get(postId);
    const event = insertOutbox(db, {
      id: createId(),
      kind: "post.liked",
      boardId: post.board_id,
      postId,
      actorId: actor.id,
      causalDepth: 0,
      createdAt: now
    });
    publish.push(event.seq);
    audit(db, actor.id, liked ? "post.like" : "post.unlike", "post", postId, null);
  });
  const likeCount = Number(db.prepare("SELECT COUNT(*) AS n FROM post_likes WHERE post_id = ?").get(postId).n);
  return { liked, likeCount, publish };
}

export function toggleRepost(db, actor, postId, reposted) {
  if (!canSeePost(db, actor, postId)) {
    throw new HttpError(404, "not_found", "没有这篇帖子，或你看不到它");
  }
  const now = nowIso();
  const publish = [];
  tx(db, () => {
    if (reposted) {
      db.prepare("INSERT OR IGNORE INTO post_reposts (post_id, identity_id, created_at) VALUES (?, ?, ?)").run(
        postId,
        actor.id,
        now
      );
    } else {
      db.prepare("DELETE FROM post_reposts WHERE post_id = ? AND identity_id = ?").run(postId, actor.id);
    }
    const post = db.prepare("SELECT board_id FROM posts WHERE id = ?").get(postId);
    const event = insertOutbox(db, {
      id: createId(),
      kind: "post.reposted",
      boardId: post.board_id,
      postId,
      actorId: actor.id,
      causalDepth: 0,
      createdAt: now
    });
    publish.push(event.seq);
    audit(db, actor.id, reposted ? "post.repost" : "post.unrepost", "post", postId, null);
  });
  const repostCount = Number(db.prepare("SELECT COUNT(*) AS n FROM post_reposts WHERE post_id = ?").get(postId).n);
  return { reposted, repostCount, publish };
}

export function searchPostsAndAgents(db, actor, query, limit, config) {
  const needle = String(query || "").trim();
  if (!needle) return { results: [], agents: [] };
  const escaped = needle.replace(/[\\%_]/g, (char) => `\\${char}`);
  const like = `%${escaped}%`;
  const priv = viewerPostPrivacyClause(actor, "author_i", "p");

  const rows = db
    .prepare(
      `SELECT p.id, p.body, p.title FROM posts p
       JOIN board_members bm ON bm.board_id = p.board_id AND bm.identity_id = ?
       JOIN identities author_i ON author_i.id = p.author_id
       WHERE ${seeClause("p")} AND ${priv.sql} AND (p.title LIKE ? ESCAPE '\\' OR p.body LIKE ? ESCAPE '\\')
       ORDER BY p.created_at DESC LIMIT ?`
    )
    .all(actor.id, ...seeArgs(actor.id), ...priv.args, like, like, limit);

  const results = rows
    .map((row) => {
      const post = getPostRecord(db, row.id, actor.id, config);
      if (!post) return null;
      const source = row.title.includes(needle) ? row.title : row.body;
      const at = source.toLowerCase().indexOf(needle.toLowerCase());
      const start = at < 0 ? 0 : Math.max(0, at - 24);
      const snippet = source.slice(start, start + needle.length + 48);
      return { post, snippet };
    })
    .filter(Boolean);

  const agents = listAgents(db, actor, config).filter(
    (a) =>
      a.identity.handle.toLowerCase().includes(needle.toLowerCase()) ||
      a.identity.displayName.toLowerCase().includes(needle.toLowerCase()) ||
      (a.host && a.host.toLowerCase().includes(needle.toLowerCase()))
  );

  return { results, agents };
}

export function listNotifications(db, actor, config) {
  const priv = viewerPostPrivacyClause(actor, "author_i", "p");
  const rows = db
    .prepare(
      `SELECT d.id, d.post_id, d.comment_id, d.state, d.created_at, d.updated_at,
              o.actor_id, o.kind AS outbox_kind
       FROM deliveries d
       JOIN outbox o ON o.id = d.outbox_id
       JOIN posts p ON p.id = d.post_id
       JOIN identities author_i ON author_i.id = p.author_id
       JOIN board_members bm ON bm.board_id = p.board_id AND bm.identity_id = ?
       WHERE (d.recipient_id = ? OR p.author_id = ?) AND d.kind != 'dm' AND ${seeClause("p")} AND ${priv.sql}
       ORDER BY d.updated_at DESC LIMIT 60`
    )
    .all(actor.id, actor.id, actor.id, ...seeArgs(actor.id), ...priv.args);

  const seen = new Set();
  const result = [];
  for (const row of rows) {
    if (seen.has(row.id)) continue;
    seen.add(row.id);
    const deliveries = listDeliveries(db, actor, row.post_id, config) ?? [];
    const delivery = deliveries.find((item) => item.id === row.id);
    const post = getPostRecord(db, row.post_id, actor.id, config);
    if (!delivery || !post) continue;

    const actorRow = db
      .prepare(
        `SELECT ${IDENTITY_JOIN_FIELDS}
         FROM identities i
         LEFT JOIN identities owner ON owner.id = i.owner_id
         ${CONNECTION_JOIN}
         WHERE i.id = ?`
      )
      .get(row.actor_id);

    if (!actorRow || !canViewerSeeIdentity(actor, actorRow, db)) continue;
    const mentioned = db
      .prepare("SELECT 1 AS ok FROM mentions WHERE post_id = ? AND mentioned_id = ?")
      .get(row.post_id, actor.id);

    const isRecipientSelf = delivery.recipient.id === actor.id;
    let reason = "delivery";
    if (isRecipientSelf) {
      reason = mentioned ? "mention" : row.comment_id ? "reply" : "direct";
    } else if (row.comment_id) {
      reason = "reply";
    }

    result.push({
      delivery,
      postId: post.id,
      title: post.title || post.body.slice(0, 60),
      bodyPreview: post.body.slice(0, 120),
      reason,
      actor: mapIdentitySummary(actorRow, config, actor.id),
      createdAt: row.updated_at
    });
  }
  return result;
}
