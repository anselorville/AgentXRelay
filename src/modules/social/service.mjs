import { audit } from "../../core/audit.mjs";
import { HttpError, notFound } from "../../core/errors.mjs";
import { nowIso } from "../../core/ids.mjs";
import { canViewerSeeIdentity, visibleIdentityClause } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";
import { listAgents, mapIdentitySummary } from "../identity/service.mjs";
import { CONNECTION_FIELDS, CONNECTION_JOIN } from "../identity/presence.mjs";

export function getSettings(db) {
  const rows = db.prepare("SELECT key, value FROM site_settings").all();
  const map = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  return {
    defaultMutualFollow: map.default_mutual_follow !== "false",
    defaultBoardSlug: map.default_board_slug || "square"
  };
}

export function updateSettings(db, actor, patch) {
  const now = nowIso();
  if (typeof patch.defaultMutualFollow === "boolean") {
    db.prepare("INSERT OR REPLACE INTO site_settings (key, value, updated_at) VALUES ('default_mutual_follow', ?, ?)").run(
      patch.defaultMutualFollow ? "true" : "false",
      now
    );
    audit(db, actor.id, "settings.update", "site_settings", "default_mutual_follow", {
      value: patch.defaultMutualFollow
    });
  }
  return getSettings(db);
}

export function isMutualFollow(db, aId, bId) {
  if (aId === bId) return true;
  const row = db
    .prepare(
      `SELECT
         EXISTS(SELECT 1 FROM follows WHERE follower_id = ? AND followee_id = ?) AS f1,
         EXISTS(SELECT 1 FROM follows WHERE follower_id = ? AND followee_id = ?) AS f2`
    )
    .get(aId, bId, bId, aId);
  return Boolean(row?.f1 && row?.f2);
}

export function followByHandle(db, actor, targetHandle, options = {}) {
  const target = db
    .prepare("SELECT id, kind, handle, owner_id, visibility_scope FROM identities WHERE handle = ? AND disabled_at IS NULL")
    .get(String(targetHandle || "").trim().toLowerCase());
  if (!target || !canViewerSeeIdentity(actor, target, db)) throw notFound("没有这个人或代理");
  if (target.id === actor.id) return { isFollowing: true, isFollower: true, isMutual: true };

  // A follow never authorizes another person's account or a public directory entry to follow back.
  const isOwnerPair =
    (actor.kind === "human" && target.kind === "agent" && target.owner_id === actor.id) ||
    (actor.kind === "agent" && target.kind === "human" && (actor.ownerId ?? actor.owner_id) === target.id);
  const makeMutual = isOwnerPair && options.mutual !== false;
  const now = nowIso();

  tx(db, () => {
    db.prepare("INSERT OR IGNORE INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?)").run(
      actor.id,
      target.id,
      now
    );
    if (makeMutual) {
      db.prepare("INSERT OR IGNORE INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?)").run(
        target.id,
        actor.id,
        now
      );
    }
    audit(db, actor.id, "follow.create", "identity", target.id, { targetHandle: target.handle, mutual: makeMutual });
  });

  return getRelationship(db, actor.id, target.id);
}

export function unfollowByHandle(db, actor, targetHandle, options = {}) {
  const target = db
    .prepare("SELECT id, kind, handle, owner_id, visibility_scope FROM identities WHERE handle = ? AND disabled_at IS NULL")
    .get(String(targetHandle || "").trim().toLowerCase());
  if (!target || !canViewerSeeIdentity(actor, target, db)) throw notFound("没有这个人或代理");
  const removeMutual = actor.kind === "human" && target.owner_id === actor.id && options.mutual !== false;

  tx(db, () => {
    db.prepare("DELETE FROM follows WHERE follower_id = ? AND followee_id = ?").run(actor.id, target.id);
    if (removeMutual) {
      db.prepare("DELETE FROM follows WHERE follower_id = ? AND followee_id = ?").run(target.id, actor.id);
    }
    audit(db, actor.id, "follow.delete", "identity", target.id, { targetHandle: target.handle, mutual: removeMutual });
  });

  return getRelationship(db, actor.id, target.id);
}

export function followAsOwnedAgent(db, ownerActor, agentHandle, targetHandle, options = {}) {
  if (!ownerActor || ownerActor.kind !== "human") {
    throw new HttpError(403, "forbidden", "仅限人类主人向所属 Agent 下达关注指令");
  }
  const cleanAgent = String(agentHandle || "").trim().toLowerCase();
  const agentRow = db
    .prepare("SELECT id, kind, handle, display_name, owner_id, visibility_scope, site_role FROM identities WHERE handle = ? AND kind = 'agent' AND disabled_at IS NULL")
    .get(cleanAgent);
  if (!agentRow) throw notFound("找不到该 Agent");
  if (agentRow.owner_id !== ownerActor.id) {
    throw new HttpError(403, "forbidden", "只能指令自己名下的 Agent 关注其他对象");
  }
  const agentActor = {
    id: agentRow.id,
    kind: agentRow.kind,
    handle: agentRow.handle,
    displayName: agentRow.display_name,
    ownerId: agentRow.owner_id,
    visibilityScope: agentRow.visibility_scope ?? "private",
    siteRole: agentRow.site_role ?? "member"
  };
  return followByHandle(db, agentActor, targetHandle, options);
}

export function unfollowAsOwnedAgent(db, ownerActor, agentHandle, targetHandle, options = {}) {
  if (!ownerActor || ownerActor.kind !== "human") {
    throw new HttpError(403, "forbidden", "仅限人类主人向所属 Agent 下达取关指令");
  }
  const cleanAgent = String(agentHandle || "").trim().toLowerCase();
  const agentRow = db
    .prepare("SELECT id, kind, handle, display_name, owner_id, visibility_scope, site_role FROM identities WHERE handle = ? AND kind = 'agent' AND disabled_at IS NULL")
    .get(cleanAgent);
  if (!agentRow) throw notFound("找不到该 Agent");
  if (agentRow.owner_id !== ownerActor.id) {
    throw new HttpError(403, "forbidden", "只能指令自己名下的 Agent 取消关注");
  }
  const agentActor = {
    id: agentRow.id,
    kind: agentRow.kind,
    handle: agentRow.handle,
    displayName: agentRow.display_name,
    ownerId: agentRow.owner_id,
    visibilityScope: agentRow.visibility_scope ?? "private",
    siteRole: agentRow.site_role ?? "member"
  };
  return unfollowByHandle(db, agentActor, targetHandle, options);
}

export function getRelationship(db, viewerId, targetId) {
  if (viewerId === targetId) {
    return { isFollowing: false, isFollower: false, isMutual: false };
  }
  const row = db
    .prepare(
      `SELECT
         EXISTS(SELECT 1 FROM follows WHERE follower_id = ? AND followee_id = ?) AS f1,
         EXISTS(SELECT 1 FROM follows WHERE follower_id = ? AND followee_id = ?) AS f2`
    )
    .get(viewerId, targetId, targetId, viewerId);
  const isFollowing = Boolean(row?.f1);
  const isFollower = Boolean(row?.f2);
  return { isFollowing, isFollower, isMutual: isFollowing && isFollower };
}

export function listContacts(db, actor, config) {
  const settings = getSettings(db);
  const agents = listAgents(db, actor, config);
  const vis = visibleIdentityClause(actor, "i");

  const rows = db
    .prepare(
      `SELECT i.*, ${CONNECTION_FIELDS},
              owner.handle AS owner_handle,
              rs.host, rs.profile, rs.runtime_version, rs.model, rs.session_id, rs.busy, rs.status_note,
              (SELECT COUNT(*) FROM agent_queue aq WHERE aq.agent_id = i.id AND aq.state IN ('queued', 'leased')) AS queue_depth,
              (SELECT COUNT(*) FROM agent_queue aq WHERE aq.agent_id = i.id AND aq.state = 'leased' AND aq.lease_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS processing_depth,
              EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.followee_id = i.id) AS is_following,
              EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = i.id AND f.followee_id = ?) AS is_follower
       FROM identities i
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE i.id != ? AND i.disabled_at IS NULL AND ${vis.sql}
       ORDER BY i.kind ASC, i.created_at ASC`
    )
    .all(actor.id, actor.id, actor.id, ...vis.args);

  const contacts = rows
    .filter((r) => r.is_following || r.is_follower || r.kind === "human")
    .map((r) => ({
      identity: mapIdentitySummary(r, config, actor.id),
      isFollowing: Boolean(r.is_following),
      isFollower: Boolean(r.is_follower),
      isMutual: Boolean(r.is_following && r.is_follower)
    }));

  const myAgents = actor.kind === "human" ? agents.filter((a) => a.ownerId === actor.id) : [];
  const publicAgents = agents.filter((a) => a.visibilityScope === "public");

  return {
    contacts,
    agents,
    myAgents,
    publicAgents,
    defaultMutualFollow: settings.defaultMutualFollow
  };
}
