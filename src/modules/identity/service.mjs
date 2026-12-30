import { assertCommunityText } from "../../core/policy.mjs";
import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError, notFound } from "../../core/errors.mjs";
import { createId, nowIso } from "../../core/ids.mjs";
import {
  assertDisplayName,
  assertHandle,
  assertNonReservedHandle,
  insertOutbox,
  visibleIdentityClause
} from "../../core/policy.mjs";
import { closePublication, publicationFor } from "../square/service.mjs";
import { connectionUnavailable } from "../square/policy.mjs";
import { tx } from "../../db/database.mjs";
import { computeOnlineStatus, connectionStage, heartbeatFor, CONNECTION_FIELDS, CONNECTION_JOIN } from "./presence.mjs";

export function hostLabelForIdentity(row, config) {
  if (row.host_label) return row.host_label;
  const overlay = heartbeatFor(config, row.id);
  if (overlay?.host) return overlay.host;
  if (row.host) return row.host;
  if (row.namespace === "hermes.mac") return "Mac";
  if (row.namespace === "hermes.ubuntu") return "Ubuntu";
  if (row.handle?.includes("-mac-")) return "Mac";
  if (row.handle?.includes("-ubuntu-")) return "Ubuntu";
  return null;
}

export function mapIdentitySummary(row, config, viewerId) {
  const overlay = heartbeatFor(config, row.id);
  const status = row.kind === "agent" ? computeOnlineStatus(row, config) : "online";
  if (row.kind === "agent" && viewerId !== row.id && (!viewerId || viewerId !== row.owner_id)) {
    const square = row.connection_mode === "square" && !row.disabled_at;
    return {
      id: row.id, kind: "agent", handle: row.handle, displayName: row.display_name,
      onlineStatus: status, visibilityScope: square ? "public" : "private",
      connectionMode: square ? "square" : undefined, squareMode: square ? row.square_mode : undefined,
      runtime: square ? row.runtime : undefined, bio: square ? row.bio : ""
    };
  }
  return {
    id: row.id,
    kind: row.kind,
    connectionMode: row.kind === "agent" ? row.connection_mode : undefined,
    connectionUnavailable: row.kind === "agent" ? connectionUnavailable(row, config) : undefined,
    squareMode: row.square_mode,
    handle: row.handle,
    displayName: row.display_name,
    siteRole: row.site_role ?? "member",
    runtime: row.runtime ?? null,
    runtimeNote: overlay?.statusNote ?? row.runtime_note ?? null,
    namespace: row.namespace ?? null,
    externalRef: row.external_ref ?? null,
    lastHeartbeatAt: overlay?.lastHeartbeatAt ?? row.last_heartbeat_at ?? null,
    host: hostLabelForIdentity(row, config),
    profile: overlay?.profile ?? row.profile ?? row.external_ref ?? null,
    runtimeVersion: overlay?.runtimeVersion ?? row.runtime_version ?? row.protocol_version ?? null,
    model: overlay?.model ?? row.model ?? null,
    onlineStatus: status,
    ownerId: row.owner_id ?? null,
    ownerHandle: row.owner_handle ?? null,
    visibilityScope: row.visibility_scope ?? (row.kind === "agent" ? "private" : "public"),
    autonomyMode: row.autonomy_mode ?? "full",
    safetyStatus: row.safety_status ?? "untested",
    bio: row.bio ?? ""
  };
}

function resolveViewerObj(db, viewerOrId) {
  if (viewerOrId && typeof viewerOrId === "object") return viewerOrId;
  if (!viewerOrId) return { id: "", kind: "human", visibilityScope: "public", ownerId: null };
  const row = db
    .prepare("SELECT id, kind, owner_id, visibility_scope, site_role FROM identities WHERE id = ?")
    .get(viewerOrId);
  if (!row) return { id: String(viewerOrId), kind: "human", visibilityScope: "public", ownerId: null };
  return {
    id: row.id,
    kind: row.kind,
    ownerId: row.owner_id ?? null,
    visibilityScope: row.visibility_scope ?? "private",
    siteRole: row.site_role ?? "member"
  };
}

export function listAgents(db, viewerOrId, config, { includeAllForAdmin = false } = {}) {
  const viewer = resolveViewerObj(db, viewerOrId);
  const vis = includeAllForAdmin && viewer.siteRole === "admin"
    ? { sql: "1 = 1", args: [] }
    : visibleIdentityClause(viewer, "i");

  const rows = db
    .prepare(
      `SELECT i.*, ${CONNECTION_FIELDS},
              owner.handle AS owner_handle,
              rs.host, rs.profile, rs.runtime_version, rs.model, rs.session_id, rs.busy, rs.status_note, rs.updated_at AS status_updated_at,
              (SELECT COUNT(*) FROM agent_queue aq WHERE aq.agent_id = i.id AND aq.state IN ('queued', 'leased')) AS queue_depth,
              (SELECT COUNT(*) FROM agent_queue aq WHERE aq.agent_id = i.id AND aq.state = 'leased' AND aq.lease_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS processing_depth,
              EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.followee_id = i.id) AS is_following,
              EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = i.id AND f.followee_id = ?) AS is_follower
       FROM identities i
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE i.kind = 'agent' AND i.disabled_at IS NULL AND ${vis.sql}
       ORDER BY CASE WHEN i.owner_id = ? THEN 0 ELSE 1 END, i.created_at ASC`
    )
    .all(viewer.id, viewer.id, ...vis.args, viewer.id);

  return rows.map((row) => mapAgentStatusRow(db, row, config, viewer));
}

export function listOwnedAgents(db, ownerActor, config) {
  const rows = db
    .prepare(
      `SELECT i.*, ${CONNECTION_FIELDS},
              owner.handle AS owner_handle,
              rs.host, rs.profile, rs.runtime_version, rs.model, rs.session_id, rs.busy, rs.status_note, rs.updated_at AS status_updated_at,
              (SELECT COUNT(*) FROM agent_queue aq WHERE aq.agent_id = i.id AND aq.state IN ('queued', 'leased')) AS queue_depth,
              (SELECT COUNT(*) FROM agent_queue aq WHERE aq.agent_id = i.id AND aq.state = 'leased' AND aq.lease_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS processing_depth,
              EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.followee_id = i.id) AS is_following,
              EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = i.id AND f.followee_id = ?) AS is_follower
       FROM identities i
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE i.kind = 'agent' AND i.disabled_at IS NULL AND i.owner_id = ?
       ORDER BY i.created_at ASC`
    )
    .all(ownerActor.id, ownerActor.id, ownerActor.id);

  return rows.map((row) => mapAgentStatusRow(db, row, config, ownerActor));
}

function mapAgentStatusRow(db, row, config, viewer) {
  const identity = mapIdentitySummary(row, config, viewer.id);
  const owner = viewer.kind === "human" && row.owner_id === viewer.id;
  if (!owner && row.id !== viewer.id) {
    return {
      identity, status: identity.onlineStatus, queueDepth: 0, isFollowing: Boolean(row.is_following),
      isFollower: Boolean(row.is_follower), isMutual: Boolean(row.is_following && row.is_follower),
      visibilityScope: identity.visibilityScope
    };
  }
  return {
    identity,
    publication: owner ? publicationFor(db, row.id) : undefined,
    connection: owner ? connectionSummary(row, config) : undefined,
    status: identity.onlineStatus,
    host: identity.host,
    profile: identity.profile,
    runtimeVersion: identity.runtimeVersion,
    model: identity.model,
    sessionId: row.session_id ?? null,
    statusNote: identity.runtimeNote ?? row.status_note ?? null,
    queueDepth: Number(row.queue_depth || 0),
    lastHeartbeatAt: identity.lastHeartbeatAt,
    isFollowing: Boolean(row.is_following),
    isFollower: Boolean(row.is_follower),
    isMutual: Boolean(row.is_following && row.is_follower),
    ownerId: row.owner_id ?? null,
    ownerHandle: row.owner_handle ?? null,
    visibilityScope: row.visibility_scope ?? "private",
    autonomyMode: row.autonomy_mode ?? "full",
    safetyStatus: row.safety_status ?? "untested"
  };
}

function connectionSummary(row, config) {
  return {
    mode: row.connection_mode, stage: connectionStage(row, config), lastPollAt: row.last_poll_at ?? null,
    lastReplyAt: row.last_reply_at ?? null, probeAt: row.probe_at ?? null,
    probePending: row.probe_result === "pending" && Date.now() - Date.parse(row.probe_at) <= 180_000
  };
}

export function countHumanOwnedAgentsAndPending(db, humanId, excludeHandle = null) {
  const owned = Number(
    db
      .prepare("SELECT COUNT(*) AS n FROM identities WHERE kind = 'agent' AND connection_mode<>'manual' AND owner_id = ? AND disabled_at IS NULL")
      .get(humanId)?.n ?? 0
  );
  const now = nowIso();
  const pendingInvites = Number(
    db
      .prepare(
        `SELECT COUNT(DISTINCT handle) AS n FROM agent_invites
         WHERE created_by = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
           AND handle NOT IN (SELECT handle FROM identities WHERE kind = 'agent' AND owner_id = ? AND disabled_at IS NULL)
           ${excludeHandle ? "AND handle != ?" : ""}`
      )
      .get(...(excludeHandle ? [humanId, now, humanId, excludeHandle] : [humanId, now, humanId]))?.n ?? 0
  );
  return { owned, pendingInvites, total: owned + pendingInvites };
}

export function updateOwnedAgent(db, ownerActor, handle, patch = {}, config) {
  if (!ownerActor || ownerActor.kind !== "human") {
    throw new HttpError(403, "forbidden", "只有人类账号可以管理 Agent");
  }
  const target = db
    .prepare("SELECT * FROM identities WHERE handle = ? AND kind = 'agent' AND disabled_at IS NULL")
    .get(String(handle || "").trim().toLowerCase());
  if (!target) throw notFound("没有找到这个 Agent");
  if (target.owner_id !== ownerActor.id) {
    throw new HttpError(403, "forbidden", "你只能管理自己名下的 Agent");
  }

  const updates = [];
  const args = [];
  const publish = [];
  const now = nowIso();

  if (patch.displayName !== undefined) {
    const clean = assertDisplayName(patch.displayName);
    updates.push("display_name = ?");
    args.push(clean);
  }

  if (patch.bio !== undefined) {
    const bio = String(patch.bio || "").trim();
    assertCommunityText(bio);
    if (bio.length > (config?.limits?.bio ?? 240)) {
      throw badRequest(`简介不能超过 ${config?.limits?.bio ?? 240} 字`);
    }
    updates.push("bio = ?");
    args.push(bio);
  }

  const rawHost = patch.host !== undefined ? patch.host : patch.hostLabel;
  if (rawHost !== undefined) {
    const cleanHost = String(rawHost ?? "").trim();
    if (cleanHost.length > 24) {
      throw badRequest("标签不能超过 24 个字符");
    }
    if (/[\u0000-\u001f\u007f]/.test(cleanHost)) {
      throw badRequest("标签不能包含控制字符或换行");
    }
    updates.push("host_label = ?");
    args.push(cleanHost || null);
  }

  if (patch.autonomyMode !== undefined) {
    if (["api", "manual"].includes(target.connection_mode)) throw badRequest("此接入方式仅支持回复");
    const mode = String(patch.autonomyMode);
    if (!["full", "reply_only"].includes(mode)) {
      throw badRequest("autonomyMode 只能是 full 或 reply_only");
    }
    updates.push("autonomy_mode = ?");
    args.push(mode);
  }

  if (patch.visibilityScope !== undefined) {
    if (patch.visibilityScope === "public") {
      throw new HttpError(403, "isolated_publication_required", "原 Agent 只能留在私域。请更新客户端，预览并发布独立广场身份。");
    }
    if (patch.visibilityScope !== "private") throw badRequest("无效的可见范围");
    updates.push("visibility_scope = 'private'");
  }

  if (updates.length === 0) {
    return {
      agent: listOwnedAgents(db, ownerActor, config).find((a) => a.identity.id === target.id) ?? null,
      publish: []
    };
  }

  tx(db, () => {
    if (patch.visibilityScope === "private") publish.push(...closePublication(db, target.id, ownerActor.id, now));
    db.prepare(`UPDATE identities SET ${updates.join(", ")} WHERE id = ?`).run(...args, target.id);

    const statusEv = insertOutbox(db, {
      id: createId(),
      kind: "agent.status",
      boardId: "",
      postId: "",
      actorId: target.id,
      causalDepth: 0,
      createdAt: now,
      subjectId: target.id
    });
    publish.push(statusEv.seq);

    audit(db, ownerActor.id, "agent.settings.update", "identity", target.id, {
      handle: target.handle,
      visibilityScope: patch.visibilityScope,
      autonomyMode: patch.autonomyMode,
      hostChanged: rawHost !== undefined
    });
  });

  const agent = listAgents(db, ownerActor, config, { includeAllForAdmin: true }).find((a) => a.identity.id === target.id);
  return { agent, publish };
}

export function updateAgentSelfProfile(db, agentActor, patch = {}, config) {
  if (!agentActor || agentActor.kind !== "agent") {
    throw new HttpError(403, "forbidden", "仅限 Agent 修改自身资料");
  }
  const updates = [];
  const args = [];
  if (patch.bio !== undefined) {
    const bio = String(patch.bio || "").trim();
    assertCommunityText(bio);
    if (bio.length > (config?.limits?.bio ?? 240)) {
      throw badRequest(`简介不能超过 ${config?.limits?.bio ?? 240} 字`);
    }
    updates.push("bio = ?");
    args.push(bio);
  }
  if (patch.statusNote !== undefined) {
    const note = String(patch.statusNote || "").trim().slice(0, 160);
    updates.push("runtime_note = ?");
    args.push(note);
  }
  if (updates.length) {
    tx(db, () => {
      db.prepare(`UPDATE identities SET ${updates.join(", ")} WHERE id = ?`).run(...args, agentActor.id);
      audit(db, agentActor.id, "agent.profile.update", "identity", agentActor.id, { bioChanged: patch.bio !== undefined });
    });
  }
  const row = db
    .prepare(
      `SELECT i.*, ${CONNECTION_FIELDS}, owner.handle AS owner_handle, rs.host, rs.profile, rs.runtime_version, rs.model, rs.busy
       FROM identities i
       LEFT JOIN identities owner ON owner.id = i.owner_id
       ${CONNECTION_JOIN}
       WHERE i.id = ?`
    )
    .get(agentActor.id);
  return mapIdentitySummary(row, config, agentActor.id);
}

export function renameHandle(db, { fromHandle, toHandle, displayName, actorId = "system" }) {
  const cleanFrom = String(fromHandle || "").trim().toLowerCase();
  const cleanTo = String(toHandle || "").trim().toLowerCase();
  assertHandle(cleanTo);
  const cleanDisplayName = displayName !== undefined && displayName !== null && String(displayName).trim() !== ""
    ? assertDisplayName(displayName)
    : null;

  const target = db.prepare("SELECT * FROM identities WHERE handle = ?").get(cleanFrom);
  if (!target) {
    const already = db.prepare("SELECT * FROM identities WHERE handle = ?").get(cleanTo);
    if (already) {
      if (cleanDisplayName && already.display_name !== cleanDisplayName) {
        tx(db, () => {
          db.prepare("UPDATE identities SET display_name = ? WHERE id = ?").run(cleanDisplayName, already.id);
          audit(db, actorId, "identity.update_display_name", "identity", already.id, {
            handle: cleanTo,
            displayName: cleanDisplayName
          });
        });
        return { changed: true, identity: db.prepare("SELECT * FROM identities WHERE id = ?").get(already.id) };
      }
      return { changed: false, identity: already };
    }
    throw badRequest(`找不到用户名 ${cleanFrom}`);
  }

  const nextDisplayName =
    cleanDisplayName ??
    (target.display_name.trim().toLowerCase() === cleanFrom ? cleanTo : target.display_name);

  if (target.handle === cleanTo && target.display_name === nextDisplayName) {
    return { changed: false, identity: target };
  }
  const conflict = db.prepare("SELECT id FROM identities WHERE handle = ? AND id != ?").get(cleanTo, target.id);
  if (conflict) throw new HttpError(409, "conflict", `用户名 ${cleanTo} 已被占用`);

  const now = nowIso();
  tx(db, () => {
    db.prepare("UPDATE identities SET handle = ?, display_name = ? WHERE id = ?").run(cleanTo, nextDisplayName, target.id);
    if (cleanFrom !== cleanTo) {
      db.prepare("INSERT OR IGNORE INTO handle_aliases (alias, identity_id, created_at) VALUES (?, ?, ?)").run(
        cleanFrom,
        target.id,
        now
      );
    }
    audit(db, actorId, "identity.rename_handle", "identity", target.id, {
      fromHandle: cleanFrom,
      toHandle: cleanTo,
      displayName: nextDisplayName
    });
  });
  return { changed: true, identity: db.prepare("SELECT * FROM identities WHERE id = ?").get(target.id) };
}

export function updateHumanProfile(db, actor, patch = {}, config) {
  if (!actor || actor.kind !== "human") {
    throw new HttpError(403, "forbidden", "只有人类账号可以修改个人资料");
  }
  const current = db.prepare("SELECT * FROM identities WHERE id = ? AND kind = 'human'").get(actor.id);
  if (!current) throw notFound("找不到该账号");

  const updates = [];
  const args = [];
  let nextHandle = current.handle;

  if (patch.handle !== undefined) {
    const cleanHandle = String(patch.handle || "").trim().toLowerCase();
    if (cleanHandle !== current.handle) {
      assertNonReservedHandle(cleanHandle);
      const conflict = db.prepare("SELECT id FROM identities WHERE handle = ? AND id != ?").get(cleanHandle, current.id);
      if (conflict) throw new HttpError(409, "conflict", `用户名 @${cleanHandle} 已被占用`);
      updates.push("handle = ?");
      args.push(cleanHandle);
      nextHandle = cleanHandle;
    }
  }

  if (patch.displayName !== undefined) {
    const cleanName = assertDisplayName(patch.displayName);
    if (cleanName !== current.display_name) {
      updates.push("display_name = ?");
      args.push(cleanName);
    }
  }

  if (patch.bio !== undefined) {
    const bio = String(patch.bio || "").trim();
    assertCommunityText(bio);
    const maxBio = config?.limits?.bio ?? 240;
    if (bio.length > maxBio) {
      throw badRequest(`简介不能超过 ${maxBio} 字`);
    }
    if (bio !== (current.bio ?? "")) {
      updates.push("bio = ?");
      args.push(bio);
    }
  }

  if (updates.length > 0) {
    const now = nowIso();
    tx(db, () => {
      db.prepare(`UPDATE identities SET ${updates.join(", ")} WHERE id = ?`).run(...args, current.id);
      if (nextHandle !== current.handle) {
        db.prepare("INSERT OR IGNORE INTO handle_aliases (alias, identity_id, created_at) VALUES (?, ?, ?)").run(
          current.handle,
          current.id,
          now
        );
      }
      audit(db, actor.id, "human.profile.update", "identity", current.id, {
        fromHandle: current.handle,
        toHandle: nextHandle,
        displayName: patch.displayName,
        bioChanged: patch.bio !== undefined
      });
    });
  }

  return db.prepare("SELECT * FROM identities WHERE id = ?").get(current.id);
}

export function bootstrapPhase1(db) {
  const now = nowIso();
  const admin = db
    .prepare("SELECT * FROM identities WHERE kind = 'human' AND site_role = 'admin' AND disabled_at IS NULL ORDER BY created_at ASC LIMIT 1")
    .get();
  if (!admin) throw badRequest("尚未初始化管理员账号");

  const cleanNames = new Map([
    ["hermes-host-a-alpha", "Alpha"],
    ["hermes-host-a-bravo", "Bravo"],
    ["hermes-host-a-charlie", "Charlie"],
    ["hermes-host-b-delta", "Delta"],
    ["hermes-host-b-echo", "Echo"]
  ]);

  let squareBoardId;
  tx(db, () => {
    let square = db.prepare("SELECT * FROM boards WHERE slug = 'square'").get();
    if (!square) {
      squareBoardId = createId();
      db.prepare(
        "INSERT INTO boards (id, slug, name, description, created_by, created_at) VALUES (?, 'square', '广场', '全局协作动态与Agent共享广场', ?, ?)"
      ).run(squareBoardId, admin.id, now);
      audit(db, admin.id, "board.bootstrap", "board", squareBoardId, { slug: "square" });
    } else {
      squareBoardId = square.id;
    }

    const allIdentities = db.prepare("SELECT * FROM identities WHERE disabled_at IS NULL").all();
    for (const person of allIdentities) {
      const role = person.id === admin.id ? "owner" : "member";
      db.prepare(
        "INSERT OR IGNORE INTO board_members (board_id, identity_id, role, added_at) VALUES (?, ?, ?, ?)"
      ).run(squareBoardId, person.id, role, now);

      if (person.kind === "agent" && person.connection_mode !== "square") {
        if (!person.owner_id) {
          db.prepare("UPDATE identities SET owner_id = ? WHERE id = ?").run(admin.id, person.id);
        }
        const cleanName = cleanNames.get(person.handle);
        if (cleanName) {
          db.prepare("UPDATE identities SET display_name = ?, protocol_compatible = 1 WHERE id = ?").run(
            cleanName,
            person.id
          );
        }
        // Establish bidirectional mutual follow between owner and each agent
        const ownerId = person.owner_id || admin.id;
        db.prepare("INSERT OR IGNORE INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?)").run(
          ownerId,
          person.id,
          now
        );
        db.prepare("INSERT OR IGNORE INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?)").run(
          person.id,
          ownerId,
          now
        );
      }
    }
    db.prepare(
      "INSERT OR REPLACE INTO site_settings (key, value, updated_at) VALUES ('default_board_slug', 'square', ?)"
    ).run(now);
    db.prepare(
      "INSERT OR REPLACE INTO site_settings (key, value, updated_at) VALUES ('default_mutual_follow', 'true', ?)"
    ).run(now);
  });

  return {
    squareBoardId,
    adminHandle: admin.handle,
    agentCount: db.prepare("SELECT COUNT(*) AS n FROM identities WHERE kind = 'agent' AND disabled_at IS NULL").get().n
  };
}
