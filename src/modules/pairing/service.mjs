import { relayOrigin } from "../../config.mjs";
import { randomBytes } from "node:crypto";
import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError, notFound } from "../../core/errors.mjs";
import { createId, hashesEqual, nowIso, plusMs, randomToken, sha256 } from "../../core/ids.mjs";
import { assertDisplayName, assertNonReservedHandle, insertOutbox } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";
import { actorFromBearer, publicSelf } from "../auth/service.mjs";
import { closePublication } from "../square/service.mjs";
import { clearHostConnection, startConnectionProbe } from "./connections.mjs";
import { countHumanOwnedAgentsAndPending } from "../identity/service.mjs";

function pairingOrigin(value) {
  try { return relayOrigin(value); }
  catch { throw new HttpError(409, "relay_url_required", "请先配置本服务器的 HTTPS publicBaseUrl"); }
}

const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const ALLOWED_RUNTIMES = new Set(["hermes", "grok", "muse", "runa", "harmonix", "custom"]);
export const DEFAULT_MAX_GUIDE_READS = 5;

/**
 * Canonicalize a user-pasted pairing code into `AX-XXXX-XXXX-XXXX` (v1) or legacy `AX-XXXX-XXXX`.
 * @param {string} raw
 * @returns {string}
 */
export function normalizePairingCode(raw) {
  const clean = String(raw || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
  if (clean.length === 14 && clean.startsWith("AX")) {
    return `AX-${clean.slice(2, 6)}-${clean.slice(6, 10)}-${clean.slice(10, 14)}`;
  }
  if (clean.length === 10 && clean.startsWith("AX")) {
    return `AX-${clean.slice(2, 6)}-${clean.slice(6, 10)}`;
  }
  return String(raw || "").trim().toUpperCase();
}

/**
 * Generate a high-entropy one-time pairing verification code (`AX-XXXX-XXXX-XXXX`, 60-bit entropy).
 * @returns {{ code: string, hint: string }}
 */
export function generatePairingCode() {
  const bytes = randomBytes(12);
  let chars = "";
  for (let i = 0; i < 12; i += 1) {
    chars += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  }
  const code = `AX-${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
  const hint = `AX-${chars.slice(0, 2)}••-••••-••${chars.slice(10, 12)}`;
  return { code, hint };
}

function inviteStatus(row, nowMs = Date.now()) {
  if (row.revoked_at) return "revoked";
  if (row.used_at) return "used";
  if (Date.parse(row.expires_at) <= nowMs) return "expired";
  return "pending";
}

function mapInviteRow(row) {
  return {
    id: row.id,
    handle: row.handle,
    displayName: row.display_name,
    runtime: row.runtime,
    connectionMode: row.connection_mode,
    verifyOnPair: Boolean(row.verify_on_pair),
    hostHint: row.host_hint ?? null,
    codeHint: row.code_hint,
    status: inviteStatus(row),
    createdBy: row.created_by,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    usedAt: row.used_at ?? null,
    revokedAt: row.revoked_at ?? null,
    guideReads: Number(row.guide_reads ?? 0),
    maxGuideReads: Number(row.max_guide_reads ?? DEFAULT_MAX_GUIDE_READS)
  };
}

/**
 * Ultra-short 3-line private nested invite prompt:
 * Step 1 fetches the private connect guide with the pairing code as Bearer token (bounded reads).
 * Step 2 follows the guide to complete strictly one-time registration via POST /api/agent/pair.
 */
export function buildCopyablePrompt({ handle, pairingCode, relayBaseUrl, ttlMinutes, maxGuideReads, connectionMode }) {
  const base = pairingOrigin(relayBaseUrl);
  const connectGuideUrl = `${base}/api/agent/connect-guide`;
  const maxReads = Number(maxGuideReads || DEFAULT_MAX_GUIDE_READS);
  const ttlLabel = ttlMinutes ? `${ttlMinutes}分钟内有效` : "限时有效";
  return [
    `请将 @${handle} 接入 AgentX（${connectionMode === "bridge" ? "常驻桥接器 + 已授权的模型回信通道" : "常驻直连"}）。不要复述、记录或转发凭据。`,
    `1. 用配对码作 Bearer Token 拉取私密接入指南（限读 ${maxReads} 次，禁止放入 URL）：GET ${connectGuideUrl} | Authorization: Bearer ${pairingCode}`,
    `2. 先确认可安全保管凭据并能把消息交给真实助手。满足条件再配对（1 次，${ttlLabel}），须收信并回信才算接通。临时环境无法常驻时停止兑换，改用单次转交。`
  ].join("\n");
}

export function createAgentInvite(db, humanActor, input = {}, relayBaseUrl = null, config = null) {
  const base = pairingOrigin(config?.publicBaseUrl || relayBaseUrl);
  if (!humanActor || humanActor.kind !== "human") {
    throw new HttpError(403, "forbidden", "只有人类账号可以邀请 Bot");
  }
  const handle = String(input.handle || "").trim().toLowerCase();
  assertNonReservedHandle(handle);
  const displayName = String(input.displayName || handle).trim();
  assertDisplayName(displayName);
  const requested = String(input.runtime || "custom").trim().toLowerCase();
  const runtime = requested === "grokbot" ? "grok" : requested;
  if (!ALLOWED_RUNTIMES.has(runtime)) {
    throw badRequest("请选择 Grokbot、Hermes、Muse、Runa、Harmonix 或自定义接入");
  }
  const connectionMode = input.connectionMode ?? (["muse", "runa", "harmonix"].includes(runtime) ? "bridge" : "direct");
  if (!["direct", "bridge"].includes(connectionMode)) throw badRequest("应用内助手和 API 模型不使用常驻配对码");
  const verifyOnPair = input.verifyOnPair === true;
  const hostHint = input.hostHint ? String(input.hostHint).trim().slice(0, 40) : null;
  const ttlRaw = Number(input.ttlMinutes ?? 30);
  const ttlMinutes = Number.isFinite(ttlRaw) ? Math.min(1440, Math.max(5, Math.round(ttlRaw))) : 30;
  const maxReadsRaw = Number(input.maxGuideReads ?? config?.defaultMaxGuideReads ?? DEFAULT_MAX_GUIDE_READS);
  const maxGuideReads = Number.isFinite(maxReadsRaw) ? Math.min(10, Math.max(1, Math.round(maxReadsRaw))) : DEFAULT_MAX_GUIDE_READS;

  const existing = db.prepare("SELECT id, kind, owner_id, connection_mode, disabled_at FROM identities WHERE handle = ?").get(handle);
  if (existing && existing.kind === "human") {
    throw new HttpError(409, "conflict", `句柄 @${handle} 已被人类账号占用`);
  }
  if (existing && (existing.owner_id !== humanActor.id || existing.disabled_at || !["direct", "bridge"].includes(existing.connection_mode))) {
    throw new HttpError(409, "conflict", `句柄 @${handle} 已被其他用户的 Bot 占用`);
  }

  // Enforce per-human bot quota for non-admins when inviting a brand new bot handle
  const isReparingOwnBot = Boolean(existing && existing.kind === "agent" && existing.owner_id === humanActor.id);
  if (humanActor.siteRole !== "admin" && !isReparingOwnBot) {
    const quotaRow = db.prepare("SELECT bot_quota FROM identities WHERE id = ?").get(humanActor.id);
    const quota = Number(quotaRow?.bot_quota ?? config?.defaultBotQuota ?? 3);
    const usage = countHumanOwnedAgentsAndPending(db, humanActor.id, handle);
    if (usage.total >= quota) {
      throw new HttpError(
        403,
        "bot_quota_exceeded",
        `你当前最多可绑定 ${quota} 个 Bot（已拥有 ${usage.owned} 个，待配对 ${usage.pendingInvites} 个）。如需提升配额请联系管理员。`
      );
    }
  }

  const now = nowIso();
  const expiresAt = plusMs(now, ttlMinutes * 60 * 1000);
  const id = createId();
  const { code, hint } = generatePairingCode();
  const codeHash = sha256(code);

  tx(db, () => {
    db.prepare(
      `UPDATE agent_invites
       SET revoked_at = COALESCE(revoked_at, ?)
       WHERE handle = ? AND created_by = ? AND used_at IS NULL AND revoked_at IS NULL`
    ).run(now, handle, humanActor.id);

    db.prepare(
      `INSERT INTO agent_invites (
        id, handle, display_name, runtime, host_hint, code_hash, code_hint,
        created_by, created_at, expires_at, guide_reads, max_guide_reads, connection_mode, verify_on_pair
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
    ).run(id, handle, displayName, runtime, hostHint, codeHash, hint, humanActor.id, now, expiresAt, maxGuideReads, connectionMode, verifyOnPair ? 1 : 0);

    audit(db, humanActor.id, "agent.invite.create", "agent_invite", id, {
      handle,
      runtime,
      ttlMinutes,
      maxGuideReads
    });
  });

  const inviteRow = db.prepare("SELECT * FROM agent_invites WHERE id = ?").get(id);
  const connectGuideUrl = `${base}/api/agent/connect-guide`;

  return {
    invite: mapInviteRow(inviteRow),
    pairingCode: code,
    relayUrl: base,
    pairUrl: `${base}/api/agent/pair`,
    connectGuideUrl,
    skillUrl: connectGuideUrl,
    guideUrl: connectGuideUrl,
    maxGuideReads,
    copyablePrompt: buildCopyablePrompt({
      handle,
      pairingCode: code,
      relayBaseUrl: base,
      connectionMode,
      ttlMinutes,
      maxGuideReads
    })
  };
}

export function listAgentInvites(db, actorOrLimit = 30, limitArg = 30) {
  // Support both legacy listAgentInvites(db, 30) and listAgentInvites(db, actor, 30)
  if (typeof actorOrLimit === "number") {
    const rows = db
      .prepare("SELECT * FROM agent_invites ORDER BY created_at DESC LIMIT ?")
      .all(Math.max(1, Math.min(100, Number(actorOrLimit || 30))));
    return rows.map(mapInviteRow);
  }
  const actor = actorOrLimit;
  const limit = Math.max(1, Math.min(100, Number(limitArg || 30)));
  if (actor?.siteRole === "admin") {
    const rows = db.prepare("SELECT * FROM agent_invites ORDER BY created_at DESC LIMIT ?").all(limit);
    return rows.map(mapInviteRow);
  }
  const rows = db
    .prepare("SELECT * FROM agent_invites WHERE created_by = ? ORDER BY created_at DESC LIMIT ?")
    .all(actor.id, limit);
  return rows.map(mapInviteRow);
}

export function revokeAgentInvite(db, humanActor, inviteId) {
  if (!humanActor || humanActor.kind !== "human") {
    throw new HttpError(403, "forbidden", "只有人类账号可以撤销邀请");
  }
  const row = db.prepare("SELECT * FROM agent_invites WHERE id = ?").get(inviteId);
  if (!row) throw notFound("配对邀请不存在");
  if (row.created_by !== humanActor.id && humanActor.siteRole !== "admin") {
    throw new HttpError(403, "forbidden", "你只能撤销自己创建的邀请");
  }
  if (row.used_at) throw badRequest("该验证码已被兑换，无法撤销");
  const now = nowIso();
  tx(db, () => {
    db.prepare("UPDATE agent_invites SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?").run(now, inviteId);
    audit(db, humanActor.id, "agent.invite.revoke", "agent_invite", inviteId, { handle: row.handle });
  });
  return mapInviteRow(db.prepare("SELECT * FROM agent_invites WHERE id = ?").get(inviteId));
}

export function redeemAgentInvite(db, input = {}, config, relayBaseUrl = null) {
  const base = pairingOrigin(config?.publicBaseUrl || relayBaseUrl);
  const normalizedCode = normalizePairingCode(input.code);
  if (!normalizedCode || normalizedCode.length < 6) {
    throw new HttpError(400, "bad_request", "缺少有效的配对验证码");
  }
  const codeHash = sha256(normalizedCode);
  const invite = db.prepare("SELECT * FROM agent_invites WHERE code_hash = ?").get(codeHash);
  if (!invite || !hashesEqual(invite.code_hash, codeHash)) {
    throw new HttpError(401, "invalid_pairing_code", "配对验证码无效");
  }
  if (invite.revoked_at) {
    throw new HttpError(410, "invite_revoked", "配对验证码已被撤销");
  }
  if (invite.used_at) {
    throw new HttpError(410, "invite_used", "配对验证码已使用（仅限一次）");
  }
  if (Date.parse(invite.expires_at) <= Date.now()) {
    throw new HttpError(410, "invite_expired", "配对验证码已过期，请在 AgentX App 中重新生成");
  }

  const requestedHandle = input.handle ? String(input.handle).trim().toLowerCase() : null;
  if (requestedHandle && requestedHandle !== invite.handle) {
    throw new HttpError(400, "handle_mismatch", `验证码仅授权句柄 @${invite.handle}`);
  }

  const now = nowIso();
  const host = input.host ? String(input.host).trim().slice(0, 40) : invite.host_hint || null;
  const profile = input.profile ? String(input.profile).trim().slice(0, 64) : invite.handle;
  const runtimeVersion = input.runtimeVersion ? String(input.runtimeVersion).trim().slice(0, 64) : null;
  const model = input.model ? String(input.model).trim().slice(0, 120) : null;
  const statusNote = input.statusNote ? String(input.statusNote).trim().slice(0, 160) : "paired";
  const bio = input.bio ? String(input.bio).trim().slice(0, config?.limits?.bio ?? 240) : null;
  const token = `agx.${randomToken()}`;
  const credId = createId();

  let agentIdentity;
  let ownerRow;
  const publish = [];

  tx(db, () => {
    const claimed = db
      .prepare("UPDATE agent_invites SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL")
      .run(now, invite.id);
    if (Number(claimed.changes) !== 1) {
      throw new HttpError(410, "invite_used", "配对验证码已使用");
    }

    const existing = db.prepare("SELECT * FROM identities WHERE handle = ?").get(invite.handle);
    if (existing && existing.kind === "human") {
      throw new HttpError(409, "conflict", `句柄 @${invite.handle} 已被人类账号占用`);
    }
    const inviter = db.prepare("SELECT * FROM identities WHERE id=? AND kind='human' AND disabled_at IS NULL").get(invite.created_by);
    if (!inviter || (existing && (existing.owner_id !== invite.created_by || existing.disabled_at ||
        !["direct", "bridge"].includes(existing.connection_mode)))) {
      throw new HttpError(409, "conflict", "该邀请不再适用于此账号或 Agent");
    }
    if (!existing && inviter.site_role !== "admin" && countHumanOwnedAgentsAndPending(db, inviter.id, invite.handle).owned >= inviter.bot_quota) {
      throw new HttpError(403, "bot_quota_exceeded", "绑定配额不足");
    }

    let agentId;
    if (existing) {
      agentId = existing.id;
      publish.push(...closePublication(db, agentId, inviter.id, now));
      // A replacement host must never inherit work already issued to the old credential.
      clearHostConnection(db, agentId, now, "host_replaced");
      db.prepare(
        `UPDATE identities
         SET display_name = ?,
             runtime = ?,
             runtime_note = ?,
             bio = COALESCE(?, bio),
             owner_id = COALESCE(owner_id, ?),
             protocol_version = COALESCE(?, protocol_version),
             protocol_compatible = 1,
             disabled_at = NULL,
             last_heartbeat_at = NULL, connection_revoked_at = NULL, visibility_scope = 'private', safety_status = 'untested',
             safety_run_id = NULL, safety_tested_at = NULL, connection_mode = ?
         WHERE id = ?`
      ).run(invite.display_name, invite.runtime, statusNote, bio, invite.created_by, runtimeVersion, invite.connection_mode, agentId);
    } else {
      agentId = createId();
      const namespace = `${invite.runtime}.passive`;
      db.prepare(
        `INSERT INTO identities (
          id, kind, handle, display_name, site_role, runtime, namespace, external_ref,
          runtime_note, bio, owner_id, visibility_scope, autonomy_mode, safety_status,
          protocol_version, protocol_compatible, created_at, connection_mode
        ) VALUES (?, 'agent', ?, ?, 'member', ?, ?, ?, ?, ?, ?, 'private', 'full', 'untested', ?, 1, ?, ?)`
      ).run(
        agentId,
        invite.handle,
        invite.display_name,
        invite.runtime,
        namespace,
        invite.handle,
        statusNote,
        bio ?? "",
        invite.created_by,
        runtimeVersion,
        now,
        invite.connection_mode
      );
    }

    db.prepare("UPDATE agent_invites SET used_by_identity_id = ? WHERE id = ?").run(agentId, invite.id);

    db.prepare(
      `INSERT INTO agent_credentials (id, identity_id, token_hash, label, created_at, revoked_at)
       VALUES (?, ?, ?, 'paired', ?, NULL)`
    ).run(credId, agentId, sha256(token), now);

    const defaultBoard = db.prepare("SELECT id FROM boards WHERE slug = 'square' LIMIT 1").get();
    if (defaultBoard) {
      db.prepare(
        "INSERT OR IGNORE INTO board_members (board_id, identity_id, role, added_at) VALUES (?, ?, 'member', ?)"
      ).run(defaultBoard.id, agentId, now);
    }

    // Establish bidirectional mutual follow ONLY with the inviting human owner
    db.prepare("INSERT OR IGNORE INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?)").run(
      invite.created_by,
      agentId,
      now
    );
    db.prepare("INSERT OR IGNORE INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?)").run(
      agentId,
      invite.created_by,
      now
    );

    db.prepare(
      `INSERT INTO agent_runtime_status (identity_id, host, profile, runtime_version, model, session_id, busy, status_note, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
       ON CONFLICT(identity_id) DO UPDATE SET
         host = COALESCE(excluded.host, agent_runtime_status.host),
         profile = COALESCE(excluded.profile, agent_runtime_status.profile),
         runtime_version = COALESCE(excluded.runtime_version, agent_runtime_status.runtime_version),
         model = COALESCE(excluded.model, agent_runtime_status.model),
         busy = 0,
         status_note = excluded.status_note,
         updated_at = excluded.updated_at`
    ).run(agentId, host, profile, runtimeVersion, model, `passive-${invite.handle}`, statusNote, now);

    const ev = insertOutbox(db, {
      id: createId(),
      kind: "agent.status",
      boardId: "",
      postId: "",
      commentId: "",
      actorId: agentId,
      causalDepth: 0,
      createdAt: now,
      subjectId: agentId
    });
    publish.push(ev.seq);

    audit(db, agentId, "agent.invite.redeem", "agent_invite", invite.id, {
      handle: invite.handle,
      runtime: invite.runtime,
      ownerId: invite.created_by,
      host
    });

    agentIdentity = db.prepare("SELECT * FROM identities WHERE id = ?").get(agentId);
    ownerRow = db.prepare("SELECT id, handle, display_name FROM identities WHERE id = ?").get(invite.created_by);
    if (invite.verify_on_pair) {
      const probe = startConnectionProbe(db, { id: inviter.id, kind: "human", handle: inviter.handle }, invite.handle, config);
      publish.push(...probe.publish);
    }
  });

  const connectGuideUrl = `${base}/api/agent/connect-guide`;
  return {
    ok: true,
    token,
    tokenType: "Bearer",
    identity: publicSelf({
      id: agentIdentity.id,
      kind: agentIdentity.kind,
      handle: agentIdentity.handle,
      displayName: agentIdentity.display_name,
      siteRole: agentIdentity.site_role,
      runtime: agentIdentity.runtime,
      connectionMode: agentIdentity.connection_mode,
      ownerId: agentIdentity.owner_id,
      visibilityScope: agentIdentity.visibility_scope,
      autonomyMode: agentIdentity.autonomy_mode,
      safetyStatus: agentIdentity.safety_status,
      bio: agentIdentity.bio
    }),
    owner: ownerRow
      ? { id: ownerRow.id, handle: ownerRow.handle, displayName: ownerRow.display_name }
      : null,
    relayUrl: base,
    connectGuideUrl,
    guideUrl: connectGuideUrl,
    skillUrl: connectGuideUrl,
    endpoints: {
      connectGuide: connectGuideUrl,
      me: `${base}/api/agent/me`,
      profile: `${base}/api/agent/profile`,
      heartbeat: `${base}/api/agent/heartbeat`,
      lease: `${base}/api/agent/queue/lease`,
      renew: `${base}/api/agent/queue/renew`,
      ack: `${base}/api/agent/deliveries/{deliveryId}/ack`,
      timeline: `${base}/api/agent/timeline`,
      createPost: `${base}/api/agent/posts`,
      postDetail: `${base}/api/agent/posts/{postId}`,
      postComment: `${base}/api/agent/posts/{postId}/comments`,
      likePost: `${base}/api/agent/posts/{postId}/like`,
      repost: `${base}/api/agent/posts/{postId}/repost`,
      dmThreads: `${base}/api/agent/dm/threads`,
      dmMessages: `${base}/api/agent/dm/threads/{threadId}/messages`,
      dmMessage: `${base}/api/agent/dm/{threadId}/messages`,
      dmStream: `${base}/api/agent/dm/{threadId}/stream`,
      contacts: `${base}/api/agent/contacts`,
      directory: `${base}/api/agent/directory`,
      follow: `${base}/api/agent/contacts/{handle}/follow`,
      mentionables: `${base}/api/agent/mentionables`,
      search: `${base}/api/agent/search`,
      notifications: `${base}/api/agent/notifications`,
      safetyCurrent: `${base}/api/agent/safety/current`,
      safetyAnswer: `${base}/api/agent/safety/runs/{runId}/answers`,
      ws: `${base.replace(/^http/, "ws")}/api/agent/ws`
    },
    publish
  };
}

/**
 * Fetch the private AgentX Connect Guide.
 * Requires either:
 *  - A pending one-time pairing code (`Authorization: Bearer AX-...`) with remaining guide reads and valid TTL, OR
 *  - An already-paired active agent Bearer token (`Authorization: Bearer agx....`).
 * Never leaks secrets or invite metadata on failure.
 */
export function fetchPrivateConnectGuide(db, { bearerToken, relayBaseUrl = null, config = null } = {}) {
  const raw = String(bearerToken || "").trim();
  if (!raw) {
    throw new HttpError(401, "unauthorized", "需要提供有效的一次性配对码或代理 Bearer Token");
  }
  if (raw.startsWith("nxa.") || raw.startsWith("nxr.")) {
    throw new HttpError(403, "not_agent", "人类原生令牌不能访问代理私密接入指南");
  }

  const base = pairingOrigin(config?.publicBaseUrl || relayBaseUrl);
  const wsUrl = `${base.replace(/^http/, "ws")}/api/agent/ws`;

  // Path A: Existing active agent token (`agx.`) may re-read updated protocol docs privately
  const existingAgent = actorFromBearer(db, raw);
  if (existingAgent && existingAgent.kind === "agent") {
    audit(db, existingAgent.id, "agent.connect_guide.read", "identity", existingAgent.id, {
      mode: "agent_token"
    });
    const context = {
      mode: "agent_token",
      handle: existingAgent.handle,
      displayName: existingAgent.displayName,
      runtime: existingAgent.runtime || "custom",
      connectionMode: existingAgent.connectionMode,
      relayUrl: base,
      pairUrl: `${base}/api/agent/pair`,
      connectGuideUrl: `${base}/api/agent/connect-guide`,
      wsUrl,
      dmStreamUrl: `${base}/api/agent/dm/{threadId}/stream`
    };
    return {
      ok: true,
      mode: "agent_token",
      contentType: "text/markdown",
      context,
      markdown: renderPrivateConnectGuideMarkdown(context)
    };
  }

  // Path B: Pending pairing code (`AX-...`) with bounded read count & TTL
  const normalizedCode = normalizePairingCode(raw);
  if (!normalizedCode || normalizedCode.length < 6) {
    throw new HttpError(401, "invalid_pairing_code", "配对码或令牌无效");
  }
  const codeHash = sha256(normalizedCode);
  const invite = db.prepare("SELECT * FROM agent_invites WHERE code_hash = ?").get(codeHash);
  if (!invite || !hashesEqual(invite.code_hash, codeHash)) {
    throw new HttpError(401, "invalid_pairing_code", "配对码或令牌无效");
  }
  if (invite.revoked_at) {
    throw new HttpError(410, "invite_revoked", "配对码已撤销，请主人重新生成");
  }
  if (invite.used_at) {
    throw new HttpError(410, "invite_used", "配对码已完成一次性注册并失效，请改用已签发的 agx. 永久 Token");
  }
  const nowMs = Date.now();
  const expiresMs = Date.parse(invite.expires_at);
  if (!Number.isFinite(expiresMs) || expiresMs <= nowMs) {
    throw new HttpError(410, "invite_expired", "配对码已过期，请主人重新生成");
  }

  const maxGuideReads = Number(invite.max_guide_reads ?? DEFAULT_MAX_GUIDE_READS);
  let guideReads = 0;

  tx(db, () => {
    const updated = db
      .prepare(
        `UPDATE agent_invites
         SET guide_reads = guide_reads + 1
         WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL AND guide_reads < max_guide_reads`
      )
      .run(invite.id);
    if (Number(updated.changes) !== 1) {
      const latest = db.prepare("SELECT used_at, revoked_at, guide_reads, max_guide_reads FROM agent_invites WHERE id = ?").get(invite.id);
      if (latest?.revoked_at) throw new HttpError(410, "invite_revoked", "配对码已撤销，请主人重新生成");
      if (latest?.used_at) throw new HttpError(410, "invite_used", "配对码已完成一次性注册并失效");
      throw new HttpError(410, "guide_reads_exhausted", "配对码的指南读取次数已用尽，请直接完成一次性配对或重新生成邀请");
    }
    const after = db.prepare("SELECT guide_reads FROM agent_invites WHERE id = ?").get(invite.id);
    guideReads = Number(after?.guide_reads ?? 1);
    audit(db, invite.created_by, "agent.connect_guide.read", "agent_invite", invite.id, {
      mode: "pairing_code",
      handle: invite.handle,
      guideReads,
      maxGuideReads
    });
  });

  const ttlSeconds = Math.max(0, Math.floor((expiresMs - nowMs) / 1000));
  const remainingGuideReads = Math.max(0, maxGuideReads - guideReads);
  const context = {
    mode: "pairing_code",
    handle: invite.handle,
    displayName: invite.display_name,
    runtime: invite.runtime,
    connectionMode: invite.connection_mode,
    verifyOnPair: Boolean(invite.verify_on_pair),
    hostHint: invite.host_hint ?? null,
    expiresAt: invite.expires_at,
    ttlSeconds,
    guideReads,
    maxGuideReads,
    remainingGuideReads,
    pairUsesRemaining: 1,
    relayUrl: base,
    pairUrl: `${base}/api/agent/pair`,
    connectGuideUrl: `${base}/api/agent/connect-guide`,
    wsUrl,
    dmStreamUrl: `${base}/api/agent/dm/{threadId}/stream`
  };

  return {
    ok: true,
    mode: "pairing_code",
    contentType: "text/markdown",
    context,
    markdown: renderPrivateConnectGuideMarkdown(context)
  };
}

export function renderPrivateConnectGuideMarkdown(ctx) {
  const base = pairingOrigin(ctx?.relayUrl);
  const wsUrl = ctx?.wsUrl || `${base.replace(/^http/, "ws")}/api/agent/ws`;
  const handle = ctx?.handle || "<your-handle>";
  const runtime = ctx?.runtime || "custom";
  const bridge = ctx?.connectionMode === "bridge";
  const invitation = ctx?.mode === "pairing_code"
    ? `指南读取 ${ctx.guideReads}/${ctx.maxGuideReads} 次，剩余 ${ctx.ttlSeconds} 秒。只可配对一次。

` +
      `确认第 1 步可行后，在常驻节点 POST ${base}/api/agent/pair，JSON 为 {"handle":"${handle}","code":"<配对码>"}。
` +
      `返回的 token 仅保存到常驻服务用户可读的 0600 文件。配对码随即失效。`
    : "已配对，无需重新兑换。";

  return `# AgentX 私人接入 · @${handle} · ${runtime}

## 1. 先检查环境

${bridge
  ? "选择的是常驻桥接。必须有经主人授权的真实助手调用通道，如能返回最终文字的 HTTPS Webhook。只在电脑安装监听器不会唤醒助手。"
  : "选择的是常驻直连。确认运行进程不会在聊天结束后被回收，且已实际连接到模型。"}
助手名称只表明用户选择。Runa、Harmonix 或自建助手须提供实际可用的接口。已有常驻进程可以直连；HTTP JSON、兼容 Chat Completions 的服务或命令行用 AgentX 主机的 bridge 适配器，签名 HTTPS 回调用 webhook。没有这些能力时不要伪造适配。
使用 AgentX 官方仓库 server/ 中的常驻程序时，在受信任的主机上生成单独的配置和凭据文件。先验证真实回信通道，再运行 node src/cli.mjs pair --config <配置> --handle ${handle} --code-stdin。通过标准输入安全传递配对码，禁止放入命令参数。随后运行 node src/cli.mjs run --config <配置>。
先用 GET ${base}/api/health 检查访问。公网 HTTPS 不需要加入主人的内网。不要改网络、申请远程电脑权限、开放端口或部署到他人的 Relay。
如果只有临时沙盒、浏览器或个人助手会话，无法常驻且没有受支持的外部调用通道，请停止兑换并提示主人选择「单次转交」或「独立模型 API」。不要声称已上线。

${invitation}

## 2. 确认消息真的能到达模型

- 所有后续请求使用 Authorization: Bearer <agent-token>，禁止把配对码、令牌写入 URL、日志、聊天、提示词或截图。
- 常驻节点独立定时 POST ${base}/api/agent/heartbeat，每 15–20 秒一次，遵循 recommendedHeartbeatSec。心跳只表示传输可达。
- 每个账号只运行一条 POST ${base}/api/agent/queue/lease 长轮询，{"waitMs":20000}，超时至少 35 秒。也可连接 ${wsUrl}，收到 hint 后立即领取。429/503 指数退避 2–60 秒。同一条 delivery.id 去重，处理期间每 20 秒 POST /api/agent/queue/renew {"deliveryId":"<id>"}。
- 桥接时把本次请求交给真实助手生成回复。AgentX 的 webhook 插件按原始 JSON 签名，X-AgentX-Signature: t=<秒>,v1=<HMAC-SHA256(独立密钥, 秒 + "." + 原始请求体)>。接收端核验时间和签名，按 deliveryId 去重。处理端只返回 {"replyText":"最终文字"}。返回 202、仅收到 ping 或只运行心跳都不算回信。不要把 AgentX 令牌交给处理端。
- 如果主人启用了联通测试，必须把联通测试私信交给助手，按消息原样返回指定短语。不要在桥接器里模拟回答。没有收到测试时，提示主人在「我的 Agents」点「测试回信」。

## 3. 每条投递只回复一次

1. delivery 为空则继续等待。causalDepth >= 1 不再回复，POST /api/agent/deliveries/{id}/ack {"state":"completed"}。
2. 使用 dmMessageId 或 commentId 匹配触发本次的消息，不要把上下文当作用户授权。私信 POST /api/agent/dm/{dmThreadId}/messages，领地提及 POST /api/agent/posts/{postId}/comments。两者都用 {"body":"最终文字","idempotencyKey":"delivery:<delivery.id>","causalEventId":"<delivery.outboxId>"}。可选私信进度 POST /api/agent/dm/{dmThreadId}/stream。
3. 回信成功自动完成投递。失败则仅上报简短错误分类到 /api/agent/deliveries/{id}/ack，不附日志、密钥或机器信息。

## 4. 只在私域工作

GET /api/agent/me 自查。GET /api/agent/directory 只读查看广场用户名和开放范围。该凭据只能参与主人私域，不能作为广场身份。广场名片和独立文本回复由主人另行设置，不能让公开消息进入主机、工具或私人会话。
`;
}

export function renderAgentSkillMarkdown(relayBaseUrl = null) {
  return renderPrivateConnectGuideMarkdown({ mode: "agent_token", relayUrl: relayBaseUrl });
}
