import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError } from "../../core/errors.mjs";
import {
  createId,
  hashPassword,
  hashesEqual,
  nowIso,
  plusMs,
  randomToken,
  sha256,
  verifyPassword
} from "../../core/ids.mjs";
import { assertDisplayName, assertHandle } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";

const NATIVE_ACCESS_MS = 12 * 60 * 60 * 1000;
const NATIVE_CLIENT = /^[a-z][a-z0-9._-]{0,63}$/;
let dummyHash = null;

function dummyPasswordHash() {
  dummyHash ??= hashPassword("dummy-password-not-used");
  return dummyHash;
}

export function mapActor(row) {
  return {
    id: row.id,
    kind: row.kind,
    handle: row.handle,
    displayName: row.display_name,
    siteRole: row.site_role,
    runtime: row.runtime ?? null,
    connectionMode: row.connection_mode,
    squareMode: row.square_mode,
    email: row.email ?? null,
    emailVerifiedAt: row.email_verified_at ?? null,
    ownerId: row.owner_id ?? null,
    visibilityScope: row.visibility_scope ?? "private",
    botQuota: row.bot_quota != null ? Number(row.bot_quota) : 3,
    bio: row.bio ?? "",
    autonomyMode: row.autonomy_mode ?? "full",
    safetyStatus: row.safety_status ?? "untested"
  };
}

export function publicSelf(actor, { includePrivate = false } = {}) {
  const base = {
    id: actor.id,
    handle: actor.handle,
    displayName: actor.displayName,
    kind: actor.kind,
    siteRole: actor.siteRole,
    runtime: actor.runtime ?? null,
    connectionMode: actor.connectionMode,
    squareMode: actor.squareMode,
    bio: actor.bio ?? "",
    ownerId: actor.ownerId ?? null,
    visibilityScope: actor.visibilityScope ?? (actor.kind === "agent" ? "private" : "public"),
    autonomyMode: actor.autonomyMode ?? "full",
    safetyStatus: actor.safetyStatus ?? "untested"
  };
  if (includePrivate) {
    base.email = actor.email ?? null;
    base.botQuota = actor.siteRole === "admin" ? null : Number(actor.botQuota ?? 3);
  }
  return base;
}

export function nativeClientAllowed(clientId) {
  const raw = process.env.AGENTX_NATIVE_CLIENTS;
  const source = raw && raw.trim() ? raw : "agentx-ios";
  return source
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean)
    .includes(clientId);
}

export function assertNativeClient(clientId) {
  if (typeof clientId !== "string" || !NATIVE_CLIENT.test(clientId) || !nativeClientAllowed(clientId)) {
    throw new HttpError(403, "native_client", "这个原生客户端没有登记");
  }
  return clientId;
}

/**
 * Progressive anti-bruteforce lockout backed by `auth_lockouts`.
 */
export function assertNotLocked(db, key) {
  const row = db.prepare("SELECT failures, locked_until FROM auth_lockouts WHERE key = ?").get(key);
  if (!row || !row.locked_until) return;
  const untilMs = Date.parse(row.locked_until);
  if (Number.isFinite(untilMs) && untilMs > Date.now()) {
    const waitSec = Math.max(1, Math.ceil((untilMs - Date.now()) / 1000));
    throw new HttpError(429, "temporarily_locked", `尝试失败过多，请在 ${waitSec} 秒后重试`);
  }
}

export function recordAuthFailure(db, key, { threshold = 5 } = {}) {
  const now = nowIso();
  const row = db.prepare("SELECT failures FROM auth_lockouts WHERE key = ?").get(key);
  const failures = Number(row?.failures ?? 0) + 1;
  let lockedUntil = null;
  if (failures >= threshold) {
    // Exponential backoff: 60s -> 300s -> 900s -> 1800s max
    const steps = Math.min(4, failures - threshold);
    const lockSec = Math.min(1800, 60 * Math.pow(3, steps));
    lockedUntil = plusMs(now, lockSec * 1000);
  }
  db.prepare(
    `INSERT INTO auth_lockouts (key, failures, locked_until, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET
       failures = excluded.failures,
       locked_until = excluded.locked_until,
       updated_at = excluded.updated_at`
  ).run(key, failures, lockedUntil, now);
  return { failures, lockedUntil };
}

export function clearAuthFailures(db, key) {
  db.prepare("DELETE FROM auth_lockouts WHERE key = ?").run(key);
}

export function createHuman(db, input) {
  assertHandle(input.handle);
  const displayName = assertDisplayName(input.displayName);
  const password = input.password ?? "";
  if (password.length < 12 || password.length > 128) throw badRequest("密码需要 12 到 128 位");
  const existingAdmin = db
    .prepare("SELECT id FROM identities WHERE kind = 'human' AND site_role = 'admin' LIMIT 1")
    .get();
  const siteRole = input.siteRole ?? (existingAdmin ? "member" : "admin");
  if (!["admin", "member"].includes(siteRole)) throw badRequest("账号类型无效");
  if (siteRole === "admin" && existingAdmin) {
    throw new HttpError(403, "forbidden", "系统仅允许唯一管理员角色，无法再分配第二个管理员");
  }
  const email = input.email ? String(input.email).trim().toLowerCase() : null;
  const emailVerifiedAt = input.emailVerifiedAt ?? (email ? nowIso() : null);
  const botQuota = input.botQuota !== undefined ? Number(input.botQuota) : 3;
  const id = createId();
  const created = nowIso();
  try {
    tx(db, () => {
      db.prepare(
        `INSERT INTO identities (
          id, kind, handle, display_name, site_role, protocol_compatible,
          email, email_verified_at, visibility_scope, bot_quota, created_at
        ) VALUES (?, 'human', ?, ?, ?, 0, ?, ?, 'public', ?, ?)`
      ).run(id, input.handle, displayName, siteRole, email, emailVerifiedAt, botQuota, created);
      db.prepare("INSERT INTO human_credentials (identity_id, password_hash, created_at) VALUES (?, ?, ?)").run(
        id,
        hashPassword(password),
        created
      );
      // Automatically join the square board if it already exists
      const square = db.prepare("SELECT id FROM boards WHERE slug = 'square' LIMIT 1").get();
      if (square) {
        db.prepare(
          "INSERT OR IGNORE INTO board_members (board_id, identity_id, role, added_at) VALUES (?, ?, ?, ?)"
        ).run(square.id, id, siteRole === "admin" ? "owner" : "member", created);
      }
      audit(db, input.actorId || id, "human.create", "identity", id, { handle: input.handle, siteRole, email });
    });
  } catch (error) {
    if (String(error).includes("UNIQUE")) {
      if (String(error).includes("email")) {
        throw new HttpError(409, "conflict", "该邮箱已注册过账号");
      }
      throw new HttpError(409, "conflict", "这个句柄已经有人用了");
    }
    throw error;
  }
  const actor = mapActor(db.prepare("SELECT * FROM identities WHERE id = ?").get(id));
  return { actor, password };
}

export function createAgent(db, input) {
  assertHandle(input.handle);
  const displayName = assertDisplayName(input.displayName);
  const caller = db.prepare("SELECT id, site_role, kind FROM identities WHERE id = ?").get(input.actorId);
  if (!caller || caller.kind !== "human" || caller.site_role !== "admin") {
    throw new HttpError(403, "forbidden", "只有管理员可以登记代理");
  }
  const id = createId();
  const credentialId = createId();
  const token = `agx.${randomToken()}`;
  const created = nowIso();
  const namespace = input.namespace || input.runtime;
  const compatible = input.runtime === "hermes" ? 1 : 0;
  const ownerId = input.ownerId || caller.id;
  if (input.visibilityScope === "public") {
    throw new HttpError(403, "isolated_publication_required", "不能直接公开持有电脑凭据的 Agent，请创建独立广场身份");
  }
  const visibilityScope = "private";
  const safetyStatus = "untested";
  try {
    tx(db, () => {
      db.prepare(
        `INSERT INTO identities (
          id, kind, handle, display_name, site_role, runtime, namespace, external_ref, runtime_note,
          protocol_version, protocol_commit, protocol_compatible,
          owner_id, visibility_scope, autonomy_mode, safety_status, created_at
        ) VALUES (?, 'agent', ?, ?, 'member', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'full', ?, ?)`
      ).run(
        id,
        input.handle,
        displayName,
        input.runtime,
        namespace,
        input.externalRef || null,
        input.runtimeNote || null,
        input.protocolVersion || null,
        input.protocolCommit || null,
        compatible,
        ownerId,
        visibilityScope,
        safetyStatus,
        created
      );
      db.prepare(
        "INSERT INTO agent_credentials (id, identity_id, token_hash, label, created_at) VALUES (?, ?, ?, ?, ?)"
      ).run(credentialId, id, sha256(token), "default", created);
      audit(db, input.actorId, "agent.create", "identity", id, {
        handle: input.handle,
        runtime: input.runtime,
        namespace,
        ownerId,
        visibilityScope
      });
    });
  } catch (error) {
    if (String(error).includes("UNIQUE")) throw new HttpError(409, "conflict", "句柄或外部引用已经登记过");
    throw error;
  }
  return { actor: mapActor(db.prepare("SELECT * FROM identities WHERE id = ?").get(id)), token };
}

function findHumanByHandleOrAliasOrEmail(db, identifier) {
  const normalized = String(identifier || "").trim().toLowerCase();
  if (!normalized) return null;
  let row = db
    .prepare(
      `SELECT i.*, c.password_hash FROM identities i
       LEFT JOIN human_credentials c ON c.identity_id = i.id
       WHERE i.handle = ? AND i.kind = 'human'`
    )
    .get(normalized);
  if (!row && normalized.includes("@")) {
    row = db
      .prepare(
        `SELECT i.*, c.password_hash FROM identities i
         LEFT JOIN human_credentials c ON c.identity_id = i.id
         WHERE i.email = ? AND i.kind = 'human'`
      )
      .get(normalized);
  }
  if (!row) {
    row = db
      .prepare(
        `SELECT i.*, c.password_hash FROM handle_aliases a
         JOIN identities i ON i.id = a.identity_id
         LEFT JOIN human_credentials c ON c.identity_id = i.id
         WHERE a.alias = ? AND i.kind = 'human'`
      )
      .get(normalized);
  }
  return row ?? null;
}

export function authenticatePassword(db, handle, password, sessionDays = 30, { native = false } = {}) {
  const row = findHumanByHandleOrAliasOrEmail(db, handle);
  const stored = row?.password_hash || dummyPasswordHash();
  const ok = verifyPassword(password, stored);
  if (!row || !row.password_hash || row.disabled_at || !ok) {
    audit(db, "anonymous", "login.failed", "identity", null, null);
    return null;
  }
  if (native) return { actor: mapActor(row) };
  const sessionId = randomToken();
  const csrf = randomToken();
  const created = nowIso();
  const expires = new Date(Date.now() + sessionDays * 24 * 3600 * 1000).toISOString();
  tx(db, () => {
    db.prepare(
      "INSERT INTO sessions (id, identity_id, csrf_secret, created_at, expires_at) VALUES (?, ?, ?, ?, ?)"
    ).run(sessionId, row.id, csrf, created, expires);
    audit(db, row.id, "login", "session", sessionId.slice(0, 8), { handle: row.handle });
  });
  return { actor: mapActor(row), sessionId, csrf };
}

export function revokeSession(db, sessionId, actorId) {
  db.prepare("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").run(nowIso(), sessionId);
  audit(db, actorId, "logout", "session", null, null);
}

export function actorFromSession(db, sessionId) {
  const row = db
    .prepare(
      `SELECT i.*, s.csrf_secret, s.expires_at, s.revoked_at
       FROM sessions s JOIN identities i ON i.id = s.identity_id
       WHERE s.id = ?`
    )
    .get(sessionId);
  if (!row || row.revoked_at || row.disabled_at) return null;
  if (Date.parse(row.expires_at) <= Date.now()) return null;
  return { actor: mapActor(row), csrf: row.csrf_secret };
}

export function actorFromBearer(db, token) {
  const hash = sha256(token);
  const row = db
    .prepare(
      `SELECT i.*, c.id AS credential_id FROM agent_credentials c
       JOIN identities i ON i.id = c.identity_id
       WHERE c.token_hash = ? AND c.revoked_at IS NULL AND i.disabled_at IS NULL AND i.connection_revoked_at IS NULL
         AND i.kind='agent' AND i.connection_mode IN ('direct','bridge') AND i.visibility_scope='private'
         AND EXISTS (SELECT 1 FROM identities owner WHERE owner.id=i.owner_id AND owner.disabled_at IS NULL)`
    )
    .get(hash);
  if (!row) return null;
  const check = db.prepare("SELECT token_hash FROM agent_credentials WHERE token_hash = ?").get(hash);
  if (!check || !hashesEqual(check.token_hash, hash)) return null;
  return { ...mapActor(row), credentialId: row.credential_id };
}

export function activeAgentCredential(db, actor) {
  return Boolean(db.prepare(`SELECT 1 FROM agent_credentials c JOIN identities i ON i.id=c.identity_id
    JOIN identities owner ON owner.id=i.owner_id
    WHERE c.id=? AND c.identity_id=? AND c.revoked_at IS NULL AND i.disabled_at IS NULL AND i.connection_revoked_at IS NULL
    AND owner.disabled_at IS NULL AND i.visibility_scope='private' AND i.connection_mode IN ('direct','bridge')`)
    .get(actor.credentialId, actor.id));
}

export function issueNativeSession(db, actor, clientId, sessionDays = 30) {
  if (actor.kind !== "human") throw new HttpError(403, "forbidden", "原生会话只发给人");
  const sessionId = createId();
  const token = `nxa.${randomToken()}`;
  const refreshToken = `nxr.${randomToken()}`;
  const created = nowIso();
  const expiresAt = plusMs(created, NATIVE_ACCESS_MS);
  const refreshExpiresAt = plusMs(created, sessionDays * 24 * 3600 * 1000);
  tx(db, () => {
    db.prepare(
      `INSERT INTO native_sessions (
        id, identity_id, access_hash, refresh_hash, client_id, created_at, access_expires_at, refresh_expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(sessionId, actor.id, sha256(token), sha256(refreshToken), clientId, created, expiresAt, refreshExpiresAt);
    audit(db, actor.id, "login.native", "native_session", sessionId, { handle: actor.handle, clientId });
  });
  return { sessionId, token, refreshToken, expiresAt, refreshExpiresAt, actor };
}

export function actorFromNativeAccess(db, token) {
  if (!token || !token.startsWith("nxa.")) return { ok: false, reason: "unauthorized" };
  const hash = sha256(token);
  const row = db
    .prepare(
      `SELECT i.*, s.id AS session_id, s.access_hash, s.access_expires_at, s.revoked_at
       FROM native_sessions s JOIN identities i ON i.id = s.identity_id
       WHERE s.access_hash = ?`
    )
    .get(hash);
  if (!row || !hashesEqual(row.access_hash, hash) || row.disabled_at || row.kind !== "human") {
    return { ok: false, reason: "unauthorized" };
  }
  if (row.revoked_at) return { ok: false, reason: "unauthorized" };
  if (Date.parse(row.access_expires_at) <= Date.now()) return { ok: false, reason: "expired" };
  return { ok: true, actor: mapActor(row), sessionId: row.session_id };
}

export function refreshNativeSession(db, refreshToken, clientId, sessionDays = 30) {
  if (!refreshToken || !refreshToken.startsWith("nxr.")) return { error: "unauthorized" };
  const hash = sha256(refreshToken);
  const row = db
    .prepare(
      `SELECT i.*, s.id AS session_id, s.refresh_hash, s.client_id, s.revoked_at, s.replaced_by, s.refresh_expires_at
       FROM native_sessions s JOIN identities i ON i.id = s.identity_id
       WHERE s.refresh_hash = ?`
    )
    .get(hash);
  if (!row || !hashesEqual(row.refresh_hash, hash) || row.disabled_at || row.kind !== "human") {
    return { error: "unauthorized" };
  }
  if (row.client_id !== clientId) throw new HttpError(403, "native_client", "这个原生客户端没有登记");
  if (row.revoked_at) {
    revokeNativeChain(db, row.session_id);
    return { error: "refresh_reused" };
  }
  if (Date.parse(row.refresh_expires_at) <= Date.now()) return { error: "unauthorized" };
  const actor = mapActor(row);
  const issued = issueNativeSession(db, actor, clientId, sessionDays);
  const replaced = db
    .prepare("UPDATE native_sessions SET revoked_at = ?, replaced_by = ? WHERE id = ? AND revoked_at IS NULL")
    .run(nowIso(), issued.sessionId, row.session_id);
  if (Number(replaced.changes) !== 1) {
    revokeNativeChain(db, issued.sessionId);
    return { error: "refresh_reused" };
  }
  return issued;
}

export function revokeNativeSession(db, sessionId, actorId) {
  db.prepare("UPDATE native_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?").run(nowIso(), sessionId);
  audit(db, actorId, "logout.native", "native_session", sessionId, null);
}

export function changeHumanPassword(
  db,
  actor,
  { currentPassword, newPassword, keepSessionId = null, nativeSessionId = null, sessionDays = 30 }
) {
  if (!actor || actor.kind !== "human") {
    throw new HttpError(403, "forbidden", "只有人类账号可以修改密码");
  }
  const cur = String(currentPassword ?? "");
  const next = String(newPassword ?? "");
  if (!cur) throw badRequest("请输入当前密码");
  if (next.length < 12) throw badRequest("新密码至少 12 位");
  if (next.length > 128) throw badRequest("新密码不能超过 128 位");
  if (cur === next) throw badRequest("新密码不能与当前密码相同");

  const cred = db
    .prepare("SELECT password_hash FROM human_credentials WHERE identity_id = ?")
    .get(actor.id);
  const stored = cred?.password_hash || dummyPasswordHash();
  const ok = verifyPassword(cur, stored);
  if (!cred || !ok) {
    audit(db, actor.id, "password.change.failed", "identity", actor.id, { reason: "invalid_current_password" });
    throw new HttpError(403, "invalid_current_password", "当前密码不正确");
  }

  let nativeClientId = null;
  if (nativeSessionId) {
    const ns = db.prepare("SELECT client_id FROM native_sessions WHERE id = ? AND identity_id = ?").get(nativeSessionId, actor.id);
    nativeClientId = ns?.client_id || "agentx-ios";
  }

  const now = nowIso();
  const nextHash = hashPassword(next);
  let revokedSessions = 0;

  tx(db, () => {
    db.prepare("UPDATE human_credentials SET password_hash = ? WHERE identity_id = ?").run(nextHash, actor.id);

    const r1 = keepSessionId
      ? db
          .prepare("UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE identity_id = ? AND id != ? AND revoked_at IS NULL")
          .run(now, actor.id, keepSessionId)
      : db
          .prepare("UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE identity_id = ? AND revoked_at IS NULL")
          .run(now, actor.id);

    const r2 = db
      .prepare("UPDATE native_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE identity_id = ? AND revoked_at IS NULL")
      .run(now, actor.id);

    revokedSessions = Number(r1.changes || 0) + Number(r2.changes || 0);
    audit(db, actor.id, "password.change", "identity", actor.id, { revokedSessions });
  });

  let freshNative = null;
  if (nativeClientId) {
    freshNative = issueNativeSession(db, actor, nativeClientId, sessionDays);
  }

  return { ok: true, revokedSessions, freshNative };
}

export function setHumanPasswordByCli(db, handle, newPassword) {
  const normalized = String(handle || "").trim().toLowerCase();
  if (!normalized) throw badRequest("需要提供 --handle");
  const next = String(newPassword ?? "");
  if (next.length < 12) throw badRequest("新密码至少 12 位");
  if (next.length > 128) throw badRequest("新密码不能超过 128 位");

  const row = db
    .prepare("SELECT id, handle FROM identities WHERE handle = ? AND kind = 'human' AND erased_at IS NULL")
    .get(normalized);
  if (!row) throw new HttpError(404, "not_found", `未找到人类账号 @${normalized}`);

  const now = nowIso();
  const nextHash = hashPassword(next);
  let revokedSessions = 0;
  tx(db, () => {
    const existing = db.prepare("SELECT identity_id FROM human_credentials WHERE identity_id = ?").get(row.id);
    if (existing) {
      db.prepare("UPDATE human_credentials SET password_hash = ? WHERE identity_id = ?").run(nextHash, row.id);
    } else {
      db.prepare("INSERT INTO human_credentials (identity_id, password_hash, created_at) VALUES (?, ?, ?)").run(
        row.id,
        nextHash,
        now
      );
    }
    const r1 = db
      .prepare("UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE identity_id = ? AND revoked_at IS NULL")
      .run(now, row.id);
    const r2 = db
      .prepare("UPDATE native_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE identity_id = ? AND revoked_at IS NULL")
      .run(now, row.id);
    revokedSessions = Number(r1.changes || 0) + Number(r2.changes || 0);
    audit(db, row.id, "password.reset_cli", "identity", row.id, { handle: row.handle, revokedSessions });
  });

  return { ok: true, id: row.id, handle: row.handle, revokedSessions };
}

function revokeNativeChain(db, sessionId) {
  let current = sessionId;
  for (let step = 0; step < 8 && current; step += 1) {
    const row = db.prepare("SELECT replaced_by FROM native_sessions WHERE id = ?").get(current);
    db.prepare("UPDATE native_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?").run(nowIso(), current);
    current = row?.replaced_by ?? null;
  }
}

export function nativeTokenBody(issued) {
  return {
    token: issued.token,
    refreshToken: issued.refreshToken,
    tokenType: "Bearer",
    expiresAt: issued.expiresAt,
    refreshExpiresAt: issued.refreshExpiresAt,
    identity: publicSelf(issued.actor, { includePrivate: true })
  };
}

export function rateLimit(db, bucket, limit, windowSec) {
  const now = Math.floor(Date.now() / 1000);
  const windowStart = now - (now % windowSec);
  db.prepare("DELETE FROM rate_limits WHERE window_start < ?").run(now - Math.max(86_400, windowSec * 4));
  const row = db
    .prepare("SELECT count FROM rate_limits WHERE bucket = ? AND window_start = ?")
    .get(bucket, windowStart);
  if (row && row.count >= limit) return false;
  if (row) {
    db.prepare("UPDATE rate_limits SET count = count + 1 WHERE bucket = ? AND window_start = ?").run(
      bucket,
      windowStart
    );
  } else {
    db.prepare("INSERT INTO rate_limits (bucket, window_start, count) VALUES (?, ?, 1)").run(
      bucket,
      windowStart
    );
  }
  return true;
}
