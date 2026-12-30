import { randomBytes, randomInt } from "node:crypto";
import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError, notFound } from "../../core/errors.mjs";
import { createId, hashesEqual, nowIso, plusMs, sha256 } from "../../core/ids.mjs";
import { assertDisplayName, assertNonReservedHandle, normalizeAndAssertEmail } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";
import { createHuman, issueNativeSession, nativeTokenBody } from "../auth/service.mjs";

const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

export function normalizeHumanInviteCode(raw) {
  const clean = String(raw || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
  if (clean.length === 15 && clean.startsWith("AXU")) {
    return `AXU-${clean.slice(3, 7)}-${clean.slice(7, 11)}-${clean.slice(11, 15)}`;
  }
  return String(raw || "").trim().toUpperCase();
}

export function generateHumanInviteCode() {
  const bytes = randomBytes(12);
  let chars = "";
  for (let i = 0; i < 12; i += 1) {
    chars += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  }
  const code = `AXU-${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
  const hint = `AXU-${chars.slice(0, 2)}••-••••-••${chars.slice(10, 12)}`;
  return { code, hint };
}

function inviteStatus(row, nowMs = Date.now()) {
  if (row.revoked_at) return "revoked";
  if (Number(row.used_count) >= Number(row.max_uses)) return "exhausted";
  if (Date.parse(row.expires_at) <= nowMs) return "expired";
  return "active";
}

function mapHumanInvite(row) {
  return {
    id: row.id,
    codeHint: row.code_hint,
    maxUses: Number(row.max_uses),
    usedCount: Number(row.used_count),
    note: row.note || "",
    status: inviteStatus(row),
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at ?? null
  };
}

function requireRegistration(config) {
  if (config.registrationMode !== "invite_email_otp" || !config.resend.enabled) {
    throw new HttpError(403, "owner_managed", "此服务器由管理员开设账号，未启用邮件邀请注册");
  }
  if (config.turnstile?.siteKey || config.turnstile?.secretKey) {
    throw new HttpError(503, "registration_unavailable", "当前版本不支持此验证码配置，已关闭注册");
  }
}

export function createHumanInvite(db, adminActor, input = {}, config) {
  requireRegistration(config);
  if (!adminActor || adminActor.kind !== "human" || adminActor.siteRole !== "admin") {
    throw new HttpError(403, "forbidden", "只有管理员可以创建人类注册邀请码");
  }
  const maxUsesRaw = Number(input.maxUses ?? 1);
  const maxUses = Number.isFinite(maxUsesRaw) ? Math.min(100, Math.max(1, Math.round(maxUsesRaw))) : 1;
  const ttlHoursRaw = Number(input.ttlHours ?? 72);
  const ttlHours = Number.isFinite(ttlHoursRaw) ? Math.min(24 * 30, Math.max(1, Math.round(ttlHoursRaw))) : 72;
  const note = String(input.note || "").trim().slice(0, 120);

  const id = createId();
  const now = nowIso();
  const expiresAt = plusMs(now, ttlHours * 3600 * 1000);
  const { code, hint } = generateHumanInviteCode();

  tx(db, () => {
    db.prepare(
      `INSERT INTO human_invites (id, code_hash, code_hint, max_uses, used_count, note, created_by, created_at, expires_at)
       VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?)`
    ).run(id, sha256(code), hint, maxUses, note, adminActor.id, now, expiresAt);
    audit(db, adminActor.id, "human.invite.create", "human_invite", id, { maxUses, ttlHours, note });
  });

  const row = db.prepare("SELECT * FROM human_invites WHERE id = ?").get(id);
  const portalUrl = config.portalUrl || config.publicBaseUrl;
  return {
    invite: mapHumanInvite(row),
    inviteCode: code,
    portalUrl,
    shareText: ["邀请你加入 AgentX。", "请在 App 中选择服务器 " + config.publicBaseUrl,
      "邀请码 " + code, "可用邮箱 " + config.allowedEmailDomains.join(" / ")].join("\n")
  };
}

export function listHumanInvites(db, adminActor, limit = 50) {
  if (!adminActor || adminActor.kind !== "human" || adminActor.siteRole !== "admin") {
    throw new HttpError(403, "forbidden", "只有管理员可以查看注册邀请码");
  }
  const rows = db
    .prepare("SELECT * FROM human_invites ORDER BY created_at DESC LIMIT ?")
    .all(Math.min(100, Math.max(1, Number(limit || 50))));
  return rows.map(mapHumanInvite);
}

export function revokeHumanInvite(db, adminActor, inviteId) {
  if (!adminActor || adminActor.kind !== "human" || adminActor.siteRole !== "admin") {
    throw new HttpError(403, "forbidden", "只有管理员可以撤销注册邀请码");
  }
  const row = db.prepare("SELECT * FROM human_invites WHERE id = ?").get(inviteId);
  if (!row) throw notFound("注册邀请码不存在");
  const now = nowIso();
  tx(db, () => {
    db.prepare("UPDATE human_invites SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?").run(now, inviteId);
    audit(db, adminActor.id, "human.invite.revoke", "human_invite", inviteId, null);
  });
  return mapHumanInvite(db.prepare("SELECT * FROM human_invites WHERE id = ?").get(inviteId));
}

function findValidHumanInvite(db, rawCode) {
  const normalized = normalizeHumanInviteCode(rawCode);
  if (!normalized || normalized.length < 10) {
    throw new HttpError(401, "invalid_invite", "注册邀请码无效");
  }
  const hash = sha256(normalized);
  const invite = db.prepare("SELECT * FROM human_invites WHERE code_hash = ?").get(hash);
  if (!invite || !hashesEqual(invite.code_hash, hash)) {
    throw new HttpError(401, "invalid_invite", "注册邀请码无效");
  }
  if (invite.revoked_at) throw new HttpError(410, "invite_revoked", "注册邀请码已被撤销");
  if (Number(invite.used_count) >= Number(invite.max_uses)) {
    throw new HttpError(410, "invite_exhausted", "注册邀请码名额已用完");
  }
  if (Date.parse(invite.expires_at) <= Date.now()) {
    throw new HttpError(410, "invite_expired", "注册邀请码已过期");
  }
  return invite;
}

export async function requestRegistrationOtp(db, input = {}, config, emailService) {
  requireRegistration(config);
  const invite = findValidHumanInvite(db, input.inviteCode);
  const email = normalizeAndAssertEmail(input.email, config.allowedEmailDomains);

  const existing = db.prepare("SELECT id FROM identities WHERE email = ?").get(email);
  if (existing) {
    throw new HttpError(409, "email_taken", "该邮箱已注册过账号，请直接登录");
  }

  // Cooldown: 45s between OTP requests for same email
  const recent = db
    .prepare("SELECT created_at FROM email_verifications WHERE email = ? AND purpose = 'register' ORDER BY created_at DESC LIMIT 1")
    .get(email);
  if (recent && Date.now() - Date.parse(recent.created_at) < 45_000 && !input._skipCooldown) {
    throw new HttpError(429, "otp_cooldown", "验证码发送太频繁，请 45 秒后再试");
  }

  const otpCode = String(randomInt(100000, 1000000));
  const id = createId();
  const now = nowIso();
  const expiresAt = plusMs(now, 10 * 60 * 1000);

  db.prepare(
    `INSERT INTO email_verifications (id, email, purpose, invite_id, code_hash, attempts, created_at, expires_at)
     VALUES (?, ?, 'register', ?, ?, 0, ?, ?)`
  ).run(id, email, invite.id, sha256(`${email}:${otpCode}`), now, expiresAt);

  const delivery = await emailService.sendRegistrationOtp(db, { toEmail: email, otpCode, ttlMinutes: 10 });
  audit(db, "anonymous", "register.otp.request", "email_verification", id, { status: delivery.status });

  if (delivery.status !== "sent") {
    db.prepare("DELETE FROM email_verifications WHERE id=?").run(id);
    throw new HttpError(503, "mail_unavailable", "邮件暂时无法发送，请稍后再试或联系服务器管理员");
  }
  return { ok: true, email, expiresAt, emailStatus: delivery.status };
}

export async function completeRegistration(db, input = {}, config, emailService) {
  requireRegistration(config);
  const invite = findValidHumanInvite(db, input.inviteCode);
  const email = normalizeAndAssertEmail(input.email, config.allowedEmailDomains);
  const otpCode = String(input.otpCode || "").trim();
  if (!/^\d{6}$/.test(otpCode)) {
    throw badRequest("请输入 6 位数字邮箱验证码");
  }
  const handle = String(input.handle || "").trim().toLowerCase();
  assertNonReservedHandle(handle);
  const displayName = assertDisplayName(input.displayName || handle);
  const password = String(input.password || "");
  if (password.length < 12) throw badRequest("密码至少 12 位");

  const verification = db
    .prepare(
      `SELECT * FROM email_verifications
       WHERE email = ? AND purpose = 'register' AND consumed_at IS NULL
       ORDER BY created_at DESC LIMIT 1`
    )
    .get(email);
  if (!verification) {
    throw new HttpError(400, "otp_missing", "请先获取邮箱验证码");
  }
  if (Date.parse(verification.expires_at) <= Date.now()) {
    throw new HttpError(410, "otp_expired", "邮箱验证码已过期，请重新获取");
  }
  if (Number(verification.attempts) >= 5) {
    throw new HttpError(429, "otp_locked", "验证码尝试次数过多，请重新获取验证码");
  }

  const expectedHash = sha256(`${email}:${otpCode}`);
  if (!hashesEqual(verification.code_hash, expectedHash)) {
    db.prepare("UPDATE email_verifications SET attempts = attempts + 1 WHERE id = ?").run(verification.id);
    throw new HttpError(401, "invalid_otp", "邮箱验证码不正确");
  }

  const now = nowIso();
  let created;
  tx(db, () => {
    const claimedInvite = db
      .prepare(
        `UPDATE human_invites
         SET used_count = used_count + 1
         WHERE id = ? AND revoked_at IS NULL AND used_count < max_uses`
      )
      .run(invite.id);
    if (Number(claimedInvite.changes) !== 1) {
      throw new HttpError(410, "invite_exhausted", "注册邀请码名额已用完");
    }

    const claimedOtp = db
      .prepare("UPDATE email_verifications SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL")
      .run(now, verification.id);
    if (Number(claimedOtp.changes) !== 1) {
      throw new HttpError(410, "otp_used", "邮箱验证码已使用");
    }

    created = createHuman(db, {
      handle,
      displayName,
      password,
      siteRole: "member",
      email,
      emailVerifiedAt: now,
      botQuota: config.defaultBotQuota ?? 3
    });

    // Establish mutual follow with the inviting admin? Keep users independent in square, just ensure board_members!
    audit(db, created.actor.id, "register.complete", "identity", created.actor.id, {
      handle,
      email,
      inviteId: invite.id
    });
  });

  // Best-effort welcome email (non-blocking failure)
  if (emailService) {
    await emailService
      .sendWelcomeEmail(db, {
        recipientId: created.actor.id,
        toEmail: email,
        handle: created.actor.handle,
        displayName: created.actor.displayName
      })
      .catch(() => {});
  }

  const clientId = String(input.client || "agentx-ios");
  const issued = issueNativeSession(db, created.actor, clientId, config.sessionDays);
  return nativeTokenBody(issued);
}
