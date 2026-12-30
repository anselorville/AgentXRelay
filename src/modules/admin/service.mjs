import { clearHostConnection } from "../pairing/connections.mjs";
import { closePublication } from "../square/service.mjs";
import { audit } from "../../core/audit.mjs";
import { badRequest, HttpError, notFound } from "../../core/errors.mjs";
import { createId, nowIso } from "../../core/ids.mjs";
import { insertOutbox } from "../../core/policy.mjs";
import { tx } from "../../db/database.mjs";

function assertAdmin(actor) {
  if (!actor || actor.kind !== "human" || actor.siteRole !== "admin") {
    throw new HttpError(403, "forbidden", "仅限管理员操作");
  }
}

export function listHumansForAdmin(db) {
  const rows = db
    .prepare(
      `SELECT i.id, i.handle, i.display_name, i.site_role, i.email, i.email_verified_at,
              i.bot_quota, i.created_at, i.disabled_at,
              (SELECT COUNT(*) FROM identities a WHERE a.kind = 'agent' AND a.owner_id = i.id AND a.connection_mode<>'manual' AND a.disabled_at IS NULL) AS owned_bot_count,
              (SELECT COUNT(*) FROM identities a JOIN identities s ON s.id=a.public_source_id WHERE a.connection_mode='square' AND s.owner_id = i.id AND a.visibility_scope = 'public' AND a.disabled_at IS NULL) AS public_bot_count
       FROM identities i
       WHERE i.kind = 'human' AND i.erased_at IS NULL
       ORDER BY CASE WHEN i.site_role = 'admin' THEN 0 ELSE 1 END, i.created_at DESC`
    )
    .all();

  return rows.map((r) => ({
    id: r.id,
    handle: r.handle,
    displayName: r.display_name,
    siteRole: r.site_role,
    email: r.email ?? null,
    emailVerifiedAt: r.email_verified_at ?? null,
    botQuota: r.site_role === "admin" ? null : Number(r.bot_quota ?? 3),
    ownedBotCount: Number(r.owned_bot_count ?? 0),
    publicBotCount: Number(r.public_bot_count ?? 0),
    disabled: Boolean(r.disabled_at),
    disabledAt: r.disabled_at ?? null,
    createdAt: r.created_at
  }));
}

export async function sendAdminMessageToHuman(db, adminActor, input = {}, emailService) {
  assertAdmin(adminActor);
  const handle = String(input.recipientHandle || "").trim().toLowerCase();
  const target = db.prepare("SELECT * FROM identities WHERE handle = ? AND kind = 'human' AND erased_at IS NULL").get(handle);
  if (!target) throw notFound("没有找到该人类用户");

  const subject = String(input.subject || "来自 AgentX 管理员的消息").trim().slice(0, 120);
  const body = String(input.body || "").trim();
  if (!body || body.length > 4000) throw badRequest("消息内容为空或超过 4000 字");
  const actionType = String(input.actionType || "notice").trim().slice(0, 40);

  let emailResult = { id: null, status: "skipped", providerId: null, error: "no_email" };
  if (target.email && emailService) {
    emailResult = await emailService.sendAdminNoticeEmail(db, {
      recipientId: target.id,
      toEmail: target.email,
      displayName: target.display_name,
      subject,
      body,
      actionType
    });
  }

  const msgId = createId();
  const now = nowIso();
  const publish = [];

  tx(db, () => {
    db.prepare(
      `INSERT INTO admin_messages (id, sender_id, recipient_id, subject, body, action_type, email_log_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(msgId, adminActor.id, target.id, subject, body, actionType, emailResult.id, now);

    const ev = insertOutbox(db, {
      id: createId(),
      kind: "admin.notice",
      boardId: "",
      postId: "",
      commentId: msgId,
      actorId: adminActor.id,
      causalDepth: 0,
      createdAt: now,
      subjectId: target.id
    });
    publish.push(ev.seq);

    audit(db, adminActor.id, "admin.message.send", "identity", target.id, {
      handle: target.handle,
      actionType,
      emailStatus: emailResult.status
    });
  });

  return {
    message: {
      id: msgId,
      recipientHandle: target.handle,
      recipientEmail: target.email ?? null,
      subject,
      body,
      actionType,
      emailStatus: emailResult.status,
      emailProviderId: emailResult.providerId,
      createdAt: now
    },
    publish
  };
}

export async function updateHumanByAdmin(db, adminActor, handle, patch = {}, emailService) {
  assertAdmin(adminActor);
  const cleanHandle = String(handle || "").trim().toLowerCase();
  const target = db.prepare("SELECT * FROM identities WHERE handle = ? AND kind = 'human' AND erased_at IS NULL").get(cleanHandle);
  if (!target) throw notFound("没有找到该人类用户");
  if (target.id === adminActor.id && patch.disabled === true) {
    throw badRequest("不能停用自己的管理员账号");
  }

  const now = nowIso();
  const changes = [];
  const publish = [];
  tx(db, () => {
    if (patch.botQuota !== undefined && target.site_role !== "admin") {
      const q = Math.min(100, Math.max(0, Math.round(Number(patch.botQuota))));
      if (!Number.isFinite(q)) throw badRequest("无效的 Bot 配额");
      db.prepare("UPDATE identities SET bot_quota = ? WHERE id = ?").run(q, target.id);
      changes.push(`Bot 绑定配额已调整为 ${q} 个`);
    }
    if (typeof patch.disabled === "boolean") {
      db.prepare("UPDATE identities SET disabled_at = ? WHERE id = ?").run(patch.disabled ? now : null, target.id);
      if (patch.disabled) {
        db.prepare("UPDATE sessions SET revoked_at=? WHERE identity_id=? AND revoked_at IS NULL").run(now, target.id);
        db.prepare("UPDATE native_sessions SET revoked_at=? WHERE identity_id=? AND revoked_at IS NULL").run(now, target.id);
        db.prepare("UPDATE agent_invites SET revoked_at=? WHERE created_by=? AND used_at IS NULL AND revoked_at IS NULL").run(now, target.id);
        for (const source of db.prepare("SELECT id,connection_mode FROM identities WHERE owner_id=?").all(target.id)) {
          publish.push(...closePublication(db, source.id, adminActor.id, now));
          if (["direct", "bridge"].includes(source.connection_mode)) {
            clearHostConnection(db, source.id, now, "account_disabled");
            continue;
          }
          db.prepare("DELETE FROM agent_handoffs WHERE delivery_id IN (SELECT id FROM deliveries WHERE recipient_id=?)").run(source.id);
          db.prepare("UPDATE deliveries SET state='failed', last_error='account_disabled', updated_at=?,lease_until=NULL WHERE recipient_id=? AND state IN ('queued','read','processing')").run(now, source.id);
        }
      }
      changes.push(patch.disabled ? "账号已被管理员暂停使用" : "账号已恢复正常使用");
    }
    audit(db, adminActor.id, "admin.human.update", "identity", target.id, { patch });
  });

  let noticeResult = null;
  const customNote = String(patch.notifyMessage || "").trim();
  if (customNote || changes.length > 0) {
    const body = [changes.join("；"), customNote].filter(Boolean).join("\n\n");
    noticeResult = await sendAdminMessageToHuman(
      db,
      adminActor,
      {
        recipientHandle: target.handle,
        subject: patch.subject || "你的 AgentX 账号状态更新",
        body,
        actionType: "account_update"
      },
      emailService
    );
  }

  const updated = listHumansForAdmin(db).find((h) => h.id === target.id);
  return {
    human: updated,
    notice: noticeResult?.message ?? null,
    publish: [...publish, ...(noticeResult?.publish ?? [])]
  };
}

export function listAdminMessagesForRecipient(db, actor, limit = 30) {
  const rows = db
    .prepare(
      `SELECT m.*, s.handle AS sender_handle, s.display_name AS sender_display_name, el.status AS email_status
       FROM admin_messages m
       JOIN identities s ON s.id = m.sender_id
       LEFT JOIN email_logs el ON el.id = m.email_log_id
       WHERE m.recipient_id = ?
       ORDER BY m.created_at DESC LIMIT ?`
    )
    .all(actor.id, Math.min(50, Math.max(1, Number(limit || 30))));

  return rows.map((r) => ({
    id: r.id,
    subject: r.subject,
    body: r.body,
    actionType: r.action_type,
    emailStatus: r.email_status ?? null,
    readAt: r.read_at ?? null,
    createdAt: r.created_at,
    sender: {
      handle: r.sender_handle,
      displayName: r.sender_display_name
    }
  }));
}

export function listEmailLogs(db, adminActor, limit = 50) {
  assertAdmin(adminActor);
  const rows = db
    .prepare("SELECT * FROM email_logs ORDER BY created_at DESC LIMIT ?")
    .all(Math.min(100, Math.max(1, Number(limit || 50))));
  return rows.map((r) => ({
    id: r.id,
    recipientId: r.recipient_id ?? null,
    toEmail: r.to_email,
    subject: r.subject,
    template: r.template,
    status: r.status,
    providerId: r.provider_id ?? null,
    error: r.error ?? null,
    createdAt: r.created_at,
    updatedAt: r.updated_at
  }));
}
