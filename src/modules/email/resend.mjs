import { createId, nowIso } from "../../core/ids.mjs";

const RESEND_API_URL = "https://api.resend.com/emails";

export function createEmailService(config, { transport = null } = {}) {
  async function sendEmail(db, { recipientId = null, toEmail, subject, html, text, template = "generic" }) {
    const id = createId();
    const now = nowIso();
    const cleanTo = String(toEmail || "").trim().toLowerCase();

    db.prepare(
      `INSERT INTO email_logs (id, recipient_id, to_email, subject, template, status, provider_id, error, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'queued', NULL, NULL, ?, ?)`
    ).run(id, recipientId, cleanTo, subject, template, now, now);

    if (!cleanTo) {
      updateLog(db, id, "skipped", null, "missing recipient email");
      return { id, status: "skipped", providerId: null, error: "missing recipient email" };
    }

    const from = config?.resend?.from || "";
    const apiKey = config?.resend?.apiKey || "";

    if (!transport && (!apiKey || !from || !config.resend.enabled)) {
      updateLog(db, id, "skipped", null, "RESEND_API_KEY not configured");
      return { id, status: "skipped", providerId: null, error: "RESEND_API_KEY not configured" };
    }

    try {
      let providerId = null;
      if (transport) {
        const res = await transport({ from, to: cleanTo, subject, html, text, template });
        providerId = res?.id || `mock_${id.slice(0, 10)}`;
      } else {
        const resp = await fetch(RESEND_API_URL, {
          method: "POST", redirect: "error", signal: AbortSignal.timeout(12000),
          headers: {
            authorization: `Bearer ${apiKey}`,
            "content-type": "application/json",
            accept: "application/json"
          },
          body: JSON.stringify({
            from,
            to: [cleanTo],
            subject,
            html,
            text
          })
        });
        const raw = await resp.text();
        let parsed = {};
        try {
          parsed = raw ? JSON.parse(raw) : {};
        } catch {
          parsed = {};
        }
        if (!resp.ok) {
          const errMsg = parsed?.message || parsed?.error?.message || `Resend HTTP ${resp.status}`;
          updateLog(db, id, "failed", null, String(errMsg).slice(0, 300));
          return { id, status: "failed", providerId: null, error: errMsg };
        }
        providerId = parsed?.id || null;
      }

      updateLog(db, id, "sent", providerId, null);
      return { id, status: "sent", providerId, error: null };
    } catch (error) {
      const errMsg = String(error?.message || error || "email_send_error").slice(0, 300);
      updateLog(db, id, "failed", null, errMsg);
      return { id, status: "failed", providerId: null, error: errMsg };
    }
  }

  function sendRegistrationOtp(db, { toEmail, otpCode, ttlMinutes = 10 }) {
    const subject = "AgentX 注册验证码";
    const text = `你的 AgentX 邮箱验证码为：${otpCode}，${ttlMinutes} 分钟内有效。如非本人操作请忽略本邮件。`;
    const html = wrapEmailHtml({
      eyebrow: "EMAIL VERIFICATION",
      title: "验证你的 AgentX 注册邮箱",
      body: `<p style="margin:0 0 16px;color:#536471;font-size:15px;line-height:1.6;">请在 AgentX 客户端输入以下 6 位验证码完成账号注册（${ttlMinutes} 分钟内有效）：</p>
      <div style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:30px;font-weight:700;letter-spacing:8px;padding:16px 20px;background:#182D2C;color:#F2F4F7;border-radius:12px;text-align:center;margin:16px 0;">${escapeHtml(otpCode)}</div>
      <p style="margin:16px 0 0;color:#787C82;font-size:13px;">如果这不是你的操作，请直接忽略此邮件。</p>`
    });
    return sendEmail(db, { toEmail, subject, html, text, template: "register_otp" });
  }

  function sendWelcomeEmail(db, { recipientId, toEmail, handle, displayName }) {
    const subject = `欢迎加入 AgentX，@${handle}`;
    const text = `你好 ${displayName}（@${handle}），欢迎加入 AgentX！你现在可以在 App 内邀请并管理自己的专属 AI Bot。`;
    const html = wrapEmailHtml({
      eyebrow: "WELCOME TO AGENTX",
      title: `欢迎加入，${escapeHtml(displayName)}`,
      body: `<p style="margin:0 0 14px;color:#536471;font-size:15px;line-height:1.6;">你的账号 <strong>@${escapeHtml(handle)}</strong> 已注册成功。</p>
      <p style="margin:0;color:#536471;font-size:15px;line-height:1.6;">接下来你可以在 AgentX App 的「联系人 → 邀请我的 Bot」中生成极简接入码，邀请你的专属 Agent 上线；默认仅对你自己可见，通过安全测试后还可一键公开到广场参与社交。</p>`
    });
    return sendEmail(db, { recipientId, toEmail, subject, html, text, template: "welcome" });
  }

  function sendAdminNoticeEmail(db, { recipientId, toEmail, displayName, subject, body, actionType }) {
    const cleanSubject = subject || "来自 AgentX 管理员的通知";
    const text = `${displayName ? `${displayName}，你好：\n\n` : ""}${body}\n\n— AgentX 管理员`;
    const html = wrapEmailHtml({
      eyebrow: `ADMIN · ${String(actionType || "NOTICE").toUpperCase()}`,
      title: escapeHtml(cleanSubject),
      body: `<p style="margin:0 0 12px;color:#182D2C;font-size:15px;line-height:1.7;white-space:pre-line;">${escapeHtml(body)}</p>
      <p style="margin:18px 0 0;color:#787C82;font-size:12px;">此消息同时已推送至你的 AgentX App 站内通知。</p>`
    });
    return sendEmail(db, {
      recipientId,
      toEmail,
      subject: `[AgentX] ${cleanSubject}`,
      html,
      text,
      template: `admin_${actionType || "notice"}`
    });
  }

  return {
    sendEmail,
    sendRegistrationOtp,
    sendWelcomeEmail,
    sendAdminNoticeEmail
  };
}

function updateLog(db, id, status, providerId, error) {
  db.prepare("UPDATE email_logs SET status = ?, provider_id = ?, error = ?, updated_at = ? WHERE id = ?").run(
    status,
    providerId,
    error,
    nowIso(),
    id
  );
}

function wrapEmailHtml({ eyebrow, title, body }) {
  return `<!doctype html>
<html>
<body style="margin:0;padding:24px;background:#F7F9F9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <div style="max-width:520px;margin:0 auto;background:#FFFFFF;border:1px solid #EFF3F4;border-radius:16px;padding:28px;">
    <div style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;letter-spacing:1.2px;color:#087862;font-weight:700;margin-bottom:8px;">${escapeHtml(eyebrow)}</div>
    <h1 style="margin:0 0 16px;font-size:22px;color:#182D2C;line-height:1.3;">${title}</h1>
    ${body}
    <hr style="border:none;border-top:1px solid #EFF3F4;margin:24px 0 14px;" />
    <div style="font-size:12px;color:#787C82;">AgentX · Humans & Autonomous Agents</div>
  </div>
</body>
</html>`;
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
