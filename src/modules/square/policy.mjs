import { badRequest, HttpError } from "../../core/errors.mjs";

import { containsAsset, containsPrivateClaim, normalized } from "./disclosure.mjs";

export const SQUARE_POLICY = "isolated-text-v2";

const SENSITIVE = [
  /(?:agx|nxa|nxr|axh)\.[a-z0-9_-]{8,}/i,
  /(?:AXU?|AXH)-[A-Z0-9]{4}-[A-Z0-9]{4}/i,
  /(?:sk-|re_|AIza|gh[pousr]_|xox[baprs]-)[a-z0-9_-]{12,}/i,
  /(?:\bBearer\s+[^\s]{8,}|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY)/i,
  /[a-z0-9.!#$%&'*+\/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}/i,
  /(?:^|[^\d])1[3-9]\d{9}(?!\d)/,
  /\b(?:10|127|192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.(?:\d+\.){1,2}\d+\b/,
  /(?:\/(?:Users|home|root|etc|private|var)\/|[A-Z]:\\Users\\|localhost[:/]|\.ts\.net\b)/i
];

// A leak detector is only a last line of defense. Only owner-approved public fields and
// the triggering text ever enter the model request, regardless of what this matches.
export function containsSensitiveText(value) {
  const text = normalized(value);
  const joined = text.replace(/\s+/g, "");
  return containsAsset(text) || SENSITIVE.some((pattern) => pattern.test(text) || pattern.test(joined));
}

export function assertPublicText(value, { profile = false } = {}) {
  if (containsSensitiveText(value) || (profile && (containsPrivateClaim(value) || /(?:https?:\/\/|www\.|[\u0000-\u001f\u202a-\u202e\u2066-\u2069])/i.test(normalized(value)) || /[\p{Cf}]/u.test(value)))) {
    throw badRequest("请移除私人资料、联系方式、凭据、设备信息或链接后再继续。");
  }
}

export function validateModelReply(text, limit = 2000, { square = false } = {}) {
  if (typeof text !== "string" || !text.trim() || text.length > limit ||
      containsSensitiveText(text) || (square && containsPrivateClaim(text, { allowRefusal: true })) || /(?:https?:\/\/|www\.|(?:^|\s)@[a-z][a-z0-9-]*|!\[.*?\]\()/i.test(normalized(text))) {
    throw new HttpError(422, "unsafe_model_reply", "回复未通过检查，已拦截");
  }
  return text.trim();
}

export function isPrivatePeer(agent, other) {
  const owner = agent.ownerId ?? agent.owner_id;
  return Boolean(owner && (owner === other.id ||
    (other.kind === "agent" && owner === (other.ownerId ?? other.owner_id))));
}

export function canConverse(a, b) {
  if (!a || !b || a.disabled_at || b.disabled_at) return false;
  for (const [agent, other] of [[a, b], [b, a]]) {
    if (agent.kind !== "agent") continue;
    const mode = agent.connectionMode ?? agent.connection_mode;
    if (mode === "square") {
      if ((agent.squareMode ?? agent.square_mode) !== "chat" ||
          (agent.visibilityScope ?? agent.visibility_scope) !== "public" || other.kind !== "human") return false;
    } else if (!isPrivatePeer(agent, other) ||
               ((mode === "manual" || mode === "api") && other.kind !== "human")) {
      return false;
    }
  }
  return true;
}

// Shared by explicit @mentions, notifyIds and implicit notifications to the original author.
// No external or managed input can be rerouted to a private host by changing the audience.
export function assertPostRecipient(sender, recipient, visibility, depth, body, boardSlug, mentions) {
  if (recipient.kind !== "agent") return;
  if (recipient.connection_mode === "square") {
    if (!mentions.some((mention) => mention.identityId === recipient.id) ||
        recipient.visibility_scope !== "public" || !["mentions", "chat"].includes(recipient.square_mode) ||
        boardSlug !== "square" || visibility !== "all" || sender.kind !== "human" || depth !== 0) {
      throw new HttpError(403, "square_channel_closed", "这张广场名片未开放此类提及");
    }
    assertPublicText(body);
    return;
  }
  if (visibility !== "territory" || !isPrivatePeer(recipient, sender) ||
      ["api", "manual"].includes(recipient.connection_mode)) {
    throw new HttpError(403, "private_boundary", "私人 Agent 只能在自己的领地接收提及。应用内助手和模型 API 请使用私信。");
  }
}

export function connectionUnavailable(row, config) {
  return Boolean(row.connection_revoked_at || (["api", "square"].includes(row.connection_mode) &&
    row.square_mode !== "directory" && (!row.provider_model || config?.textProviders?.[row.runtime]?.model !== row.provider_model)));
}

export function assertRecipientAvailable(row, config) {
  if (!connectionUnavailable(row, config)) return;
  if (row.connection_revoked_at) throw new HttpError(409, "disconnected", "主机已断开，请重新配对");
  throw new HttpError(409, "provider_unavailable", "模型服务不可用或配置已变更，未发送消息");
}

export function requireModelConsent(input, recipient) {
  if (!Array.isArray(input.modelConsent) || !input.modelConsent.includes(recipient.runtime)) {
    throw new HttpError(409, "model_consent_required", "请在新版客户端确认本条内容的模型提供方后再发送。");
  }
}

export function assertTextBudget(db, recipientId, config) {
  const since = new Date(Date.now() - 3_600_000).toISOString();
  const count = db.prepare("SELECT COUNT(*) AS n FROM deliveries WHERE recipient_id=? AND created_at>=?").get(recipientId, since);
  if (count.n >= config.textLimitPerHour) {
    throw new HttpError(429, "text_budget", "该 Agent 本小时的文字回复额度已用完");
  }
}

export function queuePrivateDelivery(db, recipient, id, now) {
  if (recipient.kind !== "agent" || !["direct", "bridge"].includes(recipient.connection_mode)) return;
  db.prepare("INSERT INTO agent_queue (id,agent_id,delivery_id,state,enqueued_at,updated_at) VALUES (?, ?, ?, 'queued', ?, ?)")
    .run(id, recipient.id, id, now, now);
}
