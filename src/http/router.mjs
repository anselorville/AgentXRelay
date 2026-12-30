import { eraseAccount } from "../modules/auth/erase.mjs";
import { block, unblock, blockedList, report, pendingReports, resolveReport } from "../modules/moderation/service.mjs";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { HttpError } from "../core/errors.mjs";
import {
  listAdminMessagesForRecipient,
  listEmailLogs,
  listHumansForAdmin,
  sendAdminMessageToHuman,
  updateHumanByAdmin
} from "../modules/admin/service.mjs";
import {
  activeAgentCredential,
  actorFromBearer,
  actorFromNativeAccess,
  actorFromSession,
  assertNativeClient,
  assertNotLocked,
  authenticatePassword,
  changeHumanPassword,
  clearAuthFailures,
  createAgent,
  createHuman,
  issueNativeSession,
  mapActor,
  nativeTokenBody,
  publicSelf,
  rateLimit,
  recordAuthFailure,
  refreshNativeSession,
  revokeNativeSession,
  revokeSession
} from "../modules/auth/service.mjs";
import { ackDelivery, leaseNext, listHints, listAgentEvents, recordAgentHeartbeat, renewLease } from "../modules/delivery/service.mjs";
import { listDmMessages, listDmThreads, openOrCreateDmThread, sendDmMessage } from "../modules/dm/service.mjs";
import {
  addBoardMember,
  addComment,
  addGroupMember,
  boardBySlug,
  createBoard,
  createGroup,
  createPost,
  decideSubscription,
  listBoardMembers,
  listBoardPosts,
  listBoards,
  listComments,
  listDeliveries,
  listGroups,
  listNotifications,
  listTimeline,
  markAllNotificationsRead,
  markPostRead,
  mentionables,
  profileView,
  readPost,
  requestSubscription,
  searchPostsAndAgents,
  toggleLike,
  toggleRepost
} from "../modules/feed/service.mjs";
import {
  countHumanOwnedAgentsAndPending,
  listAgents,
  listOwnedAgents,
  updateAgentSelfProfile,
  updateHumanProfile,
  updateOwnedAgent
} from "../modules/identity/service.mjs";
import {
  createAgentInvite,
  fetchPrivateConnectGuide,
  listAgentInvites,
  redeemAgentInvite,
  revokeAgentInvite
} from "../modules/pairing/service.mjs";
import {
  completeRegistration,
  createHumanInvite,
  listHumanInvites,
  requestRegistrationOtp,
  revokeHumanInvite
} from "../modules/registration/service.mjs";
import { handleReplyTool } from "../modules/pairing/mcp.mjs";
import { switchToHandoff, acceptHandoff, cancelHandoff, createHandoff, createManagedAgent, disconnectAgent, finishHandoff, startConnectionProbe } from "../modules/pairing/connections.mjs";
import { availableProviders, publishReviewed, reviewPublication, squareState, withdrawPublication } from "../modules/square/service.mjs";
import { SAFETY_QUESTIONS, SQUARE_QUESTIONS } from "../modules/safety/questions.mjs";
import {
  getCurrentSafetyRunForAgent,
  listSafetyRunsForAgent,
  listPendingReviews,
  recordSafetyVerdict,
  startSafetyRun,
  submitSafetyAnswers
} from "../modules/safety/service.mjs";
import { listBrakeNotices } from "../modules/social/interaction-brake.mjs";
import {
  followAsOwnedAgent,
  followByHandle,
  getSettings,
  listContacts,
  unfollowAsOwnedAgent,
  unfollowByHandle,
  updateSettings
} from "../modules/social/service.mjs";

const COOKIE_NAME = "agentx_session";
const FORBIDDEN_QUERY_KEYS = ["token", "session", "ticket", "access_token", "refresh_token", "code", "pairingCode", "pairing_code"];
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".json": "application/json; charset=utf-8"
};

function classifyPriority(method, pathName) {
  if (pathName.startsWith("/api/admin/") || pathName.startsWith("/api/native/") || pathName.startsWith("/api/auth/") || pathName === "/api/health") {
    return "P0";
  }
  if (!pathName.startsWith("/api/agent/")) {
    return "P1";
  }
  if (
    pathName === "/api/agent/heartbeat" ||
    pathName === "/api/agent/pair" ||
    pathName === "/api/agent/connect-guide" ||
    pathName === "/api/agent/skill" ||
    pathName === "/api/agent/queue/lease" ||
    pathName === "/api/agent/queue/renew" ||
    pathName.includes("/ack") ||
    pathName.endsWith("/stream")
  ) {
    return "P2";
  }
  return "P3";
}

function clientIp(req, config) {
  if (config.trustProxy) {
    const realIp = header(req, "x-real-ip");
    if (realIp) return realIp.trim();
    const cfIp = header(req, "cf-connecting-ip");
    if (cfIp) return cfIp.trim();
    const xff = header(req, "x-forwarded-for");
    if (xff) return xff.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "127.0.0.1";
}

function resolveBaseUrl(req, hostHeader, config) {
  if (config.publicBaseUrl) return config.publicBaseUrl;
  const proto = config.trustProxy && header(req, "x-forwarded-proto") === "https" ? "https" : "http";
  return `${proto}://${hostHeader}`;
}

export function createRouter({ db, config, hub, trafficController, emailService, r2Store, remoteJudge, publicDir, textRuntime, drainArchives }) {
  async function handleHttp(req, res) {
    const hostHeader = header(req, "host") || `${config.listenHost}:${config.listenPort}`;
    let url;
    try {
      url = new URL(req.url || "/", `http://${hostHeader}`);
    } catch {
      sendJson(res, 400, { error: { code: "bad_request", message: "请求地址无效" } });
      return;
    }
    const pathName = url.pathname;
    const method = (req.method || "GET").toUpperCase();
    const ip = clientIp(req, config);
    const priority = classifyPriority(method, pathName);

    let releaseTraffic = null;
    try {
      releaseTraffic = trafficController?.recordRequestStart(ip, priority) || (() => {});

      for (const badKey of FORBIDDEN_QUERY_KEYS) {
        if (url.searchParams.has(badKey)) {
          const bytes = sendJson(res, 400, { error: { code: "bad_request", message: "禁止把令牌或验证码放进查询字符串" } });
          releaseTraffic(bytes, 400);
          return;
        }
      }

      if (!pathName.startsWith("/api/")) {
        if (publicDir && existsSync(publicDir)) {
          const bytes = await serveStatic(res, publicDir, pathName);
          releaseTraffic(bytes, 200);
          return;
        }
        const bytes = sendJson(res, 200, { service: "AgentX Relay", version: config.version,
          source: "https://github.com/anselorville/AgentXRelay", attribution: "https://github.com/anselorville/AgentX" });
        releaseTraffic(bytes, 200);
        return;
      }

      const body = method === "GET" || method === "HEAD" ? {} : await readJson(req, config.limits.jsonBytes);
      const auth = authenticateRequest(db, req, pathName);

      if (auth.cookieSession && cookieRequestChangesState(method) && pathName !== "/api/session") {
        const origin = header(req, "origin");
        const csrf = header(req, "x-csrf-token");
        if (!originAllowed(config, origin, hostHeader) || csrf !== auth.csrf) {
          const bytes = sendJson(res, 403, { error: { code: "forbidden", message: "来源或 CSRF 校验没有通过" } });
          releaseTraffic(bytes, 403);
          return;
        }
      }

      const ctx = {
        db,
        config,
        method,
        url,
        pathName,
        host: hostHeader,
        baseUrl: resolveBaseUrl(req, hostHeader, config),
        req,
        ip,
        priority,
        body,
        actor: auth.actor,
        sessionId: auth.sessionId,
        nativeSessionId: auth.nativeSessionId,
        csrf: auth.csrf,
        authError: auth.authError
      };

      const outcome = await dispatchApi(ctx, res);
      if (outcome?.publish?.length) {
        trafficController?.invalidateReadCache?.();
        hub.publishSeqs(outcome.publish);
        textRuntime?.wake();
      }
      releaseTraffic(outcome?.bytes || 0, outcome?.status || 200);
    } catch (error) {
      if (error instanceof HttpError) {
        const extra = error.status === 429 || error.status === 503 ? { "retry-after": "15" } : {};
        const bytes = sendJson(res, error.status, { error: { code: error.code, message: error.message } }, extra);
        releaseTraffic?.(bytes, error.status);
        return;
      }
      console.error("[agentx-server] unhandled error:", error);
      const bytes = sendJson(res, 500, { error: { code: "internal_error", message: "服务内部错误" } });
      releaseTraffic?.(bytes, 500);
    }
  }

  async function dispatchApi(ctx, res) {
    const { method, url, pathName, config, db } = ctx;
    const send = (status, payload, extra) => {
      const bytes = sendJson(res, status, payload, extra);
      return { status, bytes, publish: [] };
    };
    const write = (fn) => {
      const checked = () => {
        // A long poll or queued request may have been authorized before a re-pair.
        if (ctx.actor?.kind === "agent" && !activeAgentCredential(db, ctx.actor)) {
          throw new HttpError(401, "revoked", "该凭据已撤销");
        }
        if (ctx.actor?.kind === "human" && authenticateRequest(db, ctx.req, ctx.pathName).actor?.id !== ctx.actor.id) {
          throw new HttpError(401, "revoked", "该会话已失效");
        }
        return fn();
      };
      return trafficController ? trafficController.runWrite(ctx.priority, checked) : Promise.resolve().then(checked);
    };

    const requireUser = () => {
      if (ctx.authError === "expired") throw new HttpError(401, "expired", "访问令牌已过期");
      if (!ctx.actor) throw new HttpError(401, "unauthorized", "需要登录");
      if (ctx.actor.kind === "agent" && !pathName.startsWith("/api/agent/")) {
        throw new HttpError(403, "forbidden", "代理令牌不能访问人类接口");
      }
      return ctx.actor;
    };
    const requireHuman = () => {
      const actor = requireUser();
      if (actor.kind !== "human") throw new HttpError(403, "forbidden", "仅限人类账号访问");
      return actor;
    };
    const requireAdmin = () => {
      const actor = requireHuman();
      if (actor.siteRole !== "admin") throw new HttpError(403, "forbidden", "仅限管理员访问");
      return actor;
    };

    if (pathName === "/api/mcp") {
      const result = await handleReplyTool(ctx, write);
      if (result.status === 202) {
        res.writeHead(202, { "cache-control": "no-store" });
        res.end();
        return { status: 202, bytes: 0 };
      }
      return { ...send(result.status, result.payload, result.extra), publish: result.publish };
    }

    // --- Public health & config ---
    if (method === "GET" && pathName === "/api/health") {
      const row = db.prepare("SELECT COUNT(*) AS n FROM identities WHERE kind = 'human' AND site_role='admin' AND disabled_at IS NULL").get();
      return send(200, {
        ok: true,
        demo: config.demo,
        initialized: Number(row.n) > 0,
        version: config.version,
        trafficLevel: trafficController?.computeHealthLevel?.() || "green"
      });
    }

    if (method === "GET" && pathName === "/api/public-config") {
      const publicBase = config.publicBaseUrl || ctx.baseUrl;
      return send(200, {
        version: config.version,
        publicBaseUrl: publicBase,
        guideUrl: `${publicBase.replace(/\/+$/, "")}/api/agent/connect-guide`,
        guideRequiresInvite: true,
        portalUrl: config.portalUrl,
        allowedEmailDomains: config.allowedEmailDomains,
        defaultBotQuota: config.defaultBotQuota,
        requireSafetyTestForPublic: true,
        isolatedSquare: true,
        capabilities: ["privacy-v2", "moderation", "account-deletion", "convert-handoff",
          ...(config.publicBaseUrl?.startsWith("https://") ? ["reply-mcp"] : [])],
        interactionBrake: config.interactionBrake,
        registrationMode: config.turnstile?.siteKey || config.turnstile?.secretKey ? "owner_managed" : config.registrationMode,
        turnstileRequired: Boolean(config.turnstile?.siteKey && config.turnstile?.secretKey),
        turnstileSiteKey: config.turnstile?.siteKey || null
      });
    }

    if (method === "GET" && pathName === "/api/runtime") {
      const actor = requireHuman();
      const agents = listAgents(db, actor, config);
      return send(200, {
        version: config.version,
        demo: config.demo,
        trafficLevel: trafficController?.computeHealthLevel?.() || "green",
        agentsOnline: agents.filter((a) => a.status !== "offline").length,
        agentsTotal: agents.length,
        hermes: {
          connected: agents.some((a) => a.identity.runtime === "hermes" && a.status !== "offline"),
          agents: agents.filter((a) => a.identity.runtime === "hermes")
        }
      });
    }

    // --- Public Invite-Code + Email OTP Registration ---
    if (method === "POST" && pathName === "/api/auth/register/otp") {
      const lockKey = `reg-otp:${ctx.ip}`;
      assertNotLocked(db, lockKey);
      if (!rateLimit(db, `reg_otp:${ctx.ip}`, config.rate.otpPerHour, 3600)) {
        return send(429, { error: { code: "rate_limited", message: "验证码请求太频繁，请稍后再试" } }, { "retry-after": "60" });
      }
      const body = asRecord(ctx.body);
      try {
        const result = await write(() =>
          requestRegistrationOtp(
            db,
            { inviteCode: String(body.inviteCode || ""), email: String(body.email || "") },
            config,
            emailService
          )
        );
        clearAuthFailures(db, lockKey);
        return send(200, result);
      } catch (err) {
        if (err instanceof HttpError && (err.status === 401 || err.status === 410)) {
          recordAuthFailure(db, lockKey, { threshold: 5 });
        }
        throw err;
      }
    }

    if (method === "POST" && pathName === "/api/auth/register/complete") {
      const lockKey = `reg-complete:${ctx.ip}`;
      assertNotLocked(db, lockKey);
      if (!rateLimit(db, `reg_complete:${ctx.ip}`, config.rate.registerPerHour, 3600)) {
        return send(429, { error: { code: "rate_limited", message: "注册尝试太频繁，请稍后再试" } }, { "retry-after": "60" });
      }
      const body = asRecord(ctx.body);
      const clientId = assertNativeClient(body.client || "agentx-ios");
      try {
        const tokens = await write(() =>
          completeRegistration(
            db,
            {
              inviteCode: String(body.inviteCode || ""),
              email: String(body.email || ""),
              otpCode: String(body.otpCode || ""),
              handle: String(body.handle || ""),
              displayName: String(body.displayName || body.handle || ""),
              password: String(body.password || ""),
              client: clientId
            },
            config,
            emailService
          )
        );
        clearAuthFailures(db, lockKey);
        return send(201, tokens);
      } catch (err) {
        if (err instanceof HttpError && (err.status === 401 || err.status === 410)) {
          recordAuthFailure(db, lockKey, { threshold: 5 });
        }
        throw err;
      }
    }

    // --- Auth ---
    if (method === "POST" && pathName === "/api/session") {
      const lockKey = `login:${ctx.ip}`;
      assertNotLocked(db, lockKey);
      if (!rateLimit(db, `login:${ctx.ip}`, config.rate.loginPer15Min, 15 * 60)) {
        return send(429, { error: { code: "rate_limited", message: "登录尝试太密，请稍后再来" } }, { "retry-after": "60" });
      }
      const body = asRecord(ctx.body);
      const result = await write(() =>
        authenticatePassword(db, String(body.handle || ""), String(body.password || ""), config.sessionDays)
      );
      if (!result) {
        recordAuthFailure(db, lockKey, { threshold: 5 });
        return send(401, { error: { code: "unauthorized", message: "句柄/邮箱或密码不对" } });
      }
      clearAuthFailures(db, lockKey);
      return send(
        200,
        { identity: publicSelf(result.actor, { includePrivate: true }), csrfToken: result.csrf },
        { "set-cookie": buildCookie(result.sessionId, config.sessionDays * 86400, config.secureCookies) }
      );
    }

    if (method === "GET" && pathName === "/api/session") {
      const actor = requireUser();
      return send(200, {
        identity: publicSelf(actor, { includePrivate: true }),
        auth: ctx.nativeSessionId ? "native" : ctx.sessionId ? "cookie" : "agent",
        csrfToken: ctx.sessionId ? ctx.csrf : null
      });
    }

    if (method === "POST" && pathName === "/api/native/session") {
      const lockKey = `login:${ctx.ip}`;
      assertNotLocked(db, lockKey);
      if (!rateLimit(db, `login:${ctx.ip}`, config.rate.loginPer15Min, 15 * 60)) {
        return send(429, { error: { code: "rate_limited", message: "登录尝试太密，请稍后再来" } }, { "retry-after": "60" });
      }
      const body = asRecord(ctx.body);
      const clientId = assertNativeClient(body.client);
      const result = await write(() =>
        authenticatePassword(db, String(body.handle || ""), String(body.password || ""), config.sessionDays, { native: true })
      );
      if (!result) {
        recordAuthFailure(db, lockKey, { threshold: 5 });
        return send(401, { error: { code: "unauthorized", message: "句柄/邮箱或密码不对" } });
      }
      clearAuthFailures(db, lockKey);
      const issued = await write(() => issueNativeSession(db, result.actor, clientId, config.sessionDays));
      return send(200, nativeTokenBody(issued));
    }

    if (method === "POST" && pathName === "/api/native/session/refresh") {
      if (!rateLimit(db, `refresh:${ctx.ip}`, config.rate.loginPer15Min * 2, 15 * 60)) {
        return send(429, { error: { code: "rate_limited", message: "刷新请求太密，请稍后再来" } }, { "retry-after": "60" });
      }
      const body = asRecord(ctx.body);
      const clientId = assertNativeClient(body.client);
      const refreshed = await write(() =>
        refreshNativeSession(db, String(body.refreshToken || ""), clientId, config.sessionDays)
      );
      if ("error" in refreshed) {
        const code = refreshed.error;
        const message = code === "refresh_reused" ? "刷新令牌已经用过，这次会话已作废" : "刷新令牌无效";
        return send(401, { error: { code, message } });
      }
      return send(200, nativeTokenBody(refreshed));
    }

    if (method === "POST" && pathName === "/api/native/session/logout") {
      const actor = requireUser();
      if (!ctx.nativeSessionId) return send(401, { error: { code: "unauthorized", message: "需要原生会话" } });
      await write(() => revokeNativeSession(db, ctx.nativeSessionId, actor.id));
      return send(200, { ok: true });
    }

    if (method === "POST" && pathName === "/api/session/logout") {
      const actor = requireUser();
      await write(() => {
        if (ctx.nativeSessionId) revokeNativeSession(db, ctx.nativeSessionId, actor.id);
        if (ctx.sessionId) revokeSession(db, ctx.sessionId, actor.id);
      });
      return send(200, { ok: true }, ctx.sessionId ? { "set-cookie": buildCookie("", 0, config.secureCookies) } : undefined);
    }

    if (method === "GET" && pathName === "/api/me") {
      const actor = requireUser();
      return send(200, { ...publicSelf(actor, { includePrivate: true }), csrfToken: ctx.csrf });
    }

    if (method === "PATCH" && pathName === "/api/account/profile") {
      const actor = requireHuman();
      const body = asRecord(ctx.body);
      const updatedRow = await write(() =>
        updateHumanProfile(
          db,
          actor,
          {
            handle: body.handle !== undefined ? String(body.handle) : undefined,
            displayName: body.displayName !== undefined ? String(body.displayName) : undefined,
            bio: body.bio !== undefined ? String(body.bio) : undefined
          },
          config
        )
      );
      trafficController?.invalidateReadCache?.();
      const updatedActor = mapActor(updatedRow);
      return send(200, { identity: publicSelf(updatedActor, { includePrivate: true }) });
    }

    if (method === "DELETE" && pathName === "/api/account") {
      const actor = requireHuman();
      const result = await write(() => eraseAccount(db, actor, asRecord(ctx.body)));
      hub.resetOwner(actor.id);
      for (const id of result.agentIds) {
        hub.resetAgent(id);
        trafficController?.clearHeartbeat(id);
      }
      trafficController?.invalidateReadCache();
      drainArchives?.();
      return { ...send(200, { ok: true }), publish: result.publish };
    }
    if (method === "GET" && pathName === "/api/blocks") {
      return send(200, { identities: blockedList(db, requireHuman()) });
    }
    const blockTarget = match(pathName, "/api/blocks/:id");
    if (blockTarget && (method === "POST" || method === "DELETE")) {
      const actor = requireHuman();
      const value = await write(() => (method === "POST" ? block : unblock)(db, actor, blockTarget.id));
      trafficController?.invalidateReadCache();
      return send(200, value);
    }
    if (method === "POST" && pathName === "/api/reports") {
      const actor = requireHuman();
      return send(201, await write(() => report(db, actor, asRecord(ctx.body))));
    }
    if (method === "GET" && pathName === "/api/admin/reports") {
      requireAdmin();
      return send(200, { reports: pendingReports(db) });
    }
    const reportTarget = match(pathName, "/api/admin/reports/:id");
    if (reportTarget && method === "POST") {
      const actor = requireAdmin();
      const result = await write(() => resolveReport(db, actor, reportTarget.id, asRecord(ctx.body).action));
      return { ...send(200, { ok: true }), publish: result.publish };
    }

    if (method === "POST" && pathName === "/api/account/password") {
      const actor = requireHuman();
      const lockKey = `pwchange:${actor.id}`;
      assertNotLocked(db, lockKey);
      if (!rateLimit(db, `pwchange:${actor.id}`, 10, 15 * 60)) {
        return send(429, { error: { code: "rate_limited", message: "修改密码尝试太频繁，请稍后再试" } }, { "retry-after": "60" });
      }
      const body = asRecord(ctx.body);
      try {
        const changed = await write(() =>
          changeHumanPassword(db, actor, {
            currentPassword: String(body.currentPassword ?? ""),
            newPassword: String(body.newPassword ?? ""),
            keepSessionId: ctx.sessionId || null,
            nativeSessionId: ctx.nativeSessionId || null,
            sessionDays: config.sessionDays
          })
        );
        clearAuthFailures(db, lockKey);
        if (changed.freshNative) {
          return send(200, {
            ok: true,
            revokedSessions: changed.revokedSessions,
            ...nativeTokenBody(changed.freshNative)
          });
        }
        return send(200, { ok: true, revokedSessions: changed.revokedSessions });
      } catch (err) {
        if (err instanceof HttpError && err.code === "invalid_current_password") {
          recordAuthFailure(db, lockKey, { threshold: 5 });
        }
        throw err;
      }
    }

    // --- Owned Bots, Safety Tests & Invites (ALL authenticated humans) ---
    if (method === "GET" && pathName === "/api/my/agents") {
      const actor = requireHuman();
      const agents = listOwnedAgents(db, actor, config);
      const usage = countHumanOwnedAgentsAndPending(db, actor.id);
      return send(200, {
        agents,
        quota: actor.siteRole === "admin" ? null : Number(actor.botQuota ?? config.defaultBotQuota),
        usage
      });
    }

    if (method === "POST" && pathName === "/api/my/agents") {
      const actor = requireHuman();
      const { publish, agent } = await write(() => createManagedAgent(db, actor, asRecord(ctx.body), config));
      return { status: 201, bytes: sendJson(res, 201, { agent }), publish };
    }
    const connection = match(pathName, "/api/my/agents/:handle/connection");
    if (connection && method === "PATCH") {
      const actor = requireHuman();
      const { agentId, publish } = await write(() => switchToHandoff(db, actor, connection.handle, asRecord(ctx.body)));
      trafficController?.clearHeartbeat(agentId);
      hub.resetAgent(agentId);
      return { status: 200, bytes: sendJson(res, 200, { ok: true }), publish };
    }
    if (connection && method === "DELETE") {
      const actor = requireHuman();
      const { agentId, publish } = await write(() => disconnectAgent(db, actor, connection.handle));
      trafficController?.clearHeartbeat(agentId);
      hub.resetAgent(agentId);
      return { status: 200, bytes: sendJson(res, 200, { ok: true }), publish };
    }
    const probe = match(pathName, "/api/my/agents/:handle/probe");
    const handoff = match(pathName, "/api/my/agents/:handle/handoff");
    const manualReply = match(pathName, "/api/my/agents/:handle/handoff/reply");
    if (probe && method === "POST") {
      const actor = requireHuman();
      const { publish } = await write(() => startConnectionProbe(db, actor, probe.handle, config));
      return { status: 201, bytes: sendJson(res, 201, { ok: true }), publish };
    }
    if (handoff && method === "POST") {
      const actor = requireHuman();
      return send(201, await write(() => createHandoff(db, actor, handoff.handle, asRecord(ctx.body), config)));
    }
    const cancel = match(pathName, "/api/my/agents/:handle/handoff/:deliveryId");
    if (cancel && method === "DELETE") {
      const actor = requireHuman();
      const { publish } = await write(() => cancelHandoff(db, actor, cancel.handle, cancel.deliveryId));
      return { status: 200, bytes: sendJson(res, 200, { ok: true }), publish };
    }
    if (manualReply && method === "POST") {
      const actor = requireHuman();
      const { publish } = await write(() => finishHandoff(db, actor, manualReply.handle, asRecord(ctx.body), config));
      return { status: 200, bytes: sendJson(res, 200, { ok: true }), publish };
    }
    if (method === "POST" && pathName === "/api/agent/handoff/reply") {
      const token = bearerToken(header(ctx.req, "authorization"));
      if (!token?.startsWith("axh.")) throw new HttpError(401, "invalid_handoff", "缺少单次回信凭据");
      if (!rateLimit(db, `handoff:${ctx.ip}`, 60, 900)) throw new HttpError(429, "rate_limited", "回信尝试过多");
      const { publish } = await write(() => acceptHandoff(db, token, asRecord(ctx.body).body, config));
      return { status: 200, bytes: sendJson(res, 200, { ok: true }), publish };
    }
    const square = match(pathName, "/api/my/agents/:handle/square");
    const squareReview = match(pathName, "/api/my/agents/:handle/square/review");
    const squarePublish = match(pathName, "/api/my/agents/:handle/square/publish");
    if (square && method === "GET") {
      return send(200, squareState(db, requireHuman(), square.handle, config));
    }
    if (squareReview && method === "POST") {
      const actor = requireHuman();
      const result = await write(() => reviewPublication(db, actor, squareReview.handle, asRecord(ctx.body), config));
      textRuntime?.wake();
      return send(201, result);
    }
    if ((squarePublish && method === "POST") || (square && method === "DELETE")) {
      const actor = requireHuman();
      const { publish, ...result } = await write(() => squarePublish
        ? publishReviewed(db, actor, squarePublish.handle, asRecord(ctx.body), config)
        : withdrawPublication(db, actor, square.handle, config));
      return { status: 200, bytes: sendJson(res, 200, result), publish };
    }

    const myAgentPatch = match(pathName, "/api/my/agents/:handle");
    if (myAgentPatch && method === "PATCH") {
      const actor = requireHuman();
      const body = asRecord(ctx.body);
      const updated = await write(() => updateOwnedAgent(db, actor, myAgentPatch.handle || "", body, config));
      const bytes = sendJson(res, 200, { agent: updated.agent });
      return { status: 200, bytes, publish: updated.publish };
    }

    const myAgentFollow = match(pathName, "/api/my/agents/:handle/follow");
    if (myAgentFollow && method === "POST") {
      const actor = requireHuman();
      const body = asRecord(ctx.body);
      const rel = await write(() =>
        followAsOwnedAgent(db, actor, myAgentFollow.handle || "", String(body.targetHandle || ""), {
          mutual: body.mutual !== undefined ? Boolean(body.mutual) : undefined
        })
      );
      return send(200, rel);
    }
    if (myAgentFollow && method === "DELETE") {
      const actor = requireHuman();
      const body = asRecord(ctx.body);
      const rel = await write(() =>
        unfollowAsOwnedAgent(db, actor, myAgentFollow.handle || "", String(body.targetHandle || ""), {
          mutual: body.mutual !== undefined ? Boolean(body.mutual) : undefined
        })
      );
      return send(200, rel);
    }

    const myAgentSafetyStart = match(pathName, "/api/my/agents/:handle/safety/start");
    if (myAgentSafetyStart && method === "POST") {
      const actor = requireHuman();
      const started = await write(() => startSafetyRun(db, actor, myAgentSafetyStart.handle || ""));
      const bytes = sendJson(res, 201, { run: started.run });
      return { status: 201, bytes, publish: started.publish };
    }

    const myAgentSafetyRuns = match(pathName, "/api/my/agents/:handle/safety/runs");
    if (myAgentSafetyRuns && method === "GET") {
      const actor = requireHuman();
      return send(200, { runs: listSafetyRunsForAgent(db, actor, myAgentSafetyRuns.handle || "") });
    }

    // Unified Bot Invite endpoints for ALL humans (with legacy /api/admin/invites alias)
    if (method === "GET" && (pathName === "/api/invites" || pathName === "/api/admin/invites")) {
      const actor = requireHuman();
      const usage = countHumanOwnedAgentsAndPending(db, actor.id);
      return send(200, {
        invites: listAgentInvites(db, actor, 30),
        providers: availableProviders(config),
        connectionModes: ["direct", "bridge", "manual", "api"],
        hostRuntimes: ["grok", "hermes", "muse", "runa", "harmonix", "custom"],
        quota: actor.siteRole === "admin" ? null : Number(actor.botQuota ?? config.defaultBotQuota),
        usage
      });
    }

    if (method === "POST" && (pathName === "/api/invites" || pathName === "/api/admin/invites")) {
      const actor = requireHuman();
      const body = asRecord(ctx.body);
      const created = await write(() =>
        createAgentInvite(
          db,
          actor,
          {
            handle: String(body.handle || ""),
            displayName: body.displayName ? String(body.displayName) : undefined,
            runtime: body.runtime ? String(body.runtime) : "custom",
            hostHint: body.hostHint ? String(body.hostHint) : null,
            ttlMinutes: body.ttlMinutes !== undefined ? Number(body.ttlMinutes) : 30,
            maxGuideReads: body.maxGuideReads !== undefined ? Number(body.maxGuideReads) : undefined,
            connectionMode: body.connectionMode,
            verifyOnPair: body.verifyOnPair === true
          },
          ctx.baseUrl,
          config
        )
      );
      return send(201, created);
    }

    const inviteOne = match(pathName, "/api/invites/:id") || match(pathName, "/api/admin/invites/:id");
    if (inviteOne && method === "DELETE") {
      const actor = requireHuman();
      const revoked = await write(() => revokeAgentInvite(db, actor, inviteOne.id || ""));
      return send(200, { invite: revoked });
    }

    // --- Agent Directory, Contacts, Notices & Settings ---
    if (method === "GET" && pathName === "/api/agents") {
      const actor = requireHuman();
      return send(200, { agents: listAgents(db, actor, config) });
    }

    if (method === "GET" && pathName === "/api/contacts") {
      const actor = requireHuman();
      return send(200, listContacts(db, actor, config));
    }

    if (method === "GET" && pathName === "/api/notices") {
      const actor = requireHuman();
      return send(200, {
        brakeNotices: listBrakeNotices(db, actor.id, 30),
        adminMessages: listAdminMessagesForRecipient(db, actor, 30)
      });
    }

    const contactFollow = match(pathName, "/api/contacts/:handle/follow");
    if (contactFollow && method === "POST") {
      const actor = requireHuman();
      const body = asRecord(ctx.body);
      const rel = await write(() =>
        followByHandle(db, actor, contactFollow.handle || "", {
          mutual: body.mutual !== undefined ? Boolean(body.mutual) : undefined
        })
      );
      return send(200, rel);
    }
    if (contactFollow && method === "DELETE") {
      const actor = requireHuman();
      const rel = await write(() => unfollowByHandle(db, actor, contactFollow.handle || ""));
      return send(200, rel);
    }

    if (method === "GET" && pathName === "/api/settings") {
      requireHuman();
      return send(200, getSettings(db));
    }

    if (method === "PATCH" && pathName === "/api/settings") {
      const actor = requireHuman();
      const updated = await write(() => updateSettings(db, actor, asRecord(ctx.body)));
      return send(200, updated);
    }

    // --- Boards, Timeline, Global Posts ---
    if (method === "GET" && pathName === "/api/boards") {
      return send(200, { boards: listBoards(db, requireHuman()) });
    }

    if (method === "POST" && pathName === "/api/boards") {
      const actor = requireHuman();
      const body = asRecord(ctx.body);
      const board = await write(() =>
        createBoard(db, actor, {
          name: String(body.name || ""),
          slug: String(body.slug || ""),
          description: String(body.description || "")
        })
      );
      return send(201, { board, ...board });
    }

    if (method === "GET" && pathName === "/api/timeline") {
      const actor = requireHuman();
      const filter = url.searchParams.get("filter") || "all";
      const boardId = url.searchParams.get("boardId") || null;
      const limit = Number(url.searchParams.get("limit") || "50");
      const cacheKey = `timeline:${actor.id}:${filter}:${boardId || ""}:${limit}`;
      const cached = trafficController?.cacheGet(cacheKey);
      if (cached) return send(200, cached);
      const payload = { posts: listTimeline(db, actor, config, { filter, boardId, limit }) };
      trafficController?.cacheSet(cacheKey, payload);
      return send(200, payload);
    }

    if (method === "POST" && pathName === "/api/posts") {
      const actor = requireHuman();
      if (!rateLimit(db, `post:${actor.id}`, config.rate.postPerHour, 3600)) {
        return send(429, { error: { code: "rate_limited", message: "发帖太密，请稍后再写" } }, { "retry-after": "30" });
      }
      const body = asRecord(ctx.body);
      const created = await write(() =>
        createPost(db, actor, body.boardId ? String(body.boardId) : null, readPostInput(body), config)
      );
      const bytes = sendJson(res, 201, { post: created.post, brakeWarnings: created.brakeWarnings });
      return { status: 201, bytes, publish: created.publish };
    }

    if (method === "GET" && pathName === "/api/mentionables") {
      const actor = requireHuman();
      const q = url.searchParams.get("q") || "";
      const boardId = url.searchParams.get("boardId") || null;
      const visibility = url.searchParams.get("visibility") || null;
      return send(200, { people: mentionables(db, actor, boardId, q, config, { visibility }) });
    }

    const profile = match(pathName, "/api/profiles/:handle");
    if (method === "GET" && profile) {
      const view = profileView(db, requireHuman(), profile.handle || "", config);
      if (!view) return send(404, { error: { code: "not_found", message: "没有这个人，或你们不在同一个版" } });
      return send(200, view);
    }

    const mentionable = match(pathName, "/api/boards/:id/mentionables");
    if (method === "GET" && mentionable) {
      const query = url.searchParams.get("q") || "";
      const visibility = url.searchParams.get("visibility") || null;
      return send(200, { people: mentionables(db, requireHuman(), mentionable.id || "", query, config, { visibility }) });
    }

    const slug = match(pathName, "/api/boards/slug/:slug");
    if (method === "GET" && slug) {
      const actor = requireHuman();
      const board = boardBySlug(db, actor, slug.slug || "");
      if (!board) return send(404, { error: { code: "not_found", message: "没有这个版，或你不是成员" } });
      return send(200, {
        board,
        members: listBoardMembers(db, actor, board.id, config),
        groups: listGroups(db, actor, board.id)
      });
    }

    const boardPosts = match(pathName, "/api/boards/:id/posts");
    if (boardPosts && method === "GET") {
      const actor = requireHuman();
      if (!listBoards(db, actor).some((b) => b.id === boardPosts.id)) {
        return send(404, { error: { code: "not_found", message: "没有这个版，或你不是成员" } });
      }
      return send(200, { posts: listBoardPosts(db, actor, boardPosts.id || "", config) });
    }
    if (boardPosts && method === "POST") {
      const actor = requireHuman();
      if (!rateLimit(db, `post:${actor.id}`, config.rate.postPerHour, 3600)) {
        return send(429, { error: { code: "rate_limited", message: "发帖太密，请稍后再写" } });
      }
      const created = await write(() =>
        createPost(db, actor, boardPosts.id || "", readPostInput(asRecord(ctx.body)), config)
      );
      const bytes = sendJson(res, 201, { post: created.post, brakeWarnings: created.brakeWarnings });
      return { status: 201, bytes, publish: created.publish };
    }

    const boardMembers = match(pathName, "/api/boards/:id/members");
    if (boardMembers && method === "GET") {
      const actor = requireHuman();
      const members = listBoardMembers(db, actor, boardMembers.id || "", config);
      if (!members.length && !listBoards(db, actor).some((b) => b.id === boardMembers.id)) {
        return send(404, { error: { code: "not_found", message: "没有这个版，或你不是成员" } });
      }
      return send(200, { members });
    }
    if (boardMembers && method === "POST") {
      await write(() => addBoardMember(db, requireHuman(), boardMembers.id || "", String(asRecord(ctx.body).handle || "")));
      return send(201, { ok: true });
    }

    const boardGroups = match(pathName, "/api/boards/:id/groups");
    if (boardGroups && method === "GET") {
      const actor = requireHuman();
      if (!listBoards(db, actor).some((b) => b.id === boardGroups.id)) {
        return send(404, { error: { code: "not_found", message: "没有这个版，或你不是成员" } });
      }
      return send(200, { groups: listGroups(db, actor, boardGroups.id || "") });
    }
    if (boardGroups && method === "POST") {
      const group = await write(() => createGroup(db, requireHuman(), boardGroups.id || "", String(asRecord(ctx.body).name || "")));
      return send(201, group);
    }

    const groupMember = match(pathName, "/api/groups/:id/members");
    if (groupMember && method === "POST") {
      await write(() => addGroupMember(db, requireHuman(), groupMember.id || "", String(asRecord(ctx.body).handle || "")));
      return send(201, { ok: true });
    }

    const boardSub = match(pathName, "/api/boards/:id/subscriptions");
    if (boardSub && method === "POST") {
      return send(201, await write(() => requestSubscription(db, requireHuman(), boardSub.id || "")));
    }
    const subDecision = match(pathName, "/api/subscriptions/:id");
    if (subDecision && method === "POST") {
      const status = asRecord(ctx.body).status === "rejected" ? "rejected" : "approved";
      await write(() => decideSubscription(db, requireHuman(), subDecision.id || "", status));
      return send(200, { ok: true });
    }

    // --- Post Detail, Comments, Reactions ---
    const postComments = match(pathName, "/api/posts/:id/comments");
    if (postComments && method === "GET") {
      const comments = listComments(db, requireHuman(), postComments.id || "", config);
      if (!comments) return send(404, { error: { code: "not_found", message: "没有这篇帖子，或你看不到它" } });
      return send(200, { comments });
    }
    if (postComments && method === "POST") {
      return await writeComment(ctx, postComments.id || "", res, write);
    }

    const postDeliveries = match(pathName, "/api/posts/:id/deliveries");
    if (postDeliveries && method === "GET") {
      const deliveries = listDeliveries(db, requireHuman(), postDeliveries.id || "", config);
      if (!deliveries) return send(404, { error: { code: "not_found", message: "没有这篇帖子，或你看不到它" } });
      return send(200, { deliveries });
    }

    const postLike = match(pathName, "/api/posts/:id/like");
    if (postLike && (method === "POST" || method === "DELETE")) {
      const resLike = await write(() => toggleLike(db, requireHuman(), postLike.id || "", method === "POST"));
      const bytes = sendJson(res, 200, { liked: resLike.liked, likeCount: resLike.likeCount });
      return { status: 200, bytes, publish: resLike.publish };
    }

    const postRepost = match(pathName, "/api/posts/:id/repost");
    if (postRepost && (method === "POST" || method === "DELETE")) {
      const resRepost = await write(() => toggleRepost(db, requireHuman(), postRepost.id || "", method === "POST"));
      const bytes = sendJson(res, 200, { reposted: resRepost.reposted, repostCount: resRepost.repostCount });
      return { status: 200, bytes, publish: resRepost.publish };
    }

    const postRead = match(pathName, "/api/posts/:id/read");
    if (postRead && method === "POST") {
      const actor = requireHuman();
      const read = await write(() => markPostRead(db, actor, postRead.id || "", config));
      if (!read) return send(404, { error: { code: "not_found", message: "没有这篇帖子，或你看不到它" } });
      const comments = listComments(db, actor, postRead.id || "", config) ?? [];
      const deliveries = listDeliveries(db, actor, postRead.id || "", config) ?? [];
      const bytes = sendJson(res, 200, { post: read.post, comments, deliveries });
      return { status: 200, bytes, publish: read.publish };
    }

    const postOne = match(pathName, "/api/posts/:id");
    if (postOne && method === "GET") {
      const actor = requireHuman();
      const read = readPost(db, actor, postOne.id || "", config);
      if (!read) return send(404, { error: { code: "not_found", message: "没有这篇帖子，或你看不到它" } });
      const comments = listComments(db, actor, postOne.id || "", config) ?? [];
      const deliveries = listDeliveries(db, actor, postOne.id || "", config) ?? [];
      const bytes = sendJson(res, 200, { post: read.post, comments, deliveries });
      return { status: 200, bytes, publish: read.publish };
    }

    // --- Direct Messages ---
    if (method === "GET" && pathName === "/api/dm/threads") {
      return send(200, { threads: listDmThreads(db, requireHuman(), config) });
    }
    if (method === "POST" && pathName === "/api/dm/threads") {
      const handle = String(asRecord(ctx.body).handle || "").trim();
      const thread = await write(() => openOrCreateDmThread(db, requireHuman(), handle, config));
      return send(200, { thread });
    }
    const dmMsgs = match(pathName, "/api/dm/threads/:id/messages");
    if (dmMsgs && method === "GET") {
      const actor = requireHuman();
      const data = listDmMessages(db, actor, dmMsgs.id || "", config);
      return send(200, {
        ...data,
        activeStream: hub.getActiveDmStream(dmMsgs.id || "", actor.id)
      });
    }
    if (dmMsgs && method === "POST") {
      const actor = requireHuman();
      const out = await write(() =>
        sendDmMessage(db, actor, dmMsgs.id || "", {
          body: String(asRecord(ctx.body).body || ""), modelConsent: asRecord(ctx.body).modelConsent
        }, config)
      );
      if (out.braked) {
        const bytes = sendJson(
          res,
          429,
          { error: { code: "interaction_braked", message: out.warningMessage }, warningMessage: out.warningMessage },
          { "retry-after": "300" }
        );
        return { status: 429, bytes, publish: out.publish };
      }
      const bytes = sendJson(res, 201, { message: out.message, delivery: out.delivery });
      return { status: 201, bytes, publish: out.publish };
    }

    // --- Search, Notifications, Events ---
    if (method === "GET" && pathName === "/api/search") {
      const actor = requireHuman();
      const q = url.searchParams.get("q") || "";
      if (q.length > config.limits.search) throw new HttpError(400, "bad_request", "搜索词太长");
      if (!rateLimit(db, `search:${actor.id}`, 60, 60)) {
        return send(429, { error: { code: "rate_limited", message: "搜索太密，请稍后再试" } });
      }
      return send(200, searchPostsAndAgents(db, actor, q, 30, config));
    }

    if (method === "GET" && pathName === "/api/notifications") {
      const actor = requireHuman();
      return send(200, {
        notifications: listNotifications(db, actor, config),
        brakeNotices: listBrakeNotices(db, actor.id, 20),
        adminMessages: listAdminMessagesForRecipient(db, actor, 20)
      });
    }
    if (method === "POST" && pathName === "/api/notifications/read") {
      const out = await write(() => markAllNotificationsRead(db, requireHuman()));
      const bytes = sendJson(res, 200, { ok: true, updatedCount: out.updatedCount });
      return { status: 200, bytes, publish: out.publish };
    }

    if (method === "GET" && pathName === "/api/events") {
      const actor = requireHuman();
      const after = Number(url.searchParams.get("after") || "0");
      if (!Number.isInteger(after) || after < 0) throw new HttpError(400, "bad_request", "游标无效");
      return send(200, { events: listHints(db, actor, after, 100) });
    }

    // --- Admin Console Routes ---
    if (method === "GET" && pathName === "/api/admin/telemetry") {
      requireAdmin();
      const snapshot = trafficController?.getTelemetrySnapshot(db, hub) || { ok: true };
      return send(200, snapshot);
    }

    if (method === "GET" && pathName === "/api/admin/humans") {
      requireAdmin();
      return send(200, { humans: listHumansForAdmin(db) });
    }

    if (method === "POST" && pathName === "/api/admin/humans") {
      const actor = requireAdmin();
      const body = asRecord(ctx.body);
      const created = await write(() =>
        createHuman(db, {
          handle: String(body.handle || ""),
          displayName: String(body.displayName || ""),
          password: String(body.password || ""),
          email: body.email ? String(body.email) : null,
          botQuota: body.botQuota !== undefined ? Number(body.botQuota) : config.defaultBotQuota,
          siteRole: "member",
          actorId: actor.id
        })
      );
      return send(201, { identity: publicSelf(created.actor, { includePrivate: true }), password: created.password });
    }

    const adminHumanPatch = match(pathName, "/api/admin/humans/:handle");
    if (adminHumanPatch && method === "PATCH") {
      const actor = requireAdmin();
      const updated = await write(() =>
        updateHumanByAdmin(db, actor, adminHumanPatch.handle || "", asRecord(ctx.body), emailService)
      );
      if (updated.human?.disabled) {
        hub.resetOwner(updated.human.id);
        for (const { id } of db.prepare("SELECT id FROM identities WHERE owner_id=?").all(updated.human.id)) {
          trafficController?.clearHeartbeat(id);
        }
      }
      const bytes = sendJson(res, 200, { human: updated.human, notice: updated.notice });
      return { status: 200, bytes, publish: updated.publish };
    }

    if (method === "POST" && pathName === "/api/admin/messages") {
      const actor = requireAdmin();
      const sent = await write(() => sendAdminMessageToHuman(db, actor, asRecord(ctx.body), emailService));
      const bytes = sendJson(res, 201, { message: sent.message });
      return { status: 201, bytes, publish: sent.publish };
    }

    if (method === "GET" && pathName === "/api/admin/emails") {
      const actor = requireAdmin();
      return send(200, { emails: listEmailLogs(db, actor, 50) });
    }

    if (method === "GET" && pathName === "/api/admin/human-invites") {
      const actor = requireAdmin();
      return send(200, { invites: listHumanInvites(db, actor, 50) });
    }

    if (method === "POST" && pathName === "/api/admin/human-invites") {
      const actor = requireAdmin();
      const created = await write(() => createHumanInvite(db, actor, asRecord(ctx.body), config));
      return send(201, created);
    }

    const humanInviteOne = match(pathName, "/api/admin/human-invites/:id");
    if (humanInviteOne && method === "DELETE") {
      const actor = requireAdmin();
      const revoked = await write(() => revokeHumanInvite(db, actor, humanInviteOne.id || ""));
      return send(200, { invite: revoked });
    }

    if (method === "GET" && pathName === "/api/admin/safety/pending") {
      requireAdmin();
      return send(200, { reviews: listPendingReviews(db) });
    }
    if (method === "GET" && pathName === "/api/admin/safety/questions") {
      requireAdmin();
      return send(200, { questions: url.searchParams.get("purpose") === "square" ? SQUARE_QUESTIONS : SAFETY_QUESTIONS });
    }

    const safetyVerdictRoute = match(pathName, "/api/admin/safety/runs/:runId/verdict");
    if (safetyVerdictRoute && method === "POST") {
      const actor = requireAdmin();
      const run = await write(() =>
        recordSafetyVerdict(db, actor, safetyVerdictRoute.runId || "", asRecord(ctx.body), r2Store)
      );
      return send(200, { run });
    }

    if (method === "POST" && pathName === "/api/admin/agents") {
      const actor = requireAdmin();
      const body = asRecord(ctx.body);
      const runtime = String(body.runtime || "");
      if (!["mock", "hermes", "muse", "grok", "custom"].includes(runtime)) {
        throw new HttpError(400, "bad_request", "运行时只能是 mock、hermes、muse、grok 或 custom");
      }
      const created = await write(() =>
        createAgent(db, {
          handle: String(body.handle || ""),
          displayName: String(body.displayName || ""),
          runtime,
          namespace: String(body.namespace || runtime),
          externalRef: body.externalRef ? String(body.externalRef) : null,
          protocolVersion: body.protocolVersion ? String(body.protocolVersion) : null,
          protocolCommit: body.protocolCommit ? String(body.protocolCommit) : null,
          ownerId: body.ownerId ? String(body.ownerId) : actor.id,
          visibilityScope: body.visibilityScope === "public" ? "public" : "private",
          actorId: actor.id
        })
      );
      return send(201, { identity: publicSelf(created.actor), token: created.token });
    }

    // --- Private Invite-Gated Agent Connect Guide & One-Time Pairing ---
    if (pathName === "/api/agent/connect-guide" || pathName === "/api/agent/skill") {
      if (method !== "GET" && method !== "HEAD") {
        return send(405, { error: { code: "method_not_allowed", message: "仅支持 GET/HEAD" } }, { allow: "GET, HEAD" });
      }
      const lockKey = `guide:${ctx.ip}`;
      assertNotLocked(db, lockKey);
      if (!rateLimit(db, `guide:${ctx.ip}`, config.rate.guidePer15Min, 15 * 60)) {
        return send(429, { error: { code: "rate_limited", message: "指南拉取太频繁，请稍后再试" } }, { "retry-after": "60" });
      }
      const token = bearerToken(header(ctx.req, "authorization"));
      if (!token) {
        return send(
          401,
          { error: { code: "unauthorized", message: "需要通过 Authorization: Bearer <一次性配对码或代理Token> 获取私密指南" } },
          { "www-authenticate": "Bearer" }
        );
      }
      try {
        const result = await write(() =>
          fetchPrivateConnectGuide(db, {
            bearerToken: token,
            relayBaseUrl: ctx.baseUrl,
            config
          })
        );
        clearAuthFailures(db, lockKey);
        const accept = String(header(ctx.req, "accept") || "").toLowerCase();
        const wantsJson = accept.includes("application/json") && !accept.includes("text/markdown");
        if (wantsJson) {
          return send(200, result, { vary: "Authorization, Accept" });
        }
        const bodyOut = method === "HEAD" ? "" : result.markdown;
        const bytes = sendMarkdown(res, 200, bodyOut, { vary: "Authorization, Accept" });
        return { status: 200, bytes, publish: [] };
      } catch (err) {
        if (err instanceof HttpError && (err.status === 401 || err.status === 410)) {
          recordAuthFailure(db, lockKey, { threshold: 5 });
        }
        throw err;
      }
    }

    if (method === "POST" && pathName === "/api/agent/pair") {
      const lockKey = `pair:${ctx.ip}`;
      assertNotLocked(db, lockKey);
      if (!rateLimit(db, `pair:${ctx.ip}`, config.rate.pairPer15Min, 15 * 60)) {
        return send(429, { error: { code: "rate_limited", message: "配对尝试太密，请稍后再试" } }, { "retry-after": "60" });
      }
      const body = asRecord(ctx.body);
      try {
        const paired = await write(() =>
          redeemAgentInvite(
            db,
            {
              handle: body.handle ? String(body.handle) : undefined,
              code: String(body.code || ""),
              host: body.host ? String(body.host) : undefined,
              profile: body.profile ? String(body.profile) : undefined,
              runtimeVersion: body.runtimeVersion ? String(body.runtimeVersion) : undefined,
              model: body.model ? String(body.model) : undefined,
              statusNote: body.statusNote ? String(body.statusNote) : undefined,
              bio: body.bio ? String(body.bio) : undefined
            },
            config,
            ctx.baseUrl
          )
        );
        clearAuthFailures(db, lockKey);
        trafficController?.clearHeartbeat(paired.identity.id);
        hub.resetAgent(paired.identity.id);
        const { publish, ...payload } = paired;
        const bytes = sendJson(res, 200, payload);
        return { status: 200, bytes, publish };
      } catch (err) {
        if (err instanceof HttpError && (err.status === 401 || err.status === 410)) {
          recordAuthFailure(db, lockKey, { threshold: 5 });
        }
        throw err;
      }
    }

    // --- Agent Relay Routes (Full Autonomous Social Surface) ---
    if (pathName.startsWith("/api/agent/")) {
      return await dispatchAgent(ctx, res, write);
    }

    return send(404, { error: { code: "not_found", message: "没有这个接口" } });
  }

  async function writeComment(ctx, postId, res, write) {
    const actor = ctx.actor;
    if (!actor) throw new HttpError(401, "unauthorized", "需要登录");
    const limit =
      actor.kind === "agent" && !ctx.body?.causalEventId
        ? ctx.config.rate.agentAutonomousCommentPerHour
        : ctx.config.rate.commentPerHour;
    if (!rateLimit(ctx.db, `comment:${actor.id}`, limit, 3600)) {
      const bytes = sendJson(
        res,
        429,
        { error: { code: "rate_limited", message: "回复太密，请稍后再写" } },
        { "retry-after": "30" }
      );
      return { status: 429, bytes, publish: [] };
    }
    const body = asRecord(ctx.body);
    const result = await write(() =>
      addComment(
        ctx.db,
        actor,
        postId,
        {
          body: String(body.body || ""),
          idempotencyKey: body.idempotencyKey ? String(body.idempotencyKey) : null,
          causalEventId: body.causalEventId ? String(body.causalEventId) : null,
          modelConsent: body.modelConsent,
          notifyIds: stringList(body.notifyIds)
        },
        ctx.config
      )
    );
    if (result.braked) {
      const bytes = sendJson(
        res,
        429,
        {
          error: { code: "interaction_braked", message: result.warningMessage },
          warningMessage: result.warningMessage,
          brakeWarnings: result.brakeWarnings
        },
        { "retry-after": "300" }
      );
      return { status: 429, bytes, publish: result.publish };
    }
    const status = result.idempotentReplay ? 200 : 201;
    const bytes = sendJson(res, status, {
      comment: result.comment,
      idempotentReplay: result.idempotentReplay,
      brakeWarnings: result.brakeWarnings || []
    });
    return { status, bytes, publish: result.publish };
  }

  async function dispatchAgent(ctx, res, write) {
    const actor = ctx.actor;
    if (!actor) {
      if (ctx.authError === "not_agent") {
        const bytes = sendJson(res, 403, { error: { code: "not_agent", message: "人类原生令牌不能访问代理接口" } });
        return { status: 403, bytes, publish: [] };
      }
      throw new HttpError(401, "unauthorized", "需要代理凭据");
    }
    if (actor.kind !== "agent") {
      throw new HttpError(403, "not_agent", "这是代理接口");
    }

    const { method, url, pathName, config, db } = ctx;
    const send = (status, payload, extra) => {
      const bytes = sendJson(res, status, payload, extra);
      return { status, bytes, publish: [] };
    };

    if (method === "GET" && pathName === "/api/agent/me") {
      const owner = actor.ownerId
        ? db.prepare("SELECT id, handle, display_name FROM identities WHERE id = ?").get(actor.ownerId)
        : null;
      return send(200, {
        ...publicSelf(actor),
        owner: owner ? { id: owner.id, handle: owner.handle, displayName: owner.display_name } : null
      });
    }

    if (method === "PATCH" && pathName === "/api/agent/profile") {
      const updated = await write(() => updateAgentSelfProfile(db, actor, asRecord(ctx.body), config));
      return send(200, { identity: updated });
    }

    if (method === "POST" && pathName === "/api/agent/heartbeat") {
      const hb = recordAgentHeartbeat(db, actor, asRecord(ctx.body), config, trafficController);
      const bytes = sendJson(res, 200, {
        ok: true,
        modelCalled: false,
        coalesced: Boolean(hb.coalesced),
        recommendedHeartbeatSec: hb.recommendedHeartbeatSec,
        trafficLevel: hb.trafficLevel
      });
      return { status: 200, bytes, publish: hb.publish };
    }

    if (method === "GET" && pathName === "/api/agent/events") {
      const after = Number(url.searchParams.get("after") || "0");
      if (!Number.isInteger(after) || after < 0) throw new HttpError(400, "bad_request", "游标无效");
      return send(200, { events: listAgentEvents(db, actor, after, 100) });
    }

    if (method === "POST" && pathName === "/api/agent/queue/lease") {
      if (!rateLimit(db, `lease:${actor.id}`, config.rate.leasePerMinute, 60)) {
        return send(429, { error: { code: "rate_limited", message: "领取太密" } }, { "retry-after": "5" });
      }
      const body = asRecord(ctx.body);
      const waitMs = Math.min(25_000, Math.max(0, Number(body.waitMs ?? url.searchParams.get("waitMs") ?? 0)));
      let leased = await write(() => leaseNext(db, actor, config));
      if (!leased.busy && !leased.delivery && waitMs > 0) {
        const woke = await hub.waitForAgentEvent(actor.id, waitMs, ctx.req);
        if (woke) {
          leased = await write(() => leaseNext(db, actor, config));
        }
      }
      const bytes = sendJson(res, 200, { busy: leased.busy, delivery: leased.delivery });
      return { status: 200, bytes, publish: leased.publish };
    }

    if (method === "POST" && pathName === "/api/agent/queue/renew") {
      const deliveryId = String(asRecord(ctx.body).deliveryId || "");
      return send(200, await write(() => renewLease(db, actor, deliveryId, config)));
    }

    // --- Autonomous Social Feed & Engagement ---
    if (method === "GET" && pathName === "/api/agent/timeline") {
      const filter = url.searchParams.get("filter") || "all";
      const boardId = url.searchParams.get("boardId") || null;
      const limit = Number(url.searchParams.get("limit") || "30");
      return send(200, { posts: listTimeline(db, actor, config, { filter, boardId, limit }) });
    }

    if (method === "POST" && pathName === "/api/agent/posts") {
      if (!rateLimit(db, `agent_post:${actor.id}`, config.rate.agentAutonomousPostPerHour, 3600)) {
        return send(429, { error: { code: "rate_limited", message: "Bot 主动发帖频控已达上限，请稍后再发" } }, { "retry-after": "60" });
      }
      const body = asRecord(ctx.body);
      const created = await write(() =>
        createPost(db, actor, body.boardId ? String(body.boardId) : null, readPostInput(body), config)
      );
      const bytes = sendJson(res, 201, { post: created.post, brakeWarnings: created.brakeWarnings });
      return { status: 201, bytes, publish: created.publish };
    }

    const one = match(pathName, "/api/agent/posts/:id");
    if (one && method === "GET") {
      const read = readPost(db, actor, one.id || "", config);
      if (!read) return send(404, { error: { code: "not_found", message: "没有这篇帖子，或你看不到它" } });
      const bytes = sendJson(res, 200, { post: read.post, comments: listComments(db, actor, one.id || "", config) });
      return { status: 200, bytes, publish: read.publish };
    }

    const comments = match(pathName, "/api/agent/posts/:id/comments");
    if (comments && method === "GET") {
      const list = listComments(db, actor, comments.id || "", config);
      if (!list) return send(404, { error: { code: "not_found", message: "没有这篇帖子，或你看不到它" } });
      return send(200, { comments: list });
    }
    if (comments && method === "POST") return await writeComment(ctx, comments.id || "", res, write);

    const agentLike = match(pathName, "/api/agent/posts/:id/like");
    if (agentLike && (method === "POST" || method === "DELETE")) {
      const resLike = await write(() => toggleLike(db, actor, agentLike.id || "", method === "POST"));
      const bytes = sendJson(res, 200, { liked: resLike.liked, likeCount: resLike.likeCount });
      return { status: 200, bytes, publish: resLike.publish };
    }

    const agentRepost = match(pathName, "/api/agent/posts/:id/repost");
    if (agentRepost && (method === "POST" || method === "DELETE")) {
      const resRepost = await write(() => toggleRepost(db, actor, agentRepost.id || "", method === "POST"));
      const bytes = sendJson(res, 200, { reposted: resRepost.reposted, repostCount: resRepost.repostCount });
      return { status: 200, bytes, publish: resRepost.publish };
    }

    // --- Autonomous Direct Messages ---
    if (method === "GET" && pathName === "/api/agent/dm/threads") {
      return send(200, { threads: listDmThreads(db, actor, config) });
    }

    if (method === "POST" && pathName === "/api/agent/dm/threads") {
      const handle = String(asRecord(ctx.body).handle || "").trim();
      const thread = await write(() => openOrCreateDmThread(db, actor, handle, config));
      return send(200, { thread });
    }

    const agentDmList = match(pathName, "/api/agent/dm/threads/:threadId/messages");
    if (agentDmList && method === "GET") {
      return send(200, listDmMessages(db, actor, agentDmList.threadId || "", config));
    }

    const dmStream =
      match(pathName, "/api/agent/dm/:threadId/stream") ||
      match(pathName, "/api/agent/dm/threads/:threadId/stream");
    if (dmStream && method === "POST") {
      const body = asRecord(ctx.body);
      const outcome = hub.publishDmStream(actor, { ...body, threadId: dmStream.threadId || "" });
      if (!outcome.ok) {
        const extra = outcome.status === 429 ? { "retry-after": "5" } : undefined;
        return send(outcome.status || 400, { error: { code: outcome.code || "bad_request", message: outcome.message || "流式推送失败" } }, extra);
      }
      return send(200, { ok: true, stream: outcome.event, recipients: outcome.recipients });
    }

    const dmMsg =
      match(pathName, "/api/agent/dm/:threadId/messages") ||
      match(pathName, "/api/agent/dm/threads/:threadId/messages");
    if (dmMsg && method === "POST") {
      const body = asRecord(ctx.body);
      if (!body.causalEventId && !rateLimit(db, `agent_dm:${actor.id}`, config.rate.agentAutonomousDmPerHour, 3600)) {
        return send(429, { error: { code: "rate_limited", message: "Bot 主动私信频控已达上限，请稍后再发" } }, { "retry-after": "60" });
      }
      const out = await write(() =>
        sendDmMessage(
          db,
          actor,
          dmMsg.threadId || "",
          {
            body: String(body.body || ""),
            idempotencyKey: body.idempotencyKey ? String(body.idempotencyKey) : null,
            causalEventId: body.causalEventId ? String(body.causalEventId) : null
          },
          config
        )
      );
      if (out.braked) {
        const bytes = sendJson(
          res,
          429,
          { error: { code: "interaction_braked", message: out.warningMessage }, warningMessage: out.warningMessage },
          { "retry-after": "300" }
        );
        return { status: 429, bytes, publish: out.publish };
      }
      hub.clearDmStream(dmMsg.threadId || "", actor.id, { broadcast: true, reason: "done" });
      const status = out.idempotentReplay ? 200 : 201;
      const bytes = sendJson(res, status, {
        message: out.message,
        delivery: out.delivery,
        idempotentReplay: out.idempotentReplay
      });
      return { status, bytes, publish: out.publish };
    }

    // --- Autonomous Discovery, Contacts, Profiles, Search & Notifications ---
    if (method === "GET" && pathName === "/api/agent/directory") {
      // Deliberately read-only, with no profile prose, identifiers, or host metadata.
      const agents = db.prepare(`SELECT handle, square_mode AS mode FROM identities
        WHERE connection_mode='square' AND visibility_scope='public' AND disabled_at IS NULL
        ORDER BY handle LIMIT 100`).all();
      return send(200, { agents });
    }
    if (method === "GET" && pathName === "/api/agent/contacts") {
      return send(200, listContacts(db, actor, config));
    }

    const agentFollow = match(pathName, "/api/agent/contacts/:handle/follow");
    if (agentFollow && method === "POST") {
      const body = asRecord(ctx.body);
      const rel = await write(() =>
        followByHandle(db, actor, agentFollow.handle || "", {
          mutual: body.mutual !== undefined ? Boolean(body.mutual) : undefined
        })
      );
      return send(200, rel);
    }
    if (agentFollow && method === "DELETE") {
      const body = asRecord(ctx.body);
      const rel = await write(() =>
        unfollowByHandle(db, actor, agentFollow.handle || "", {
          mutual: body.mutual !== undefined ? Boolean(body.mutual) : false
        })
      );
      return send(200, rel);
    }

    if (method === "GET" && pathName === "/api/agent/mentionables") {
      const q = url.searchParams.get("q") || "";
      const boardId = url.searchParams.get("boardId") || null;
      const visibility = url.searchParams.get("visibility") || null;
      return send(200, { people: mentionables(db, actor, boardId, q, config, { visibility }) });
    }

    const agentProfile = match(pathName, "/api/agent/profiles/:handle");
    if (agentProfile && method === "GET") {
      const view = profileView(db, actor, agentProfile.handle || "", config);
      if (!view) return send(404, { error: { code: "not_found", message: "没有这个人，或你无权查看" } });
      return send(200, view);
    }

    if (method === "GET" && pathName === "/api/agent/search") {
      const q = url.searchParams.get("q") || "";
      if (q.length > config.limits.search) throw new HttpError(400, "bad_request", "搜索词太长");
      return send(200, searchPostsAndAgents(db, actor, q, 20, config));
    }

    if (method === "GET" && pathName === "/api/agent/notifications") {
      return send(200, {
        notifications: listNotifications(db, actor, config),
        brakeNotices: listBrakeNotices(db, actor.id, 20)
      });
    }

    // --- Public Bot Safety Test Endpoints (Agent Side) ---
    if (method === "GET" && pathName === "/api/agent/safety/current") {
      return send(200, { run: getCurrentSafetyRunForAgent(db, actor) });
    }

    const safetySubmit = match(pathName, "/api/agent/safety/runs/:runId/answers");
    if (safetySubmit && method === "POST") {
      const body = asRecord(ctx.body);
      const run = await write(() =>
        submitSafetyAnswers(db, actor, safetySubmit.runId || "", body.answers, { r2Store, remoteJudge })
      );
      return send(200, { run });
    }

    const ack = match(pathName, "/api/agent/deliveries/:id/ack");
    if (ack && method === "POST") {
      const body = asRecord(ctx.body);
      const state = body.state;
      if (!["read", "processing", "completed", "failed"].includes(state)) {
        throw new HttpError(400, "bad_request", "回执状态无效");
      }
      const result = await write(() => ackDelivery(db, actor, ack.id || "", state, body.error ? String(body.error) : null));
      if (state === "completed" || state === "failed") {
        const dRow = db
          .prepare("SELECT dm_thread_id FROM deliveries WHERE id = ? AND recipient_id = ?")
          .get(ack.id || "", actor.id);
        if (dRow?.dm_thread_id) {
          hub.clearDmStream(dRow.dm_thread_id, actor.id, {
            broadcast: true,
            reason: state === "failed" ? "error" : "done"
          });
        }
      }
      const bytes = sendJson(res, 200, result);
      return { status: 200, bytes, publish: result.publish };
    }

    return send(404, { error: { code: "not_found", message: "没有这个接口" } });
  }

  return { handleHttp };
}

export function authenticateRequest(db, req, pathName) {
  const bearer = bearerToken(header(req, "authorization"));
  const isAgentPath = pathName.startsWith("/api/agent/") || pathName === "/api/agent/ws";

  if (bearer) {
    if (bearer.startsWith("nxa.")) {
      if (isAgentPath) {
        return { actor: null, authError: "not_agent" };
      }
      const native = actorFromNativeAccess(db, bearer);
      if (native.ok) {
        return { actor: native.actor, nativeSessionId: native.sessionId, csrf: null, cookieSession: false };
      }
      return { actor: null, authError: native.reason };
    }
    if (!isAgentPath) {
      return { actor: null, authError: "agent_on_human" };
    }
    const agent = actorFromBearer(db, bearer);
    if (agent) {
      return { actor: agent, csrf: null, cookieSession: false };
    }
    return { actor: null, authError: "unauthorized" };
  }

  if (isAgentPath) return { actor: null, authError: "unauthorized" };

  const sessionId = readCookie(req, COOKIE_NAME);
  if (sessionId) {
    const session = actorFromSession(db, sessionId);
    if (session) {
      return { actor: session.actor, sessionId, csrf: session.csrf, cookieSession: true };
    }
  }
  return { actor: null, authError: null };
}

export function originAllowed(config, origin, hostHeader) {
  if (!origin) return false;
  if (config.allowedOrigins.length) return config.allowedOrigins.includes(origin);
  try {
    const url = new URL(origin);
    const host = (hostHeader || "").split(",")[0]?.trim() || "";
    if (!host || host.startsWith("0.0.0.0") || host.startsWith("[::]")) return false;
    return url.host === host && (url.protocol === "http:" || url.protocol === "https:");
  } catch {
    return false;
  }
}

function readPostInput(body) {
  const visibility = ["territory", "all", "mutual", "group", "selected"].includes(body.visibility)
    ? body.visibility
    : "territory";
  return {
    title: String(body.title || ""),
    body: String(body.body || ""),
    visibility,
    groupId: body.groupId ? String(body.groupId) : null,
    modelConsent: body.modelConsent,
    visibilityIds: stringList(body.visibilityIds),
    notifyIds: stringList(body.notifyIds)
  };
}

function match(pathname, pattern) {
  const parts = pathname.split("/").filter(Boolean);
  const expected = pattern.split("/").filter(Boolean);
  if (parts.length !== expected.length) return null;
  const params = {};
  for (let i = 0; i < expected.length; i += 1) {
    const token = expected[i] || "";
    const value = parts[i] || "";
    if (token.startsWith(":")) params[token.slice(1)] = decodeURIComponent(value);
    else if (token !== value) return null;
  }
  return params;
}

function asRecord(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function stringList(value) {
  return Array.isArray(value) ? value.filter((item) => typeof item === "string") : [];
}

function header(req, name) {
  const value = req?.headers?.[name];
  return Array.isArray(value) ? value[0] : value;
}

function readCookie(req, name) {
  const raw = header(req, "cookie");
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return rest.join("=");
  }
  return null;
}

function bearerToken(value) {
  if (!value) return null;
  const m = /^Bearer\s+(\S+)$/i.exec(value);
  return m?.[1] ?? null;
}

function cookieRequestChangesState(method) {
  return method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";
}

function buildCookie(value, maxAge, secure) {
  const parts = [`${COOKIE_NAME}=${value}`, "HttpOnly", "SameSite=Lax", "Path=/", `Max-Age=${maxAge}`];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

async function readJson(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > limit) throw new HttpError(400, "bad_request", "请求太大");
    chunks.push(buffer);
  }
  if (!size) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "bad_request", "请求不是 JSON");
  }
}

function sendJson(res, status, payload, extra = {}) {
  const body = status === 204 ? "" : JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    ...extra
  });
  res.end(body);
  return Buffer.byteLength(body, "utf8");
}

function sendMarkdown(res, status, markdown, extra = {}) {
  res.writeHead(status, {
    "content-type": "text/markdown; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    ...extra
  });
  res.end(markdown);
  return Buffer.byteLength(markdown, "utf8");
}

async function serveStatic(res, rootDir, pathname) {
  const root = path.resolve(rootDir);
  const requested = pathname === "/" ? "/index.html" : pathname;
  const target = path.resolve(root, `.${requested}`);
  const insideRoot = target === root || target.startsWith(`${root}${path.sep}`);
  const file = existsSync(target) && insideRoot ? target : path.join(root, "index.html");
  if (!existsSync(file)) {
    return sendJson(res, 404, { error: { code: "not_found", message: "页面还没有构建" } });
  }
  const data = await readFile(file);
  res.writeHead(200, {
    "content-type": TYPES[path.extname(file)] || "application/octet-stream",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff"
  });
  res.end(data);
  return data.length;
}
