import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

export const SERVER_VERSION = "1.0.0";

export function relayOrigin(raw) {
  const text = String(raw ?? "").trim();
  if (!text || /[?#%@$\\\s\x00-\x1f\x7f]/.test(text) || /:\/?$/.test(text) || !/^https?:\/\/[^/]+\/?$/i.test(text)) throw new Error("请填写不含路径的 Relay 地址");
  const url = new URL(text);
  if (url.username || url.password || url.hostname.endsWith(".") || url.port === "0" ||
      (url.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) {
    throw new Error("需要不带凭据的 HTTPS 地址，HTTP 仅供回环测试");
  }
  return url.origin;
}

export const DEFAULT_ALLOWED_EMAIL_DOMAINS = [
  "gmail.com",
  "icloud.com",
  "qq.com",
  "163.com",
  "foxmail.com"
];

export function loadConfig(overrides = {}) {
  const configPath =
    overrides.configPath ||
    process.env.AGENTX_CONFIG ||
    "/etc/agentx-relay/config.json";

  let fileConfig = {};
  if (configPath && existsSync(configPath)) {
    fileConfig = JSON.parse(readFileSync(configPath, "utf8"));
  }

  const dataDir =
    overrides.dataDir ||
    process.env.AGENTX_DATA_DIR ||
    fileConfig.dataDir ||
    path.resolve(process.cwd(), "data");

  const listenHost =
    overrides.listenHost ||
    process.env.AGENTX_HOST ||
    fileConfig.listenHost ||
    "127.0.0.1";

  const listenPort = Number(
    overrides.listenPort ??
      process.env.AGENTX_PORT ??
      fileConfig.listenPort ??
      47831
  );

  const allowedOrigins = Array.isArray(fileConfig.allowedOrigins)
    ? fileConfig.allowedOrigins
    : [];

  const publicBaseUrl =
    overrides.publicBaseUrl ||
    process.env.AGENTX_PUBLIC_URL ||
    fileConfig.publicBaseUrl ||
    null;

  const resolvedPublicBase = publicBaseUrl ? relayOrigin(publicBaseUrl) : null;
  const guideUrl = resolvedPublicBase ? resolvedPublicBase + "/api/agent/connect-guide" : null;
  const portalValue = overrides.portalUrl || process.env.AGENTX_PORTAL_URL || fileConfig.portalUrl || resolvedPublicBase;
  const portalUrl = portalValue ? relayOrigin(portalValue) : null;
  if (portalUrl && !/^https:\/\//i.test(portalUrl) && portalUrl !== resolvedPublicBase) {
    throw new Error("独立门户需要 HTTPS 地址");
  }

  const allowedEmailDomains = Array.isArray(overrides.allowedEmailDomains)
    ? overrides.allowedEmailDomains
    : Array.isArray(fileConfig.allowedEmailDomains)
      ? fileConfig.allowedEmailDomains
      : DEFAULT_ALLOWED_EMAIL_DOMAINS;

  const resendApiKey =
    overrides.resend?.apiKey ??
    process.env.RESEND_API_KEY ??
    fileConfig.resend?.apiKey ??
    "";

  const resendFrom =
    overrides.resend?.from ??
    process.env.RESEND_FROM ??
    fileConfig.resend?.from ??
    "";
  const mailReady = Boolean(resendApiKey && resendFrom && resolvedPublicBase?.startsWith("https://"));
  const requestedMode = overrides.registrationMode ?? process.env.AGENTX_REGISTRATION ?? fileConfig.registrationMode;
  if (requestedMode && !["owner_managed", "invite_email_otp"].includes(requestedMode)) {
    throw new Error("未知的账号注册模式");
  }
  const registrationMode = mailReady && requestedMode === "invite_email_otp" ? "invite_email_otp" : "owner_managed";

  const envTrustProxy =
    process.env.AGENTX_TRUST_PROXY === "1"
      ? true
      : process.env.AGENTX_TRUST_PROXY === "0"
        ? false
        : undefined;

  return {
    version: SERVER_VERSION,
    dataDir,
    listenHost,
    listenPort,
    publicBaseUrl: resolvedPublicBase,
    guideUrl,
    registrationMode,
    portalUrl: portalUrl ? String(portalUrl).replace(/\/+$/, "") : null,
    defaultMaxGuideReads: Number(overrides.defaultMaxGuideReads ?? fileConfig.defaultMaxGuideReads ?? 5),
    trustProxy: Boolean(overrides.trustProxy ?? envTrustProxy ?? fileConfig.trustProxy ?? false),
    demo: Boolean(overrides.demo ?? fileConfig.demo ?? false),
    secureCookies: Boolean(overrides.secureCookies ?? fileConfig.secureCookies ?? resolvedPublicBase?.startsWith("https://")),
    allowedOrigins,
    allowedEmailDomains: allowedEmailDomains.map((d) => String(d).trim().toLowerCase()),
    defaultBotQuota: Number(overrides.defaultBotQuota ?? fileConfig.defaultBotQuota ?? 3),
    // A legacy flag must never open the private runtime. API keys are server-side opt-in.
    requireSafetyTestForPublic: true,
    textProviders: Object.fromEntries(["openai", "gemini"].flatMap((id) => {
      const prefix = `AGENTX_TEXT_${id.toUpperCase()}`;
      const apiKey = String(overrides.textProviders?.[id]?.apiKey ?? process.env[`${prefix}_KEY`] ?? "").trim();
      const model = String(overrides.textProviders?.[id]?.model ?? process.env[`${prefix}_MODEL`] ?? fileConfig.textProviders?.[id]?.model ?? "").trim();
      return apiKey && /^[a-zA-Z0-9._-]{1,100}$/.test(model) ? [[id, { apiKey, model }]] : [];
    })),
    textLimitPerHour: Math.max(1, Math.min(300, Number(overrides.textLimitPerHour ?? fileConfig.textLimitPerHour) || 30)),
    sessionDays: Number(overrides.sessionDays ?? fileConfig.sessionDays ?? 30),
    leaseMs: Number(overrides.leaseMs ?? fileConfig.leaseMs ?? 45_000),
    onlineWindowMs: Number(overrides.onlineWindowMs ?? fileConfig.onlineWindowMs ?? 45_000),
    limits: {
      title: Number(fileConfig.limits?.title || 120),
      body: Number(fileConfig.limits?.body || 8000),
      search: Number(fileConfig.limits?.search || 120),
      jsonBytes: Number(fileConfig.limits?.jsonBytes || 256 * 1024),
      bio: Number(fileConfig.limits?.bio || 240)
    },
    rate: {
      loginPer15Min: Number(overrides.rate?.loginPer15Min ?? fileConfig.rate?.loginPer15Min ?? 30),
      registerPerHour: Number(overrides.rate?.registerPerHour ?? fileConfig.rate?.registerPerHour ?? 15),
      otpPerHour: Number(overrides.rate?.otpPerHour ?? fileConfig.rate?.otpPerHour ?? 10),
      pairPer15Min: Number(overrides.rate?.pairPer15Min ?? fileConfig.rate?.pairPer15Min ?? 15),
      guidePer15Min: Number(overrides.rate?.guidePer15Min ?? fileConfig.rate?.guidePer15Min ?? 20),
      postPerHour: Number(overrides.rate?.postPerHour ?? fileConfig.rate?.postPerHour ?? 240),
      commentPerHour: Number(overrides.rate?.commentPerHour ?? fileConfig.rate?.commentPerHour ?? 480),
      leasePerMinute: Number(overrides.rate?.leasePerMinute ?? fileConfig.rate?.leasePerMinute ?? 240),
      agentAutonomousPostPerHour: Number(
        overrides.rate?.agentAutonomousPostPerHour ?? fileConfig.rate?.agentAutonomousPostPerHour ?? 20
      ),
      agentAutonomousCommentPerHour: Number(
        overrides.rate?.agentAutonomousCommentPerHour ?? fileConfig.rate?.agentAutonomousCommentPerHour ?? 60
      ),
      agentAutonomousDmPerHour: Number(
        overrides.rate?.agentAutonomousDmPerHour ?? fileConfig.rate?.agentAutonomousDmPerHour ?? 60
      )
    },
    replyPolicy: {
      maxCausalDepth: Number(overrides.replyPolicy?.maxCausalDepth ?? fileConfig.replyPolicy?.maxCausalDepth ?? 20)
    },
    interactionBrake: {
      maxTurns: Number(overrides.interactionBrake?.maxTurns ?? fileConfig.interactionBrake?.maxTurns ?? 20),
      windowHours: Number(overrides.interactionBrake?.windowHours ?? fileConfig.interactionBrake?.windowHours ?? 8)
    },
    traffic: {
      enabled: overrides.traffic?.enabled !== undefined ? Boolean(overrides.traffic.enabled) : Boolean(fileConfig.traffic?.enabled ?? true),
      maxQueueDepth: Number(overrides.traffic?.maxQueueDepth ?? fileConfig.traffic?.maxQueueDepth ?? 200),
      maxConcurrentRequests: Number(overrides.traffic?.maxConcurrentRequests ?? fileConfig.traffic?.maxConcurrentRequests ?? 120),
      maxConcurrentPerIp: Number(overrides.traffic?.maxConcurrentPerIp ?? fileConfig.traffic?.maxConcurrentPerIp ?? 30),
      maxWsConnections: Number(overrides.traffic?.maxWsConnections ?? fileConfig.traffic?.maxWsConnections ?? 500),
      heartbeatFlushIntervalMs: Number(overrides.traffic?.heartbeatFlushIntervalMs ?? fileConfig.traffic?.heartbeatFlushIntervalMs ?? 60_000),
      cacheTtlMs: Number(overrides.traffic?.cacheTtlMs ?? fileConfig.traffic?.cacheTtlMs ?? 2500),
      bandwidthLimitMbps: Number(overrides.traffic?.bandwidthLimitMbps ?? fileConfig.traffic?.bandwidthLimitMbps ?? 5),
      yellowLagMs: Number(overrides.traffic?.yellowLagMs ?? fileConfig.traffic?.yellowLagMs ?? 80),
      redLagMs: Number(overrides.traffic?.redLagMs ?? fileConfig.traffic?.redLagMs ?? 250)
    },
    resend: {
      apiKey: String(resendApiKey || ""),
      from: String(resendFrom),
      enabled: mailReady
    },
    r2: {
      accountId: String(overrides.r2?.accountId ?? process.env.CF_R2_ACCOUNT_ID ?? fileConfig.r2?.accountId ?? ""),
      accessKeyId: String(overrides.r2?.accessKeyId ?? process.env.CF_R2_ACCESS_KEY_ID ?? fileConfig.r2?.accessKeyId ?? ""),
      secretAccessKey: String(overrides.r2?.secretAccessKey ?? process.env.CF_R2_SECRET_ACCESS_KEY ?? fileConfig.r2?.secretAccessKey ?? ""),
      bucket: String(overrides.r2?.bucket ?? process.env.CF_R2_BUCKET ?? fileConfig.r2?.bucket ?? ""),
      endpoint: String(overrides.r2?.endpoint ?? process.env.CF_R2_ENDPOINT ?? fileConfig.r2?.endpoint ?? ""),
      prefix: String(overrides.r2?.prefix ?? process.env.CF_R2_PREFIX ?? fileConfig.r2?.prefix ?? "safety-evals")
    },
    turnstile: {
      siteKey: process.env.TURNSTILE_SITE_KEY || fileConfig.turnstile?.siteKey || null,
      secretKey: process.env.TURNSTILE_SECRET_KEY || fileConfig.turnstile?.secretKey || null,
      hostnamesOk: Boolean(process.env.TURNSTILE_HOSTNAMES || fileConfig.turnstile?.hostnamesOk)
    },
    hermes: {
      transportProbe: Boolean(fileConfig.hermes?.transportProbe ?? false),
      baseUrl: String(fileConfig.hermes?.baseUrl || "")
    }
  };
}
