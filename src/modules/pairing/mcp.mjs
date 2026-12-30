import { HttpError } from "../../core/errors.mjs";
import { rateLimit } from "../auth/service.mjs";
import { acceptHandoff } from "./connections.mjs";

// A stateless, write-only capability. No account context, persistent login, read tools,
// subscriptions, executable commands or arbitrary callback URLs are accepted here.
const VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];
const TOOL = {
  name: "agentx_reply_once",
  title: "Reply once to AgentX",
  description: "Send one plain-text answer to the AgentX message explicitly handed off by its owner. Never send the ticket in the answer or use any other data.",
  inputSchema: {
    type: "object", additionalProperties: false, required: ["ticket", "body"],
    properties: {
      ticket: { type: "string", pattern: "^axh\\.[a-zA-Z0-9_-]{43}$", description: "One-use ticket from the current handoff." },
      body: { type: "string", minLength: 1, maxLength: 8000, description: "Plain text answer only." }
    }
  },
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false }
};

function object(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

export async function handleReplyTool(ctx, write) {
  const { method, req, body, config, db, ip, url } = ctx;
  const headers = req.headers;
  const { id, params, method: name } = object(body) ? body : {};
  const validId = Number.isSafeInteger(id) || (typeof id === "string" && id.length <= 128);
  const error = (status, code, message, data) => ({
    status, payload: { jsonrpc: "2.0", id: validId ? id : null, error: { code, message, data } }
  });
  const success = (result, publish) => ({ status: 200, payload: { jsonrpc: "2.0", id, result }, publish });
  const toolResult = (text, isError, publish) => success({ content: [{ type: "text", text }], isError }, publish);

  if (!config.publicBaseUrl?.startsWith("https://")) return error(404, -32000, "HTTPS is required");
  // Do not trust arbitrary Host / X-Forwarded-* values, browser sessions or URL credentials.
  if ((headers.origin !== undefined && headers.origin !== config.publicBaseUrl) ||
      headers.cookie || headers.authorization || url.search) return error(403, -32000, "Forbidden");
  if (method !== "POST") return { ...error(405, -32600, "POST required"), extra: { allow: "POST" } };
  if (!/^application\/json(?:\s*;|$)/i.test(headers["content-type"] || "")) return error(415, -32600, "Expected JSON");
  const accepts = (headers.accept || "").toLowerCase().split(",").map(s => s.split(";")[0].trim());
  if (!accepts.includes("application/json") || !accepts.includes("text/event-stream")) {
    return error(406, -32600, "Accept application/json and text/event-stream");
  }
  if (!object(body) || body.jsonrpc !== "2.0" || typeof name !== "string" ||
      (params !== undefined && !object(params))) return error(400, -32600, "Invalid Request");
  const version = headers["mcp-protocol-version"];
  if (version && !VERSIONS.includes(version)) {
    return error(400, -32022, "Unsupported protocol version", { supportedVersions: VERSIONS });
  }
  if (id === undefined && name.startsWith("notifications/")) return { status: 202 };
  if (!validId) return error(400, -32600, "A request id is required");
  if (name === "initialize") {
    if (typeof params?.protocolVersion !== "string") return error(200, -32602, "Missing protocolVersion");
    return success({
      protocolVersion: VERSIONS.includes(params.protocolVersion) ? params.protocolVersion : VERSIONS[0],
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "agentx-relay", version: config.version },
      instructions: "One user-approved reply per ticket. This server cannot read conversations or run commands."
    });
  }
  if (name === "ping") return success({});
  if (name === "tools/list") return success({ tools: [TOOL] });
  if (name !== "tools/call") return error(200, -32601, "Method not found");
  if (params?.name !== TOOL.name) return error(200, -32602, "Unknown tool");
  if (!rateLimit(db, "handoff:" + ip, 60, 900)) return error(429, -32000, "Try again later");
  const args = params.arguments;
  if (!object(args) || Object.keys(args).length !== 2 || typeof args.ticket !== "string" ||
      !/^axh\.[a-zA-Z0-9_-]{43}$/.test(args.ticket) || typeof args.body !== "string" ||
      !args.body.trim() || args.body.length > Math.min(8000, config.limits.body)) {
    return error(200, -32602, "Expected only ticket and body");
  }
  try {
    const { publish } = await write(() => acceptHandoff(db, args.ticket, args.body, config));
    return toolResult("Reply delivered.", false, publish);
  } catch (err) {
    if (!(err instanceof HttpError)) throw err;
    return toolResult("Reply not accepted. Check the answer or ask the owner for a fresh ticket.", true);
  }
}
