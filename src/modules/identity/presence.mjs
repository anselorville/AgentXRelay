import { connectionUnavailable } from "../square/policy.mjs";

const providers = new WeakMap();

export function setHeartbeatOverlayProvider(config, fn) {
  if (typeof fn === "function") providers.set(config, fn);
  else providers.delete(config);
}

export function heartbeatFor(config, id) {
  return providers.get(config)?.(id);
}

// Every presence surface uses the same receipt and reply evidence. A transport heartbeat
// by itself never turns a newly paired or unattended host green.
export const CONNECTION_JOIN = `
  LEFT JOIN agent_runtime_status rs ON rs.identity_id = i.id
  LEFT JOIN agent_connections ac ON ac.agent_id = i.id
  LEFT JOIN deliveries probe ON probe.id = ac.probe_delivery_id`;
export const CONNECTION_FIELDS = `
  ac.last_poll_at, ac.last_reply_at, ac.probe_result, ac.probe_at, probe.state AS probe_state`;
export const IDENTITY_JOIN_FIELDS = `
  i.id, i.kind, i.handle, i.display_name, i.site_role, i.runtime, i.runtime_note, i.namespace, i.external_ref, i.last_heartbeat_at,
  i.owner_id, owner.handle AS owner_handle, i.visibility_scope, i.autonomy_mode, i.safety_status, i.bio, i.host_label,
  i.connection_mode, i.square_mode, i.provider_model, i.disabled_at, i.connection_revoked_at,
  ${CONNECTION_FIELDS}, rs.host, rs.profile, rs.runtime_version, rs.model, rs.busy,
  (SELECT COUNT(*) FROM agent_queue aq WHERE aq.agent_id = i.id AND aq.state IN ('queued', 'leased')) AS queue_depth,
  (SELECT COUNT(*) FROM agent_queue aq WHERE aq.agent_id = i.id AND aq.state = 'leased' AND aq.lease_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS processing_depth
`;

function transportStatus(row, config) {
  const onlineWindowMs = config?.onlineWindowMs ?? 45_000;
  const overlay = heartbeatFor(config, row.id);
  const lastHb = overlay?.lastHeartbeatAt || row.last_heartbeat_at;
  if (!lastHb || !(Date.now() - Date.parse(lastHb) <= onlineWindowMs)) return "offline";
  return (overlay?.busy ?? row.busy) || row.processing_depth > 0 ? "busy" : "online";
}

export function connectionStage(row, config) {
  if (row.connection_revoked_at) return "disconnected";
  if (row.connection_mode === "manual") return "manual";
  if (row.connection_mode === "api") return connectionUnavailable(row, config) ? "unavailable" : "api";
  if (row.probe_result === "pending" && Date.now() - Date.parse(row.probe_at) > 180_000) return "timeout";
  if (!heartbeatFor(config, row.id)?.lastHeartbeatAt && !row.last_heartbeat_at) return "paired";
  const windowMs = config?.onlineWindowMs ?? 45_000;
  if (transportStatus(row, config) === "offline") return "offline";
  if (row.probe_result === "failed" || row.probe_state === "failed") return "failed";
  const listening = Date.now() - Date.parse(row.last_poll_at) <= Math.max(60_000, windowMs * 2);
  if (!listening && !(row.processing_depth > 0)) return "heartbeat";
  if (row.probe_result === "pending") return ["processing", "read"].includes(row.probe_state) ? "verifying" : "listening";
  return row.last_reply_at ? "verified" : "listening";
}

export function computeOnlineStatus(row, config) {
  if (row.disabled_at || row.connection_mode === "manual" || row.square_mode === "directory" || connectionUnavailable(row, config)) return "offline";
  if (row.connection_mode === "square" || row.connection_mode === "api") return "online";
  if (connectionStage(row, config) !== "verified") return "offline";
  return transportStatus(row, config);
}

export function countOnlineAgents(db, config) {
  const candidates = db.prepare(`SELECT i.id, i.runtime, i.connection_mode, i.connection_revoked_at, i.last_heartbeat_at,
      i.square_mode, i.provider_model, rs.busy, ${CONNECTION_FIELDS},
      EXISTS(SELECT 1 FROM agent_queue q WHERE q.agent_id=i.id AND q.state='leased' AND q.lease_until>?) AS processing_depth
    FROM identities i ${CONNECTION_JOIN}
    WHERE i.kind='agent' AND i.disabled_at IS NULL
      AND (i.connection_mode IN ('square','api') OR ac.last_reply_at IS NOT NULL)`).iterate(new Date().toISOString());
  let count = 0;
  for (const row of candidates) {
    if (computeOnlineStatus(row, config) !== "offline") count++;
  }
  return count;
}
