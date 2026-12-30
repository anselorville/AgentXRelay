import { createHash, createHmac } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

function hmac(key, data) {
  return createHmac("sha256", key).update(data).digest();
}

function encodeS3Key(key) {
  return key
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

/**
 * Zero-dependency S3-compatible AWS Signature V4 client for Cloudflare R2.
 * Falls back transparently to local `{dataDir}/r2-local/` storage when R2 credentials are not set.
 */
export function createR2Store(config) {
  const r2 = config?.r2 || {};
  const hasRemote = Boolean(r2.accessKeyId && r2.secretAccessKey && r2.bucket && (r2.endpoint || r2.accountId));
  const endpoint = (r2.endpoint || (r2.accountId ? `https://${r2.accountId}.r2.cloudflarestorage.com` : "")).replace(
    /\/+$/,
    ""
  );
  const prefix = String(r2.prefix || "safety-evals").replace(/^\/+|\/+$/g, "");
  if (prefix && !prefix.split("/").every(part => /^[a-z0-9_-][a-z0-9_.-]*$/i.test(part))) {
    throw new Error("Invalid archive prefix");
  }
  const localRoot = path.join(config.dataDir || ".", "r2-local");

  function fullKey(relKey) {
    const clean = String(relKey || "").replace(/^\/+/, "");
    if (clean && clean.split("/").some(part => !part || part === "." || part === ".." || part.includes("\\"))) {
      throw new Error("Invalid archive key");
    }
    return prefix ? `${prefix}/${clean}` : clean;
  }

  async function signedRequest(method, key, bodyBuffer = null, contentType = "application/json", signal) {
    const url = new URL(`${endpoint}/${r2.bucket}/${encodeS3Key(key)}`);
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
    const dateStamp = amzDate.slice(0, 8);
    const region = "auto";
    const service = "s3";

    const payloadHash = sha256Hex(bodyBuffer ?? Buffer.alloc(0));
    const canonicalHeadersMap = {
      host: url.host,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate
    };
    if (bodyBuffer) {
      canonicalHeadersMap["content-type"] = contentType;
    }

    const sortedHeaderNames = Object.keys(canonicalHeadersMap).sort();
    const canonicalHeaders = sortedHeaderNames.map((k) => `${k}:${canonicalHeadersMap[k]}\n`).join("");
    const signedHeaders = sortedHeaderNames.join(";");

    const canonicalRequest = [
      method,
      url.pathname,
      "",
      canonicalHeaders,
      signedHeaders,
      payloadHash
    ].join("\n");

    const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      credentialScope,
      sha256Hex(canonicalRequest)
    ].join("\n");

    const kDate = hmac(`AWS4${r2.secretAccessKey}`, dateStamp);
    const kRegion = hmac(kDate, region);
    const kService = hmac(kRegion, service);
    const kSigning = hmac(kService, "aws4_request");
    const signature = createHmac("sha256", kSigning).update(stringToSign).digest("hex");

    const authorization = `AWS4-HMAC-SHA256 Credential=${r2.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const headers = {
      ...canonicalHeadersMap,
      authorization
    };
    delete headers.host;

    const resp = await fetch(url.toString(), {
      method,
      headers,
      redirect: "error", signal, body: bodyBuffer ?? undefined
    });
    return resp;
  }

  async function putJson(relKey, payload) {
    const key = fullKey(relKey);
    const buf = Buffer.from(JSON.stringify(payload, null, 2), "utf8");

    if (hasRemote) {
      const resp = await signedRequest("PUT", key, buf, "application/json; charset=utf-8");
      if (!resp.ok) {
        const text = await resp.text().catch(() => "");
        throw new Error(`R2 PUT ${key} failed (${resp.status}): ${text.slice(0, 200)}`);
      }
      return { storage: "cloudflare-r2", key };
    }

    // Graceful local fallback when R2 is not yet provisioned
    const localPath = path.join(localRoot, key);
    mkdirSync(path.dirname(localPath), { recursive: true });
    writeFileSync(localPath, buf, { mode: 0o600 });
    return { storage: "local-fallback", key };
  }

  async function getJson(relKey) {
    const key = fullKey(relKey);
    if (hasRemote) {
      const resp = await signedRequest("GET", key);
      if (resp.status === 404) return null;
      if (!resp.ok) throw new Error(`R2 GET ${key} failed (${resp.status})`);
      return await resp.json();
    }
    const localPath = path.join(localRoot, key);
    if (!existsSync(localPath)) return null;
    return JSON.parse(readFileSync(localPath, "utf8"));
  }

  return {
    isRemoteConfigured: hasRemote,
    bucket: r2.bucket || null,
    putJson,
    async removeStoredKey(key, signal) {
      if (!key.startsWith(fullKey("")) || key.split("/").some(part => !part || part === "." || part === "..") ||
          !/^(?:transcripts|verdicts)\/[a-z0-9-]+\/[a-z0-9-]+\.json$/i.test(key.slice(fullKey("").length))) {
        throw new Error("Invalid archive key");
      }
      if (hasRemote) {
        const deadline = AbortSignal.timeout(8000);
        const resp = await signedRequest("DELETE", key, null, "application/json", signal ? AbortSignal.any([deadline, signal]) : deadline);
        if (!resp.ok && resp.status !== 404) throw new Error("Archive cleanup unavailable");
      }
      rmSync(path.join(localRoot, key), { force: true });
    },
    getJson
  };
}
