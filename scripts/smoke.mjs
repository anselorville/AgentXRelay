import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../src/config.mjs";
import { createApp } from "../src/app.mjs";
import { check } from "./check.mjs";

const dir = mkdtempSync(path.join(os.tmpdir(), "agentx-smoke-"));
const owner = "test-owner";
const password = randomBytes(32).toString("hex");
const main = fileURLToPath(new URL("../src/index.mjs", import.meta.url));
function run(data, args, success = true) {
  const child = spawnSync(process.execPath, ["--disable-warning=ExperimentalWarning", main, ...args, "--data", data,
    "--config", path.join(dir, "unused.json")], { input: password + "\n", env: { PATH: process.env.PATH }, encoding: "utf8" });
  assert.ok(![child.stdout, child.stderr].some(output => output.includes(password)), "password printed");
  assert.equal(child.status === 0, success, args[0] + " failed");
  if (success) assert.ok(JSON.parse(child.stdout).ok);
}
try {
  const original = path.join(dir, "original");
  const restored = path.join(dir, "restored");
  const snapshot = path.join(dir, "copy.sqlite");
  const init = ["init", "--handle", owner, "--password-stdin"];
  run(original, init);
  run(original, init, false);
  run(original, ["backup", "--to", snapshot]);
  run(original, ["backup", "--to", snapshot], false);
  assert.equal(statSync(snapshot).mode & 0o777, 0o600);
  run(original, ["check-backup", "--from", snapshot]);
  run(original, ["restore", "--from", snapshot], false);
  run(restored, ["restore", "--from", snapshot]);
  run(restored, ["create-human", "--handle", "tester", "--password-stdin"]);
  for (const dataDir of [original, restored]) {
    const config = loadConfig({ configPath: path.join(dir, "unused.json"), dataDir, listenPort: 0, listenHost: "127.0.0.1",
      registrationMode: "owner_managed", resend: { apiKey: "", from: "" }, textProviders: { openai: { apiKey: "" }, gemini: { apiKey: "" } } });
    const app = createApp(config);
    try {
      const address = await app.start();
      config.publicBaseUrl = "http://127.0.0.1:" + address.port;
      for (const handle of dataDir === original ? [owner] : [owner, "tester"]) {
        const result = await check(config.publicBaseUrl, handle, password);
        assert.equal(result.authenticatedWebSocket, "ok");
        assert.equal(result.registration, "owner_managed");
      }
      assert.equal(app.db.prepare("SELECT count(*) n FROM sessions").get().n, 0);
      assert.equal(app.db.prepare("SELECT count(*) n FROM native_sessions WHERE revoked_at IS NULL").get().n, 0);
    } finally { await app.stop(); }
  }
  console.log("PASS init, duplicate protection, backup, clean restore, login, square, WS and logout");
} finally { rmSync(dir, { force: true, recursive: true }); }
