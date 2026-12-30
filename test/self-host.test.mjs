import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadConfig, relayOrigin } from "../src/config.mjs";
import { openDatabase } from "../src/db/database.mjs";
import { backupSnapshot, inspectSnapshot, restoreSnapshot } from "../src/db/snapshot.mjs";
import { createHuman } from "../src/modules/auth/service.mjs";
import { bootstrapPhase1 } from "../src/modules/identity/service.mjs";
import { createHumanInvite, requestRegistrationOtp, completeRegistration } from "../src/modules/registration/service.mjs";
import { createAgentInvite } from "../src/modules/pairing/service.mjs";

const url = "https://own.example.org:8443";
const mail = { apiKey: "test-only", from: "noreply@example.org" };
const config = (custom = {}) => loadConfig({ publicBaseUrl: url, configPath: "/unused/config.json",
  resend: mail, portalUrl: url, ...custom });

function fixture(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "agentx-selfhost-"));
  const db = openDatabase(dir);
  t.after(() => { db.close(); rmSync(dir, { recursive: true, force: true }); });
  const { actor } = createHuman(db, { handle: "owner", displayName: "Owner", password: "a-test-only-password" });
  bootstrapPhase1(db);
  return { db, actor, dir };
}

test("canonical origins reject URL credentials, query strings and insecure non-loopback endpoints", () => {
  assert.equal(relayOrigin(" HTTPS://RELAY.EXAMPLE.ORG:443/ "), "https://relay.example.org");
  assert.equal(relayOrigin(url), url);
  for (const bad of ["", "https://example.org/one", "https://example.org/#x", "https://example.org?",
    "http://public.example.org", "https://user:pw@example.org", "https://@example.org", "https://example.org:",
    "https://example.org./", "https://example.org:0", "https://%65xample.org", "https://example.org\\path"]) {
    assert.throws(() => relayOrigin(bad));
  }
  assert.throws(() => config({ portalUrl: "https://user@other.example.org" }));
});

test("mail is opt-in, incomplete mail setups never allow registration or send OTP", async t => {
  const { db, actor } = fixture(t);
  for (const options of [{}, { registrationMode: "owner_managed" },
    { registrationMode: "invite_email_otp", resend: { apiKey: "", from: "" } },
    { registrationMode: "invite_email_otp", publicBaseUrl: "http://127.0.0.1:8080" }]) {
    const c = config(options);
    assert.equal(c.registrationMode, "owner_managed");
    assert.throws(() => createHumanInvite(db, actor, {}, c), { code: "owner_managed" });
    await assert.rejects(async () => requestRegistrationOtp(db, {}, c, { send: () => assert.fail() }), { code: "owner_managed" });
    await assert.rejects(async () => completeRegistration(db, {}, c), { code: "owner_managed" });
  }
  assert.equal(db.prepare("SELECT count(*) n FROM human_invites").get().n, 0);
});

test("invitations, portal, and agent guide use only the owner's configured origin", t => {
  const { db, actor } = fixture(t);
  const c = config({ registrationMode: "invite_email_otp" });
  const human = createHumanInvite(db, actor, {}, c);
  assert.equal(human.portalUrl, url);
  assert.ok(human.shareText.includes(url));
  for (const [runtime, mode] of [["grokbot", "direct"], ["runa","bridge"], ["harmonix","bridge"], ["muse","bridge"], ["hermes","direct"], ["custom","direct"]]) {
    const invite = createAgentInvite(db, actor, { runtime, handle: runtime + "-test" }, "https://else.example.org", c);
    assert.equal(invite.relayUrl, url);
    assert.equal(invite.invite.connectionMode, mode);
    assert.equal(invite.guideUrl, url + "/api/agent/connect-guide");
    assert.equal(invite.pairUrl, url + "/api/agent/pair");
    assert.ok(!invite.copyablePrompt.includes("else.example.org"));
  }
});

test("snapshot checks reject links, bad input, active journals and future schema restores", async t => {
  const { db, dir } = fixture(t);
  const copy = path.join(dir, "copy.sqlite");
  const dest = path.join(dir, "recovery");
  const link = path.join(dir, "link");
  const invalid = path.join(dir, "invalid");
  writeFileSync(invalid, "not a database");
  symlinkSync(invalid, link);
  assert.throws(() => inspectSnapshot(link));
  assert.throws(() => inspectSnapshot(invalid));
  writeFileSync(copy + "-wal", "active");
  await assert.rejects(backupSnapshot(dir, copy));
  rmSync(copy + "-wal");
  db.prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (9999,?)").run(new Date().toISOString());
  await backupSnapshot(dir, copy);
  assert.equal(inspectSnapshot(copy).schemaVersion, 9999);
  await assert.rejects(restoreSnapshot(dest, copy), /版本/);
});
