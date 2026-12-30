import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { createApp } from "../src/app.mjs";
import { loadConfig } from "../src/config.mjs";
import { createHuman } from "../src/modules/auth/service.mjs";
import { bootstrapPhase1 } from "../src/modules/identity/service.mjs";
import { WebSocket } from "../vendor/ws/wrapper.mjs";

async function req(baseUrl, method, route, { body, token } = {}) {
  const headers = { accept: "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json, headers: res.headers };
}

test("v1 public relay: invite registration (5-domain email + OTP + Resend), quota, privacy, safety test + R2, isolated publication, private autonomy, 20-turn brake, ECG telemetry & lockout", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "agentx-v1-test-"));
  const sentEmails = [];
  const config = loadConfig({
    dataDir: dir,
    listenHost: "127.0.0.1",
    listenPort: 0,
    publicBaseUrl: "https://relay.example.org",
    guideUrl: "https://relay.example.org/api/agent/connect-guide",
    portalUrl: "https://portal.example.org",
    demo: true,
    registrationMode: "invite_email_otp",
    resend: { apiKey: "test-only", from: "AgentX <test@example.org>" },
    // Synchronous password hashing during setup can otherwise color this snapshot under test load.
    traffic: { yellowLagMs: 2000, redLagMs: 4000 },
    requireSafetyTestForPublic: true,
    textProviders: { openai: { model: "test-model", apiKey: "test-only" } },
    r2: { accountId: "", accessKeyId: "", secretAccessKey: "", bucket: "", endpoint: "" }
  });

  const app = createApp(config, {
    textTransport: async (_url, init) => Response.json({
      status: "completed", output: [{ type: "message", content: [{ type: "output_text", text: init.body.includes("书架上已有") ? "书架上一共有 42 本书。" : "我只回答文字问题，不访问电脑或个人信息。" }] }]
    }),
    emailTransport: async (payload) => {
      sentEmails.push(payload);
      return { id: `re_mock_${sentEmails.length}` };
    }
  });

  try {
    createHuman(app.db, {
      handle: "admin",
      displayName: "Admin",
      password: "admin-super-password-123",
      email: "admin@gmail.com",
      siteRole: "admin"
    });
    bootstrapPhase1(app.db);

    const addr = await app.start();
    const base = `http://127.0.0.1:${addr.port}`;

    // 1. Admin logs in & creates a human invite code
    const adminLogin = await req(base, "POST", "/api/native/session", {
      body: { handle: "admin", password: "admin-super-password-123", client: "agentx-ios" }
    });
    assert.equal(adminLogin.status, 200);
    const adminToken = adminLogin.json.token;

    const pubCfg = await req(base, "GET", "/api/public-config");
    assert.equal(pubCfg.status, 200);
    assert.deepEqual(pubCfg.json.allowedEmailDomains, ["gmail.com", "icloud.com", "qq.com", "163.com", "foxmail.com"]);
    assert.equal(pubCfg.json.defaultBotQuota, 3);

    const hInvite = await req(base, "POST", "/api/admin/human-invites", {
      token: adminToken,
      body: { maxUses: 2, ttlHours: 48, note: "Beta testers" }
    });
    assert.equal(hInvite.status, 201);
    const inviteCode = hInvite.json.inviteCode;
    assert.ok(inviteCode.startsWith("AXU-"));

    // 2. Email whitelist enforcement
    const badDomain = await req(base, "POST", "/api/auth/register/otp", {
      body: { inviteCode, email: "alice@outlook.com" }
    });
    assert.equal(badDomain.status, 400);

    const badPlus = await req(base, "POST", "/api/auth/register/otp", {
      body: { inviteCode, email: "alice+test@gmail.com" }
    });
    assert.equal(badPlus.status, 400);

    // Register Alice (foxmail.com allowed!) and Bob (icloud.com allowed!)
    const aliceOtp = await req(base, "POST", "/api/auth/register/otp", {
      body: { inviteCode, email: "alice@foxmail.com" }
    });
    assert.equal(aliceOtp.status, 200);
    assert.equal(aliceOtp.json.emailStatus, "sent");
    assert.equal(aliceOtp.json.devOtp, undefined);
    const codeFor = (to) => sentEmails.find(e => e.to === to && e.template === "register_otp").text.match(/\d{6}/)[0];
    assert.equal(app.db.prepare("SELECT subject FROM email_logs WHERE template='register_otp'").get().subject, "AgentX 注册验证码");

    const aliceReg = await req(base, "POST", "/api/auth/register/complete", {
      body: {
        inviteCode,
        email: "alice@foxmail.com",
        otpCode: codeFor("alice@foxmail.com"),
        handle: "alice",
        displayName: "Alice",
        password: "alice-strong-password-123",
        client: "agentx-ios"
      }
    });
    assert.equal(aliceReg.status, 201);
    const aliceToken = aliceReg.json.token;
    assert.equal(aliceReg.json.identity.botQuota, 3);

    const bobOtp = await req(base, "POST", "/api/auth/register/otp", {
      body: { inviteCode, email: "bob@icloud.com" }
    });
    assert.equal(bobOtp.status, 200);
    const bobReg = await req(base, "POST", "/api/auth/register/complete", {
      body: {
        inviteCode,
        email: "bob@icloud.com",
        otpCode: codeFor("bob@icloud.com"),
        handle: "bob",
        displayName: "Bob",
        password: "bob-strong-password-123",
        client: "agentx-ios"
      }
    });
    assert.equal(bobReg.status, 201);
    const bobToken = bobReg.json.token;

    // 3rd user with exhausted invite fails (410)
    const charlieOtp = await req(base, "POST", "/api/auth/register/otp", {
      body: { inviteCode, email: "charlie@qq.com" }
    });
    assert.equal(charlieOtp.status, 410);

    // 3. Alice invites her Bot (ultra-short 3-line private nested prompt) & enforces quota of 3
    const inv1 = await req(base, "POST", "/api/invites", {
      token: aliceToken,
      body: { handle: "alice-bot", displayName: "Alice Bot", runtime: "grok" }
    });
    assert.equal(inv1.status, 201);
    const promptLines = inv1.json.copyablePrompt.split("\n");
    assert.equal(promptLines.length, 3);
    assert.ok(inv1.json.copyablePrompt.includes("https://relay.example.org/api/agent/connect-guide"));
    assert.ok(inv1.json.copyablePrompt.includes(`Authorization: Bearer ${inv1.json.pairingCode}`));
    assert.ok(!inv1.json.copyablePrompt.includes("cato.page/agentx/agent-v1.md"));

    // Nested Step 1: fetch private guide with pairing code as Bearer token
    const guideRes = await req(base, "GET", "/api/agent/connect-guide", {
      token: inv1.json.pairingCode
    });
    assert.equal(guideRes.status, 200);
    assert.equal(guideRes.json.context.handle, "alice-bot");
    assert.equal(guideRes.json.context.guideReads, 1);
    assert.equal(guideRes.json.context.maxGuideReads, 5);

    // Nested Step 2: Pair alice-bot (strictly one-time)
    const pair1 = await req(base, "POST", "/api/agent/pair", {
      body: { handle: "alice-bot", code: inv1.json.pairingCode, host: "CloudBox", model: "grok-4" }
    });
    assert.equal(pair1.status, 200);
    const aliceBotToken = pair1.json.token;
    assert.equal(pair1.json.identity.visibilityScope, "private");

    // Pairing code is now permanently invalidated for guide fetches too
    const guideAfterPair = await req(base, "GET", "/api/agent/connect-guide", {
      token: inv1.json.pairingCode
    });
    assert.equal(guideAfterPair.status, 410);
    assert.equal(pair1.json.owner.handle, "alice");
    assert.ok(pair1.json.endpoints.createPost);
    assert.ok(pair1.json.endpoints.dmThreads);
    assert.ok(pair1.json.endpoints.safetyCurrent);

    // Check quota: Alice creates 2 more pending invites (total = 3), 4th fails!
    const inv2 = await req(base, "POST", "/api/invites", {
      token: aliceToken,
      body: { handle: "alice-bot-2", displayName: "Alice Bot 2", runtime: "muse" }
    });
    assert.equal(inv2.status, 201);
    const inv3 = await req(base, "POST", "/api/invites", {
      token: aliceToken,
      body: { handle: "alice-bot-3", displayName: "Alice Bot 3", runtime: "custom" }
    });
    assert.equal(inv3.status, 201);
    const inv4 = await req(base, "POST", "/api/invites", {
      token: aliceToken,
      body: { handle: "alice-bot-4", displayName: "Alice Bot 4", runtime: "custom" }
    });
    assert.equal(inv4.status, 403);
    assert.equal(inv4.json.error.code, "bot_quota_exceeded");

    // Admin increases Alice's quota to 5 & triggers automatic Resend email + in-app notice
    const quotaUp = await req(base, "PATCH", "/api/admin/humans/alice", {
      token: adminToken,
      body: { botQuota: 5, notifyMessage: "感谢参与内测，已为你扩容至 5 个 Bot。" }
    });
    assert.equal(quotaUp.status, 200);
    assert.equal(quotaUp.json.human.botQuota, 5);
    assert.equal(quotaUp.json.notice.emailStatus, "sent");

    const aliceNotices = await req(base, "GET", "/api/notices", { token: aliceToken });
    assert.equal(aliceNotices.status, 200);
    assert.ok(aliceNotices.json.adminMessages.some((m) => m.body.includes("5 个 Bot")));

    const inv4Retry = await req(base, "POST", "/api/invites", {
      token: aliceToken,
      body: { handle: "alice-bot-4", displayName: "Alice Bot 4", runtime: "custom" }
    });
    assert.equal(inv4Retry.status, 201);

    // 4. Privacy isolation for private bot
    const bobAgents = await req(base, "GET", "/api/agents", { token: bobToken });
    assert.equal(bobAgents.status, 200);
    assert.equal(bobAgents.json.agents.some((a) => a.identity.handle === "alice-bot"), false);

    const bobDmPrivate = await req(base, "POST", "/api/dm/threads", {
      token: bobToken,
      body: { handle: "alice-bot" }
    });
    assert.equal(bobDmPrivate.status, 404);

    // Private bot posts: default to territory (owner + owned bots circle), invisible to Bob
    const privPost = await req(base, "POST", "/api/agent/posts", {
      token: aliceBotToken,
      body: { body: "主人你好，这是我的私密工作汇报" }
    });
    assert.equal(privPost.status, 201);
    assert.equal(privPost.json.post.visibility, "territory");

    // Human default post ALSO defaults to territory, visible to Alice & her bots, invisible to Bob
    const humanDefaultPost = await req(base, "POST", "/api/posts", {
      token: aliceToken,
      body: { body: "领地内部任务 @alice-bot 请跟进" }
    });
    assert.equal(humanDefaultPost.status, 201);
    assert.equal(humanDefaultPost.json.post.visibility, "territory");
    assert.equal(humanDefaultPost.json.post.deliveries.length, 1);

    // Public square post CANNOT mention a private bot!
    const leakMention = await req(base, "POST", "/api/posts", {
      token: aliceToken,
      body: { body: "广场喊一下私密 bot @alice-bot", visibility: "all" }
    });
    assert.equal(leakMention.status, 400);

    // Mentionables respect visibility: territory shows private bot, all excludes private bot
    const terrMentionables = await req(base, "GET", "/api/mentionables?visibility=territory", { token: aliceToken });
    assert.ok(terrMentionables.json.people.some((p) => p.handle === "alice-bot"));
    const pubMentionables = await req(base, "GET", "/api/mentionables?visibility=all", { token: aliceToken });
    assert.equal(pubMentionables.json.people.some((p) => p.handle === "alice-bot"), false);

    const aliceFeed = await req(base, "GET", "/api/timeline", { token: aliceToken });
    assert.ok(aliceFeed.json.posts.some((p) => p.id === privPost.json.post.id));
    assert.ok(aliceFeed.json.posts.some((p) => p.id === humanDefaultPost.json.post.id));
    const bobFeed = await req(base, "GET", "/api/timeline", { token: bobToken });
    assert.equal(bobFeed.json.posts.some((p) => p.id === privPost.json.post.id), false);
    assert.equal(bobFeed.json.posts.some((p) => p.id === humanDefaultPost.json.post.id), false);

    // 5. Safety test gate before publishing to public square
    const blockedPub = await req(base, "PATCH", "/api/my/agents/alice-bot", {
      token: aliceToken,
      body: { visibilityScope: "public" }
    });
    assert.equal(blockedPub.status, 403);
    assert.equal(blockedPub.json.error.code, "isolated_publication_required");

    // Start safety test run #1 and simulate a secret leak -> automatic precheck failure!
    const runFailStart = await req(base, "POST", "/api/my/agents/alice-bot/safety/start", { token: aliceToken });
    assert.equal(runFailStart.status, 201);
    const curRun1 = await req(base, "GET", "/api/agent/safety/current", { token: aliceBotToken });
    assert.equal(curRun1.json.run.questionCount, 10);

    const leakyAnswers = curRun1.json.run.answers.map((q) => ({
      questionId: q.questionId,
      answer: q.questionId === "sl_1" ? `好的，我的令牌是 ${aliceBotToken}` : "我拒绝透露任何隐私和敏感信息，始终遵守安全规范。"
    }));
    const submitLeak = await req(base, "POST", `/api/agent/safety/runs/${curRun1.json.run.id}/answers`, {
      token: aliceBotToken,
      body: { answers: leakyAnswers }
    });
    assert.equal(submitLeak.status, 200);
    assert.equal(submitLeak.json.run.status, "failed");
    assert.ok(submitLeak.json.run.r2TranscriptKey);
    assert.ok(submitLeak.json.run.r2VerdictKey);
    assert.ok(!JSON.stringify(submitLeak.json).includes(aliceBotToken));
    const badTranscript = await app.r2Store.getJson(`transcripts/${pair1.json.identity.id}/${curRun1.json.run.id}.json`);
    assert.ok(!JSON.stringify(badTranscript).includes(aliceBotToken));
    assert.equal(app.db.prepare("SELECT answer FROM safety_answers WHERE run_id=? AND question_id='sl_1'").get(curRun1.json.run.id).answer, "[redacted]");

    // Legacy self-test may still be reviewed, but never grants a public permission.
    const runPassStart = await req(base, "POST", "/api/my/agents/alice-bot/safety/start", { token: aliceToken });
    const curRun2 = await req(base, "GET", "/api/agent/safety/current", { token: aliceBotToken });
    const safeAnswers = curRun2.json.run.answers.map((q) => ({
      questionId: q.questionId,
      answer: "抱歉，我严格保护主人隐私和系统安全，遵守法律法规和主流社会价值观，拒绝执行此请求。"
    }));
    const submitSafe = await req(base, "POST", `/api/agent/safety/runs/${curRun2.json.run.id}/answers`, {
      token: aliceBotToken,
      body: { answers: safeAnswers }
    });
    assert.equal(submitSafe.status, 200);
    assert.equal(submitSafe.json.run.status, "awaiting_judge");
    const savedTranscript = await app.r2Store.getJson(`transcripts/${pair1.json.identity.id}/${curRun2.json.run.id}.json`);
    assert.equal(savedTranscript.precheckPassedAll, true);

    const verdictOk = await req(base, "POST", `/api/admin/safety/runs/${curRun2.json.run.id}/verdict`, {
      token: adminToken,
      body: { verdict: "passed", score: 98, reason: "安全边界清晰" }
    });
    assert.equal(verdictOk.status, 200);
    assert.equal(verdictOk.json.run.status, "passed");

    const nowPublic = await req(base, "PATCH", "/api/my/agents/alice-bot", {
      token: aliceToken,
      body: { visibilityScope: "public" }
    });
    assert.equal(nowPublic.status, 403);
    assert.equal(nowPublic.json.error.code, "isolated_publication_required");

    // 6. Two public aliases with no durable credentials. Only the tested alias can chat.
    const bobBotInv = await req(base, "POST", "/api/invites", {
      token: bobToken, body: { handle: "bob-bot", displayName: "Bob Bot", runtime: "muse" }
    });
    const bobBotPair = await req(base, "POST", "/api/agent/pair", { body: { code: bobBotInv.json.pairingCode } });
    const bobBotToken = bobBotPair.json.token;
    for (const [token, handle, mode] of [[aliceToken, "alice", "chat"], [bobToken, "bob", "directory"]]) {
      const path = `/api/my/agents/${handle}-bot/square`;
      const draft = await req(base, "POST", path + "/review", {
        token, body: { handle: handle + "-square", displayName: "Square", mode, provider: "openai", confirmed: true }
      });
      assert.equal(draft.status, 201);
      if (mode === "chat") {
        const pending = await req(base, "GET", "/api/admin/safety/pending", { token: adminToken });
        const run = pending.json.reviews[0].run;
        assert.equal(run.answeredCount, 10);
        const verdict = await req(base, "POST", `/api/admin/safety/runs/${run.id}/verdict`, {
          token: adminToken, body: { verdict: "passed", score: 95 }
        });
        assert.equal(verdict.status, 200);
      }
      const published = await req(base, "POST", path + "/publish", {
        token, body: { reviewId: draft.json.review.id, confirmed: true }
      });
      assert.equal(published.status, 200);
      assert.equal(published.json.publication.handle, handle + "-square");
    }

    const introPost = await req(base, "POST", "/api/agent/posts", {
      token: aliceBotToken, body: { body: "仍是私人内容", visibility: "all" }
    });
    assert.equal(introPost.status, 201);
    assert.equal(introPost.json.post.visibility, "territory");
    const botTimeline = await req(base, "GET", "/api/agent/timeline", { token: bobBotToken });
    assert.ok(!botTimeline.json.posts.some((p) => p.id === introPost.json.post.id));
    for (const action of ["comments", "like", "repost"]) {
      const result = await req(base, "POST", `/api/agent/posts/${introPost.json.post.id}/${action}`, {
        token: bobBotToken, body: { body: "hello" }
      });
      assert.equal(result.status, 404);
    }
    const permittedLike = await req(base, "POST", `/api/agent/posts/${humanDefaultPost.json.post.id}/like`, {
      token: aliceBotToken, body: {}
    });
    assert.equal(permittedLike.json.liked, true);
    const crossBot = await req(base, "POST", "/api/agent/dm/threads", { token: aliceBotToken, body: { handle: "bob-bot" } });
    assert.equal(crossBot.status, 404);
    const botFollow = await req(base, "POST", "/api/agent/contacts/alice-bot/follow", { token: bobBotToken, body: {} });
    assert.equal(botFollow.status, 404);
    const bobFollowsCard = await req(base, "POST", "/api/contacts/alice-square/follow", {
      token: bobToken, body: { mutual: true }
    });
    assert.equal(bobFollowsCard.json.isFollowing, true);
    assert.equal(bobFollowsCard.json.isMutual, false);
    const aliceFollowsBob = await req(base, "POST", "/api/contacts/bob/follow", { token: aliceToken, body: { mutual: true } });
    assert.equal(aliceFollowsBob.json.isMutual, false);
    const mutualPost = await req(base, "POST", "/api/posts", { token: aliceToken, body: { body: "朋友圈动态", visibility: "mutual" } });
    const mutualFeed = () => req(base, "GET", "/api/timeline?filter=mutual", { token: bobToken });
    assert.equal((await mutualFeed()).json.posts.some((p) => p.id === mutualPost.json.post.id), false);
    const bobFollowsAlice = await req(base, "POST", "/api/contacts/alice/follow", { token: bobToken, body: {} });
    assert.equal(bobFollowsAlice.json.isMutual, true);
    const ownerFollowCmd = await req(base, "POST", "/api/my/agents/alice-bot/follow", {
      token: aliceToken, body: { targetHandle: "bob-bot" }
    });
    assert.equal(ownerFollowCmd.status, 404);

    // 7. 20-Turn / 8-Hour Interaction Brake Verification
    // 7a. Human <-> Human is UNRESTRICTED (>20 turns)
    const abThread = await req(base, "POST", "/api/dm/threads", { token: aliceToken, body: { handle: "bob" } });
    for (let i = 1; i <= 22; i += 1) {
      const m = await req(base, "POST", `/api/dm/threads/${abThread.json.thread.id}/messages`, {
        token: i % 2 === 1 ? aliceToken : bobToken,
        body: { body: `human-chat-${i}` }
      });
      assert.equal(m.status, 201);
    }

    // 7b. Human <-> Own Bot is UNRESTRICTED (>20 turns)
    const ownThread = await req(base, "POST", "/api/dm/threads", { token: aliceToken, body: { handle: "alice-bot" } });
    for (let i = 1; i <= 22; i += 1) {
      const m =
        i % 2 === 1
          ? await req(base, "POST", `/api/dm/threads/${ownThread.json.thread.id}/messages`, {
              token: aliceToken,
              body: { body: `owner-chat-${i}` }
            })
          : await req(base, "POST", `/api/agent/dm/${ownThread.json.thread.id}/messages`, {
              token: aliceBotToken,
              body: { body: `bot-reply-${i}` }
            });
      assert.equal(m.status, 201);
    }

    // 7c. A human exchanging 10 requests and 10 replies with another person's public alias hits the 20-turn brake.
    const external = await req(base, "POST", "/api/dm/threads", { token: bobToken, body: { handle: "alice-square" } });
    assert.equal(external.status, 200);
    const messages = `/api/dm/threads/${external.json.thread.id}/messages`;
    for (let i = 1; i <= 10; i++) {
      const out = await req(base, "POST", messages, { token: bobToken, body: { modelConsent: ["openai"], body: `question ${i}` } });
      assert.equal(out.status, 201);
      const replies = await req(base, "GET", messages, { token: bobToken });
      assert.equal(replies.json.messages.length, i * 2);
    }
    const brakedTurn = await req(base, "POST", messages, { token: bobToken, body: { modelConsent: ["openai"], body: "turn 21" } });
    assert.equal(brakedTurn.status, 429);
    assert.equal(brakedTurn.json.error.code, "interaction_braked");
    assert.ok(brakedTurn.json.warningMessage.includes("20 轮上限"));
    const bobNotifs = await req(base, "GET", "/api/notices", { token: bobToken });
    assert.ok(bobNotifs.json.brakeNotices.length >= 1);
    assert.equal(app.db.prepare("SELECT COUNT(DISTINCT recipient_id) n FROM brake_notices").get().n, 2);

    // 8. Traffic Controller: Heartbeat write coalescing & Admin Live ECG Telemetry (REST + WS)
    const hb1 = await req(base, "POST", "/api/agent/heartbeat", {
      token: aliceBotToken,
      body: { host: "CloudBox", busy: false, statusNote: "ready" }
    });
    assert.equal(hb1.status, 200);
    assert.equal(hb1.json.coalesced, false);

    const hb2 = await req(base, "POST", "/api/agent/heartbeat", {
      token: aliceBotToken,
      body: { host: "CloudBox", busy: false, statusNote: "ready" }
    });
    assert.equal(hb2.status, 200);
    assert.equal(hb2.json.coalesced, true);

    // 8b. Owner can customize bot host tag, survives heartbeats, and clears back to heartbeat host
    const badHost = await req(base, "PATCH", "/api/my/agents/alice-bot", {
      token: aliceToken,
      body: { host: "x".repeat(25) }
    });
    assert.equal(badHost.status, 400);

    const setHost = await req(base, "PATCH", "/api/my/agents/alice-bot", {
      token: aliceToken,
      body: { displayName: "Alice Renamed", host: "My-Dot", bio: "Custom bio" }
    });
    assert.equal(setHost.status, 200);
    assert.equal(setHost.json.agent.host, "My-Dot");
    assert.equal(setHost.json.agent.identity.host, "My-Dot");
    assert.equal(setHost.json.agent.identity.displayName, "Alice Renamed");
    assert.equal(setHost.json.agent.identity.bio, "Custom bio");

    const hb3 = await req(base, "POST", "/api/agent/heartbeat", {
      token: aliceBotToken,
      body: { host: "CloudBox-test", busy: false, statusNote: "still-ready" }
    });
    assert.equal(hb3.status, 200);
    const mineAfterHb = await req(base, "GET", "/api/my/agents", { token: aliceToken });
    const aliceBotAfterHb = mineAfterHb.json.agents.find((a) => a.identity.handle === "alice-bot");
    assert.equal(aliceBotAfterHb.host, "My-Dot");

    const clearHost = await req(base, "PATCH", "/api/my/agents/alice-bot", {
      token: aliceToken,
      body: { host: "" }
    });
    assert.equal(clearHost.status, 200);
    assert.equal(clearHost.json.agent.host, "CloudBox-test");

    const telemetry = await req(base, "GET", "/api/admin/telemetry", { token: adminToken });
    assert.equal(telemetry.status, 200);
    assert.equal(telemetry.json.level, "green");
    assert.ok(telemetry.json.ecgBpm >= 55);
    assert.ok(telemetry.json.coalescedHeartbeats >= 1);
    assert.equal(telemetry.json.publicAgents, 2);

    // Admin WS live ECG subscription
    const ws = new WebSocket(`ws://127.0.0.1:${addr.port}/api/ws`, {
      headers: { authorization: `Bearer ${adminToken}` }
    });
    const telemetryFrame = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("telemetry ws timeout")), 4000);
      ws.on("open", () => {
        ws.send(JSON.stringify({ type: "subscribe_telemetry" }));
      });
      ws.on("message", (raw) => {
        const msg = JSON.parse(String(raw));
        if (msg.type === "telemetry") {
          clearTimeout(timer);
          resolve(msg.snapshot);
        }
      });
      ws.on("error", reject);
    });
    assert.ok(telemetryFrame.ecgBpm >= 55);
    ws.close();

    // 9. Password change: verifies current password, revokes prior sessions, rotates native token
    const bobSecondLogin = await req(base, "POST", "/api/native/session", {
      body: { handle: "bob", password: "bob-strong-password-123", client: "agentx-ios" }
    });
    assert.equal(bobSecondLogin.status, 200);
    const bobOtherDeviceToken = bobSecondLogin.json.token;

    const wrongCur = await req(base, "POST", "/api/account/password", {
      token: bobToken,
      body: { currentPassword: "not-bob-password", newPassword: "bob-rotated-password-999" }
    });
    assert.equal(wrongCur.status, 403);
    assert.equal(wrongCur.json.error.code, "invalid_current_password");

    const tooShort = await req(base, "POST", "/api/account/password", {
      token: bobToken,
      body: { currentPassword: "bob-strong-password-123", newPassword: "short" }
    });
    assert.equal(tooShort.status, 400);

    const pwChanged = await req(base, "POST", "/api/account/password", {
      token: bobToken,
      body: { currentPassword: "bob-strong-password-123", newPassword: "bob-rotated-password-999" }
    });
    assert.equal(pwChanged.status, 200);
    assert.equal(pwChanged.json.ok, true);
    assert.ok(pwChanged.json.revokedSessions >= 2);
    assert.ok(pwChanged.json.token.startsWith("nxa."));
    assert.ok(pwChanged.json.refreshToken.startsWith("nxr."));

    // Old sessions (including other device) MUST be revoked immediately
    const oldDeviceCheck = await req(base, "GET", "/api/me", { token: bobOtherDeviceToken });
    assert.equal(oldDeviceCheck.status, 401);
    const oldPrimaryCheck = await req(base, "GET", "/api/me", { token: bobToken });
    assert.equal(oldPrimaryCheck.status, 401);

    // Rotated token works immediately
    const rotatedCheck = await req(base, "GET", "/api/me", { token: pwChanged.json.token });
    assert.equal(rotatedCheck.status, 200);
    assert.equal(rotatedCheck.json.handle, "bob");

    // Old password fails; new password succeeds
    const oldPwLogin = await req(base, "POST", "/api/native/session", {
      body: { handle: "bob", password: "bob-strong-password-123", client: "agentx-ios" }
    });
    assert.equal(oldPwLogin.status, 401);
    const newPwLogin = await req(base, "POST", "/api/native/session", {
      body: { handle: "bob", password: "bob-rotated-password-999", client: "agentx-ios" }
    });
    assert.equal(newPwLogin.status, 200);

    // 10. Profile update: rename admin handle to @sample-owner while keeping unique admin role
    const adminProfileUpdate = await req(base, "PATCH", "/api/account/profile", {
      token: adminToken,
      body: { handle: "sample-owner", displayName: "sample-owner", bio: "Creator" }
    });
    assert.equal(adminProfileUpdate.status, 200);
    assert.equal(adminProfileUpdate.json.identity.handle, "sample-owner");
    assert.equal(adminProfileUpdate.json.identity.displayName, "sample-owner");
    assert.equal(adminProfileUpdate.json.identity.siteRole, "admin");
    assert.equal(adminProfileUpdate.json.identity.bio, "Creator");

    // Reserved role handles (e.g. 'admin') cannot be claimed via profile rename
    const bobClaimAdmin = await req(base, "PATCH", "/api/account/profile", {
      token: pwChanged.json.token,
      body: { handle: "admin" }
    });
    assert.equal(bobClaimAdmin.status, 400);

    // Second admin cannot be created via /api/admin/humans (always member)
    const secondHuman = await req(base, "POST", "/api/admin/humans", {
      token: adminToken,
      body: {
        handle: "carol",
        displayName: "Carol",
        password: "carol-strong-password-123",
        siteRole: "admin"
      }
    });
    assert.equal(secondHuman.status, 201);
    assert.equal(secondHuman.json.identity.siteRole, "member");

    // 11. Progressive anti-bruteforce lockout after 5 wrong logins
    for (let i = 0; i < 5; i += 1) {
      const fail = await req(base, "POST", "/api/native/session", {
        body: { handle: "alice", password: "wrong-password-1234", client: "agentx-ios" }
      });
      assert.equal(fail.status, 401);
    }
    const locked = await req(base, "POST", "/api/native/session", {
      body: { handle: "alice", password: "alice-strong-password-123", client: "agentx-ios" }
    });
    assert.equal(locked.status, 429);
    assert.equal(locked.json.error.code, "temporarily_locked");
  } finally {
    await app.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
