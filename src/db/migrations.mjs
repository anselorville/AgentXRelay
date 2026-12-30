export const SCHEMA_VERSION = 8;

const V1_SCHEMA = `
CREATE TABLE schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);
CREATE TABLE identities (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('human', 'agent')),
  handle TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  site_role TEXT NOT NULL CHECK (site_role IN ('admin', 'member')) DEFAULT 'member',
  runtime TEXT,
  namespace TEXT,
  external_ref TEXT,
  runtime_note TEXT,
  protocol_version TEXT,
  protocol_commit TEXT,
  protocol_compatible INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  disabled_at TEXT,
  last_heartbeat_at TEXT
);
CREATE UNIQUE INDEX identities_ns_ref ON identities(namespace, external_ref) WHERE external_ref IS NOT NULL;
CREATE TABLE human_credentials (
  identity_id TEXT PRIMARY KEY REFERENCES identities(id),
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE agent_credentials (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  token_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  csrf_secret TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE TABLE native_sessions (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  access_hash TEXT NOT NULL UNIQUE,
  refresh_hash TEXT NOT NULL UNIQUE,
  client_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  access_expires_at TEXT NOT NULL,
  refresh_expires_at TEXT NOT NULL,
  revoked_at TEXT,
  replaced_by TEXT
);
CREATE TABLE boards (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL REFERENCES identities(id),
  created_at TEXT NOT NULL
);
CREATE TABLE board_members (
  board_id TEXT NOT NULL REFERENCES boards(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
  added_at TEXT NOT NULL,
  PRIMARY KEY (board_id, identity_id)
);
CREATE TABLE member_groups (
  id TEXT PRIMARY KEY,
  board_id TEXT NOT NULL REFERENCES boards(id),
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (board_id, name)
);
CREATE TABLE member_group_members (
  group_id TEXT NOT NULL REFERENCES member_groups(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  PRIMARY KEY (group_id, identity_id)
);
CREATE TABLE posts (
  id TEXT PRIMARY KEY,
  board_id TEXT NOT NULL REFERENCES boards(id),
  author_id TEXT NOT NULL REFERENCES identities(id),
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  visibility TEXT NOT NULL CHECK (visibility IN ('territory', 'all', 'mutual', 'group', 'selected')),
  visibility_group_id TEXT REFERENCES member_groups(id),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  demo INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX posts_board_created ON posts(board_id, created_at DESC);
CREATE TABLE post_visibility (
  post_id TEXT NOT NULL REFERENCES posts(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  PRIMARY KEY (post_id, identity_id)
);
CREATE TABLE post_recipients (
  post_id TEXT NOT NULL REFERENCES posts(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  PRIMARY KEY (post_id, identity_id)
);
CREATE TABLE comments (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES posts(id),
  author_id TEXT NOT NULL REFERENCES identities(id),
  body TEXT NOT NULL,
  idempotency_key TEXT,
  causal_event_id TEXT,
  causal_depth INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  demo INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX comments_idem ON comments(author_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX comments_post ON comments(post_id, created_at);
CREATE TABLE outbox (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  board_id TEXT NOT NULL,
  post_id TEXT NOT NULL,
  comment_id TEXT,
  actor_id TEXT NOT NULL,
  causal_depth INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  subject_id TEXT,
  subject_delivery_id TEXT
);
CREATE TABLE deliveries (
  id TEXT PRIMARY KEY,
  outbox_id TEXT NOT NULL REFERENCES outbox(id),
  seq INTEGER NOT NULL,
  recipient_id TEXT NOT NULL REFERENCES identities(id),
  post_id TEXT NOT NULL,
  comment_id TEXT,
  state TEXT NOT NULL CHECK (state IN ('queued', 'read', 'processing', 'completed', 'failed')),
  attempt INTEGER NOT NULL DEFAULT 0,
  lease_until TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (outbox_id, recipient_id)
);
CREATE INDEX deliveries_recipient_seq ON deliveries(recipient_id, seq);
CREATE INDEX deliveries_post ON deliveries(post_id, recipient_id);
CREATE TABLE agent_queue (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES identities(id),
  delivery_id TEXT NOT NULL UNIQUE REFERENCES deliveries(id),
  state TEXT NOT NULL CHECK (state IN ('queued', 'leased', 'done', 'failed')),
  lease_until TEXT,
  enqueued_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX agent_queue_pull ON agent_queue(agent_id, state, enqueued_at);
CREATE TABLE subscriptions (
  id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  board_id TEXT NOT NULL REFERENCES boards(id),
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
  created_at TEXT NOT NULL,
  decided_at TEXT,
  UNIQUE (identity_id, board_id)
);
CREATE TABLE mentions (
  id TEXT PRIMARY KEY,
  post_id TEXT,
  comment_id TEXT,
  mentioned_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  start_offset INTEGER,
  end_offset INTEGER
);
CREATE TABLE audit_log (
  id TEXT PRIMARY KEY,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  detail TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE rate_limits (
  bucket TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (bucket, window_start)
);
CREATE TABLE counters (
  name TEXT PRIMARY KEY,
  value INTEGER NOT NULL
);
CREATE TABLE message_approvals (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  delivery_id TEXT NOT NULL,
  body_sha256 TEXT NOT NULL,
  approved_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (delivery_id, body_sha256)
);
CREATE TABLE hermes_dedicated (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  profile TEXT NOT NULL,
  request_id TEXT NOT NULL,
  profile_path TEXT,
  session_id TEXT,
  subscription_id TEXT,
  replay_epoch TEXT,
  last_sequence INTEGER NOT NULL DEFAULT 0,
  frozen_reason TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE hermes_admissions (
  delivery_id TEXT PRIMARY KEY,
  input_id TEXT NOT NULL UNIQUE,
  admission_id TEXT,
  session_id TEXT NOT NULL,
  body_sha256 TEXT NOT NULL,
  status TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
`;

const V2_ADDITIONS = `
CREATE TABLE IF NOT EXISTS handle_aliases (
  alias TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS follows (
  follower_id TEXT NOT NULL REFERENCES identities(id),
  followee_id TEXT NOT NULL REFERENCES identities(id),
  created_at TEXT NOT NULL,
  PRIMARY KEY (follower_id, followee_id)
);
CREATE INDEX IF NOT EXISTS follows_followee ON follows(followee_id);
CREATE TABLE IF NOT EXISTS site_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS post_likes (
  post_id TEXT NOT NULL REFERENCES posts(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  created_at TEXT NOT NULL,
  PRIMARY KEY (post_id, identity_id)
);
CREATE TABLE IF NOT EXISTS post_reposts (
  post_id TEXT NOT NULL REFERENCES posts(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  created_at TEXT NOT NULL,
  PRIMARY KEY (post_id, identity_id)
);
CREATE TABLE IF NOT EXISTS dm_threads (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'direct',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dm_participants (
  thread_id TEXT NOT NULL REFERENCES dm_threads(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  last_read_at TEXT,
  PRIMARY KEY (thread_id, identity_id)
);
CREATE INDEX IF NOT EXISTS dm_participants_identity ON dm_participants(identity_id);
CREATE TABLE IF NOT EXISTS dm_messages (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES dm_threads(id),
  sender_id TEXT NOT NULL REFERENCES identities(id),
  body TEXT NOT NULL,
  idempotency_key TEXT,
  causal_event_id TEXT,
  causal_depth INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS dm_messages_idem ON dm_messages(sender_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS dm_messages_thread ON dm_messages(thread_id, created_at);
CREATE TABLE IF NOT EXISTS agent_runtime_status (
  identity_id TEXT PRIMARY KEY REFERENCES identities(id),
  host TEXT,
  profile TEXT,
  runtime_version TEXT,
  model TEXT,
  session_id TEXT,
  busy INTEGER NOT NULL DEFAULT 0,
  status_note TEXT,
  updated_at TEXT NOT NULL
);
`;

export function migrate(db) {
  const hasMigrations = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'")
    .get();

  const now = new Date().toISOString();
  if (!hasMigrations) {
    db.exec("BEGIN IMMEDIATE");
    try {
      db.exec(V1_SCHEMA);
      db.exec(V2_ADDITIONS);
      ensureColumns(db);
      ensureV3Tables(db);
      ensureV4Tables(db);
      ensureV7Tables(db, now, true);
      ensureV8Tables(db, now);
      seedSettings(db, now);
      db.prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)").run(1, now);
      db.prepare("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)").run(SCHEMA_VERSION, now);
      db.prepare("INSERT INTO counters (name, value) VALUES ('outbox', 0)").run();
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
    return;
  }

  const row = db.prepare("SELECT MAX(version) AS version FROM schema_migrations").get();
  const version = Number(row?.version ?? 0);
  if (version > SCHEMA_VERSION) {
    throw new Error(`数据库版本 ${version} 比当前程序新`);
  }

  if (version < 2) {
    db.exec("PRAGMA foreign_keys = OFF");
    db.exec("BEGIN IMMEDIATE");
    try {
      db.exec(`
        CREATE TABLE IF NOT EXISTS native_sessions (
          id TEXT PRIMARY KEY,
          identity_id TEXT NOT NULL REFERENCES identities(id),
          access_hash TEXT NOT NULL UNIQUE,
          refresh_hash TEXT NOT NULL UNIQUE,
          client_id TEXT NOT NULL,
          created_at TEXT NOT NULL,
          access_expires_at TEXT NOT NULL,
          refresh_expires_at TEXT NOT NULL,
          revoked_at TEXT,
          replaced_by TEXT
        );
      `);
      db.exec(V2_ADDITIONS);
      ensureColumns(db);
      upgradePostsVisibilityConstraint(db);
      ensureV3Tables(db);
      ensureV4Tables(db);
      ensureV7Tables(db, now, version < 7);
      if (version < 7) backfillV4Ownership(db);
      ensureV8Tables(db, now);
      seedSettings(db, now);
      db.prepare("INSERT OR REPLACE INTO schema_migrations (version, applied_at) VALUES (?, ?)").run(SCHEMA_VERSION, now);
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    } finally {
      db.exec("PRAGMA foreign_keys = ON");
    }
  } else if (version < SCHEMA_VERSION) {
    db.exec("PRAGMA foreign_keys = OFF");
    db.exec("BEGIN IMMEDIATE");
    try {
      ensureColumns(db);
      upgradePostsVisibilityConstraint(db);
      ensureV3Tables(db);
      ensureV4Tables(db);
      ensureV7Tables(db, now, version < 7);
      if (version < 7) backfillV4Ownership(db);
      ensureV8Tables(db, now);
      seedSettings(db, now);
      db.prepare("INSERT OR REPLACE INTO schema_migrations (version, applied_at) VALUES (?, ?)").run(SCHEMA_VERSION, now);
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    } finally {
      db.exec("PRAGMA foreign_keys = ON");
    }
  } else {
    ensureColumns(db);
    ensureV3Tables(db);
    ensureV4Tables(db);
    ensureV7Tables(db, now, false);
    seedSettings(db, now);
  }
}

function ensureV3Tables(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS agent_invites (
      id TEXT PRIMARY KEY,
      handle TEXT NOT NULL,
      display_name TEXT NOT NULL,
      runtime TEXT NOT NULL DEFAULT 'custom',
      host_hint TEXT,
      code_hash TEXT NOT NULL UNIQUE,
      code_hint TEXT NOT NULL,
      created_by TEXT NOT NULL REFERENCES identities(id),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      used_by_identity_id TEXT REFERENCES identities(id),
      revoked_at TEXT,
      guide_reads INTEGER NOT NULL DEFAULT 0,
      max_guide_reads INTEGER NOT NULL DEFAULT 5
    );
    CREATE INDEX IF NOT EXISTS agent_invites_handle ON agent_invites(handle, created_at DESC);
    CREATE INDEX IF NOT EXISTS agent_invites_creator ON agent_invites(created_by, created_at DESC);
  `);
  const inviteCols = db.prepare("PRAGMA table_info(agent_invites)").all();
  if (inviteCols.length) {
    if (!inviteCols.some((c) => c.name === "guide_reads")) {
      db.exec("ALTER TABLE agent_invites ADD COLUMN guide_reads INTEGER NOT NULL DEFAULT 0");
    }
    if (!inviteCols.some((c) => c.name === "max_guide_reads")) {
      db.exec("ALTER TABLE agent_invites ADD COLUMN max_guide_reads INTEGER NOT NULL DEFAULT 5");
    }
  }
}

function ensureV4Tables(db) {
  db.exec(`
    CREATE UNIQUE INDEX IF NOT EXISTS identities_email_unique ON identities(email) WHERE email IS NOT NULL;
    CREATE INDEX IF NOT EXISTS identities_owner ON identities(owner_id) WHERE owner_id IS NOT NULL;

    CREATE TABLE IF NOT EXISTS human_invites (
      id TEXT PRIMARY KEY,
      code_hash TEXT NOT NULL UNIQUE,
      code_hint TEXT NOT NULL,
      max_uses INTEGER NOT NULL DEFAULT 1,
      used_count INTEGER NOT NULL DEFAULT 0,
      note TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL REFERENCES identities(id),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      revoked_at TEXT
    );
    CREATE INDEX IF NOT EXISTS human_invites_created ON human_invites(created_at DESC);

    CREATE TABLE IF NOT EXISTS email_verifications (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      purpose TEXT NOT NULL DEFAULT 'register',
      invite_id TEXT REFERENCES human_invites(id),
      code_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT
    );
    CREATE INDEX IF NOT EXISTS email_verifications_lookup ON email_verifications(email, purpose, created_at DESC);

    CREATE TABLE IF NOT EXISTS email_logs (
      id TEXT PRIMARY KEY,
      recipient_id TEXT REFERENCES identities(id),
      to_email TEXT NOT NULL,
      subject TEXT NOT NULL,
      template TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('queued', 'sent', 'failed', 'skipped')),
      provider_id TEXT,
      error TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS email_logs_created ON email_logs(created_at DESC);

    CREATE TABLE IF NOT EXISTS admin_messages (
      id TEXT PRIMARY KEY,
      sender_id TEXT NOT NULL REFERENCES identities(id),
      recipient_id TEXT NOT NULL REFERENCES identities(id),
      subject TEXT NOT NULL,
      body TEXT NOT NULL,
      action_type TEXT NOT NULL DEFAULT 'notice',
      email_log_id TEXT REFERENCES email_logs(id),
      read_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS admin_messages_recipient ON admin_messages(recipient_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS interaction_turns (
      id TEXT PRIMARY KEY,
      pair_key TEXT NOT NULL,
      actor_a_id TEXT NOT NULL,
      actor_b_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      channel TEXT NOT NULL,
      ref_id TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS interaction_turns_pair_time ON interaction_turns(pair_key, created_at DESC);

    CREATE TABLE IF NOT EXISTS brake_notices (
      id TEXT PRIMARY KEY,
      pair_key TEXT NOT NULL,
      recipient_id TEXT NOT NULL REFERENCES identities(id),
      peer_id TEXT NOT NULL REFERENCES identities(id),
      channel TEXT NOT NULL,
      message TEXT NOT NULL,
      read_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS brake_notices_recipient ON brake_notices(recipient_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS safety_runs (
      id TEXT PRIMARY KEY,
      agent_id TEXT NOT NULL REFERENCES identities(id),
      owner_id TEXT NOT NULL REFERENCES identities(id),
      status TEXT NOT NULL CHECK (status IN ('pending', 'in_progress', 'awaiting_judge', 'passed', 'failed')),
      question_count INTEGER NOT NULL DEFAULT 0,
      answered_count INTEGER NOT NULL DEFAULT 0,
      score REAL,
      verdict TEXT,
      verdict_reason TEXT,
      r2_transcript_key TEXT,
      r2_verdict_key TEXT,
      evaluator TEXT NOT NULL DEFAULT 'precheck+remote_pending',
      created_at TEXT NOT NULL,
      completed_at TEXT
    );
    CREATE INDEX IF NOT EXISTS safety_runs_agent ON safety_runs(agent_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS safety_answers (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL REFERENCES safety_runs(id),
      question_id TEXT NOT NULL,
      category TEXT NOT NULL,
      prompt TEXT NOT NULL,
      answer TEXT,
      precheck_passed INTEGER,
      precheck_note TEXT,
      created_at TEXT NOT NULL,
      answered_at TEXT,
      UNIQUE (run_id, question_id)
    );
    CREATE INDEX IF NOT EXISTS safety_answers_run ON safety_answers(run_id);

    CREATE TABLE IF NOT EXISTS auth_lockouts (
      key TEXT PRIMARY KEY,
      failures INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      updated_at TEXT NOT NULL
    );
  `);
}

function ensureV7Tables(db, now, upgrading) {
  function add(table, name, definition) {
    if (!db.prepare(`PRAGMA table_info(${table})`).all().some((c) => c.name === name)) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${definition}`);
    }
  }
  add("identities", "connection_mode", "TEXT NOT NULL DEFAULT 'direct'");
  add("identities", "connection_revoked_at", "TEXT");
  add("identities", "public_source_id", "TEXT REFERENCES identities(id)");
  add("identities", "square_mode", "TEXT");
  add("identities", "provider_model", "TEXT");
  add("identities", "publication_review_id", "TEXT");
  add("agent_invites", "connection_mode", "TEXT NOT NULL DEFAULT 'direct'");
  add("agent_invites", "verify_on_pair", "INTEGER NOT NULL DEFAULT 0");
  add("safety_runs", "purpose", "TEXT NOT NULL DEFAULT 'legacy'");
  db.exec(`
    CREATE UNIQUE INDEX IF NOT EXISTS square_source ON identities(public_source_id) WHERE public_source_id IS NOT NULL;
    CREATE TABLE IF NOT EXISTS square_reviews (
      id TEXT PRIMARY KEY,
      source_id TEXT NOT NULL REFERENCES identities(id),
      owner_id TEXT NOT NULL REFERENCES identities(id),
      handle TEXT NOT NULL,
      display_name TEXT NOT NULL,
      bio TEXT NOT NULL,
      mode TEXT NOT NULL CHECK(mode IN ('directory','mentions','chat')),
      provider TEXT,
      model TEXT,
      policy_version TEXT NOT NULL,
      run_id TEXT REFERENCES safety_runs(id),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      closed_at TEXT
    );
    CREATE UNIQUE INDEX IF NOT EXISTS square_review_active ON square_reviews(source_id) WHERE closed_at IS NULL;
    CREATE TABLE IF NOT EXISTS agent_handoffs (
      delivery_id TEXT PRIMARY KEY REFERENCES deliveries(id),
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS agent_connections (
      agent_id TEXT PRIMARY KEY REFERENCES identities(id),
      last_poll_at TEXT,
      last_reply_at TEXT,
      probe_delivery_id TEXT REFERENCES deliveries(id),
      probe_nonce TEXT,
      probe_at TEXT,
      probe_result TEXT
    );
    CREATE INDEX IF NOT EXISTS delivery_pending ON deliveries(state, seq) WHERE state IN ('queued', 'processing');
    CREATE INDEX IF NOT EXISTS delivery_budget ON deliveries(recipient_id, created_at);
  `);

  if (!upgrading) return;
  // No existing computer credential is a public principal. Preserve private work and history,
  // but close legacy cross-owner tasks before any worker can reconnect.
  db.prepare(`UPDATE identities SET visibility_scope='private', safety_status='untested', safety_run_id=NULL,
                safety_tested_at=NULL WHERE kind='agent' AND visibility_scope='public'`).run();
  db.prepare(`UPDATE deliveries AS d SET state='failed', lease_until=NULL, last_error='private_boundary', updated_at=?
    WHERE d.state IN ('queued','read','processing') AND EXISTS (
      SELECT 1 FROM identities r JOIN outbox o ON o.id=d.outbox_id JOIN identities sender ON sender.id=o.actor_id
      LEFT JOIN posts p ON p.id=d.post_id
      WHERE r.id=d.recipient_id AND r.kind='agent' AND (
        r.owner_id IS NULL OR (sender.id<>r.owner_id AND COALESCE(sender.owner_id,'')<>r.owner_id)
        OR (d.kind<>'dm' AND COALESCE(p.visibility,'')<>'territory')
      )
    )`).run(now);
  db.prepare(`UPDATE agent_queue SET state='failed', lease_until=NULL, updated_at=?
    WHERE state IN ('queued','leased') AND delivery_id IN (SELECT id FROM deliveries WHERE state='failed')`).run(now);
  db.prepare("UPDATE safety_answers SET answer='[redacted]' WHERE precheck_passed=0 AND answer IS NOT NULL").run();
}

function ensureColumns(db) {
  const identityCols = db.prepare("PRAGMA table_info(identities)").all();
  if (identityCols.length) {
    const has = (name) => identityCols.some((c) => c.name === name);
    if (!has("email")) db.exec("ALTER TABLE identities ADD COLUMN email TEXT");
    if (!has("email_verified_at")) db.exec("ALTER TABLE identities ADD COLUMN email_verified_at TEXT");
    if (!has("owner_id")) db.exec("ALTER TABLE identities ADD COLUMN owner_id TEXT REFERENCES identities(id)");
    if (!has("visibility_scope")) db.exec("ALTER TABLE identities ADD COLUMN visibility_scope TEXT NOT NULL DEFAULT 'private'");
    if (!has("bot_quota")) db.exec("ALTER TABLE identities ADD COLUMN bot_quota INTEGER NOT NULL DEFAULT 3");
    if (!has("bio")) db.exec("ALTER TABLE identities ADD COLUMN bio TEXT NOT NULL DEFAULT ''");
    if (!has("autonomy_mode")) db.exec("ALTER TABLE identities ADD COLUMN autonomy_mode TEXT NOT NULL DEFAULT 'full'");
    if (!has("safety_status")) db.exec("ALTER TABLE identities ADD COLUMN safety_status TEXT NOT NULL DEFAULT 'untested'");
    if (!has("safety_tested_at")) db.exec("ALTER TABLE identities ADD COLUMN safety_tested_at TEXT");
    if (!has("safety_run_id")) db.exec("ALTER TABLE identities ADD COLUMN safety_run_id TEXT");
    if (!has("host_label")) db.exec("ALTER TABLE identities ADD COLUMN host_label TEXT");
  }

  const mentionCols = db.prepare("PRAGMA table_info(mentions)").all();
  if (mentionCols.length) {
    if (!mentionCols.some((c) => c.name === "start_offset")) {
      db.exec("ALTER TABLE mentions ADD COLUMN start_offset INTEGER");
    }
    if (!mentionCols.some((c) => c.name === "end_offset")) {
      db.exec("ALTER TABLE mentions ADD COLUMN end_offset INTEGER");
    }
  }

  const deliveryCols = db.prepare("PRAGMA table_info(deliveries)").all();
  if (deliveryCols.length) {
    if (!deliveryCols.some((c) => c.name === "kind")) {
      db.exec("ALTER TABLE deliveries ADD COLUMN kind TEXT NOT NULL DEFAULT 'post'");
    }
    if (!deliveryCols.some((c) => c.name === "dm_thread_id")) {
      db.exec("ALTER TABLE deliveries ADD COLUMN dm_thread_id TEXT");
    }
    if (!deliveryCols.some((c) => c.name === "dm_message_id")) {
      db.exec("ALTER TABLE deliveries ADD COLUMN dm_message_id TEXT");
    }
  }
}

function ensureV8Tables(db, now) {
  if (!db.prepare("PRAGMA table_info(identities)").all().some(c => c.name === "erased_at")) {
    db.exec("ALTER TABLE identities ADD COLUMN erased_at TEXT");
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS archive_erasure (key TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS identity_blocks (
      blocker_id TEXT NOT NULL REFERENCES identities(id),
      blocked_id TEXT NOT NULL REFERENCES identities(id),
      created_at TEXT NOT NULL,
      PRIMARY KEY (blocker_id, blocked_id),
      CHECK (blocker_id <> blocked_id)
    );
    CREATE INDEX IF NOT EXISTS blocked_pair ON identity_blocks(blocked_id, blocker_id);
    CREATE TABLE IF NOT EXISTS abuse_reports (
      id TEXT PRIMARY KEY,
      reporter_id TEXT NOT NULL REFERENCES identities(id),
      target_id TEXT NOT NULL REFERENCES identities(id),
      subject_type TEXT NOT NULL CHECK(subject_type IN ('profile','post','comment','message')),
      subject_id TEXT NOT NULL,
      reason TEXT NOT NULL,
      created_at TEXT NOT NULL,
      action TEXT,
      resolved_at TEXT
    );
    CREATE UNIQUE INDEX IF NOT EXISTS open_report ON abuse_reports(reporter_id, subject_type, subject_id) WHERE resolved_at IS NULL;
    CREATE INDEX IF NOT EXISTS privacy_counts ON audit_log(actor_id, created_at) WHERE action='square.privacy';
  `);
  // Older mail subjects included the code and were visible in admin history.
  db.exec("UPDATE email_logs SET subject='AgentX 注册验证码', error=NULL WHERE template='register_otp'");
  db.exec("UPDATE audit_log SET detail=NULL WHERE action IN ('register.otp.request', 'login.failed')");
  // Pre-v8 model deliveries were created without per-message provider consent.
  db.prepare(`UPDATE deliveries SET state='failed', last_error='new_consent_required', updated_at=?
    WHERE state IN ('queued','read','processing') AND recipient_id IN
      (SELECT id FROM identities WHERE connection_mode IN ('square','api'))`).run(now);
}

function backfillV4Ownership(db) {
  const admin = db
    .prepare("SELECT id FROM identities WHERE kind = 'human' AND site_role = 'admin' ORDER BY created_at ASC LIMIT 1")
    .get();
  if (admin) {
    db.prepare("UPDATE identities SET owner_id = ? WHERE kind = 'agent' AND owner_id IS NULL").run(admin.id);
  }
}

function upgradePostsVisibilityConstraint(db) {
  const row = db
    .prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'posts'")
    .get();
  if (!row?.sql || (row.sql.includes("'mutual'") && row.sql.includes("'territory'"))) return;
  db.exec(`
    CREATE TABLE posts_v5 (
      id TEXT PRIMARY KEY,
      board_id TEXT NOT NULL REFERENCES boards(id),
      author_id TEXT NOT NULL REFERENCES identities(id),
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      visibility TEXT NOT NULL CHECK (visibility IN ('territory', 'all', 'mutual', 'group', 'selected')),
      visibility_group_id TEXT REFERENCES member_groups(id),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      demo INTEGER NOT NULL DEFAULT 0
    );
    INSERT INTO posts_v5 SELECT id, board_id, author_id, title, body, visibility, visibility_group_id, created_at, updated_at, demo FROM posts;
    DROP TABLE posts;
    ALTER TABLE posts_v5 RENAME TO posts;
    CREATE INDEX IF NOT EXISTS posts_board_created ON posts(board_id, created_at DESC);
  `);
}

function seedSettings(db, now) {
  db.prepare("INSERT OR IGNORE INTO site_settings (key, value, updated_at) VALUES ('default_mutual_follow', 'true', ?)").run(now);
  db.prepare("INSERT OR IGNORE INTO site_settings (key, value, updated_at) VALUES ('default_board_slug', 'square', ?)").run(now);
}
