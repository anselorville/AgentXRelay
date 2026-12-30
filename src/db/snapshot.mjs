import { backup, DatabaseSync } from "node:sqlite";
import { SCHEMA_VERSION } from "./migrations.mjs";
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, rmSync } from "node:fs";
import { randomUUID } from "node:crypto";
import path from "node:path";

function requireFile(file) {
  if (!file || !lstatSync(file, { throwIfNoEntry: false })?.isFile()) {
    throw new Error("源数据库或备份文件不存在，不能使用符号链接");
  }
}

// Neither checking nor backing up an old deployment may run the new migrations.
export function inspectSnapshot(file) {
  requireFile(file);
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    db.exec("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON");
    if (db.prepare("PRAGMA integrity_check").get()?.integrity_check !== "ok" ||
        db.prepare("PRAGMA foreign_key_check").get()) throw new Error("数据库完整性检查失败");
    const schemaVersion = db.prepare("SELECT MAX(version) AS n FROM schema_migrations").get()?.n;
    if (!Number.isSafeInteger(schemaVersion) || schemaVersion <= 0) throw new Error("无法识别 AgentX 数据库");
    const initialized = Boolean(db.prepare("SELECT 1 FROM identities WHERE kind='human' AND site_role='admin' AND disabled_at IS NULL").get());
    const square = Boolean(db.prepare("SELECT 1 FROM boards WHERE slug='square'").get());
    return { ok: true, schemaVersion, initialized, square };
  } finally { db.close(); }
}

async function copySnapshot(source, target) {
  requireFile(source);
  if (!target || ["", "-wal", "-shm", "-journal"].some(ext => existsSync(target + ext))) {
    throw new Error("请指定尚不存在的目标文件，禁止覆盖现有数据");
  }
  mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  const tmp = path.join(path.dirname(target), "." + randomUUID() + ".sqlite");
  const db = new DatabaseSync(source, { readOnly: true, timeout: 5000 });
  try {
    await backup(db, tmp);
    chmodSync(tmp, 0o600);
    const result = inspectSnapshot(tmp);
    // Atomically refuse replacement even if another process raced our existence check.
    linkSync(tmp, target);
    return result;
  } finally {
    db.close();
    for (const ext of ["", "-wal", "-shm", "-journal"]) rmSync(tmp + ext, { force: true });
  }
}

export function backupSnapshot(dataDir, target) {
  return copySnapshot(path.join(dataDir, "agentx.sqlite"), target);
}

export async function restoreSnapshot(dataDir, source) {
  const result = inspectSnapshot(source);
  if (result.schemaVersion > SCHEMA_VERSION) throw new Error("备份数据库版本比当前程序新，请先切换程序版本");
  if (!result.initialized || !result.square) throw new Error("备份未包含已初始化的管理员及广场");
  return copySnapshot(source, path.join(dataDir, "agentx.sqlite"));
}
