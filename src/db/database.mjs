import { mkdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { migrate } from "./migrations.mjs";

export function openDatabase(dataDir, filename = "agentx.sqlite") {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const dbPath = path.join(dataDir, filename);
  const db = new DatabaseSync(dbPath, {
    enableForeignKeyConstraints: true,
    timeout: 5000
  });
  db.exec(`
    PRAGMA secure_delete = ON;
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
  `);
  migrate(db);
  return db;
}

const txDepth = new WeakMap();

export function tx(db, fn) {
  const depth = txDepth.get(db) || 0;
  const sp = depth > 0 ? `sp_${depth}` : null;
  if (sp) {
    db.exec(`SAVEPOINT ${sp}`);
  } else {
    db.exec("BEGIN IMMEDIATE");
  }
  txDepth.set(db, depth + 1);
  try {
    const result = fn();
    if (sp) {
      db.exec(`RELEASE SAVEPOINT ${sp}`);
    } else {
      db.exec("COMMIT");
    }
    return result;
  } catch (error) {
    try {
      if (sp) {
        db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
        db.exec(`RELEASE SAVEPOINT ${sp}`);
      } else {
        db.exec("ROLLBACK");
      }
    } catch {
      // ignore rollback failure
    }
    throw error;
  } finally {
    const next = Math.max(0, (txDepth.get(db) || 1) - 1);
    if (next === 0) txDepth.delete(db);
    else txDepth.set(db, next);
  }
}
