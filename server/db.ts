// Small data layer over D1. The server only ever stores what it needs:
// an opaque id, the ciphertext size, the expiry, the burn flag, whether the
// file was already claimed, and a hash of the delete token.

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS files (
     id TEXT PRIMARY KEY,
     size INTEGER NOT NULL,
     expires INTEGER NOT NULL,
     burn INTEGER NOT NULL,
     claimed INTEGER NOT NULL DEFAULT 0,
     del_hash TEXT NOT NULL,
     created INTEGER NOT NULL
   )`,
  `CREATE INDEX IF NOT EXISTS files_expires ON files (expires)`,
  `CREATE TABLE IF NOT EXISTS rl (
     k TEXT PRIMARY KEY,
     n INTEGER NOT NULL,
     exp INTEGER NOT NULL
   )`,
];

const ready = new WeakSet<D1Database>();

export async function ensureSchema(db: D1Database): Promise<void> {
  if (ready.has(db)) return;
  await db.batch(SCHEMA.map((sql) => db.prepare(sql)));
  ready.add(db);
}

export interface FileRow {
  id: string;
  size: number;
  expires: number;
  burn: number;
  claimed: number;
  del_hash: string;
}

export async function insertFile(
  db: D1Database,
  row: { id: string; size: number; expires: number; burn: boolean; delHash: string; now: number },
): Promise<boolean> {
  const res = await db
    .prepare('INSERT OR IGNORE INTO files (id, size, expires, burn, claimed, del_hash, created) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)')
    .bind(row.id, row.size, row.expires, row.burn ? 1 : 0, row.delHash, row.now)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

export async function getFile(db: D1Database, id: string): Promise<FileRow | null> {
  return db.prepare('SELECT id, size, expires, burn, claimed, del_hash FROM files WHERE id = ?1').bind(id).first<FileRow>();
}

/**
 * Atomically claims a burn-after-read file. D1 runs this on a single primary,
 * so two downloads racing for the same link cannot both win.
 */
export async function claimBurn(db: D1Database, id: string, now: number): Promise<boolean> {
  const row = await db
    .prepare('UPDATE files SET claimed = 1 WHERE id = ?1 AND burn = 1 AND claimed = 0 AND expires > ?2 RETURNING id')
    .bind(id, now)
    .first<{ id: string }>();
  return row !== null;
}

export async function unclaim(db: D1Database, id: string): Promise<void> {
  await db.prepare('UPDATE files SET claimed = 0 WHERE id = ?1').bind(id).run();
}

export async function deleteFileRow(db: D1Database, id: string): Promise<void> {
  await db.prepare('DELETE FROM files WHERE id = ?1').bind(id).run();
}

export async function storedBytes(db: D1Database, now: number): Promise<number> {
  const row = await db
    .prepare('SELECT COALESCE(SUM(size), 0) AS total FROM files WHERE expires > ?1 AND claimed = 0')
    .bind(now)
    .first<{ total: number }>();
  return row?.total ?? 0;
}

/** Fixed-window counter. Returns the count after this hit. */
export async function hit(db: D1Database, key: string, windowEnd: number): Promise<number> {
  const row = await db
    .prepare('INSERT INTO rl (k, n, exp) VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET n = n + 1 RETURNING n')
    .bind(key, windowEnd)
    .first<{ n: number }>();
  return row?.n ?? 1;
}

/** Housekeeping, run now and then: drop old rate-limit windows and long-expired rows. */
export async function sweep(db: D1Database, now: number): Promise<void> {
  await db.batch([
    db.prepare('DELETE FROM rl WHERE exp < ?1').bind(now),
    db.prepare('DELETE FROM files WHERE expires < ?1').bind(now - 3600),
  ]);
}
