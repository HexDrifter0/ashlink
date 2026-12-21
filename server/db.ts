// Small data layer over D1. The server only ever stores what it needs:
// an opaque id, the ciphertext size and chunk count, the public salt, the
// expiry, the burn flag and claim state, and hashes of the tokens.

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS files2 (
     id TEXT PRIMARY KEY,
     size INTEGER NOT NULL,
     chunks INTEGER NOT NULL,
     salt TEXT NOT NULL,
     expires INTEGER NOT NULL,
     burn INTEGER NOT NULL,
     ready INTEGER NOT NULL DEFAULT 0,
     claimed INTEGER NOT NULL DEFAULT 0,
     served INTEGER NOT NULL DEFAULT 0,
     ticket_hash TEXT,
     ticket_exp INTEGER,
     del_hash TEXT NOT NULL,
     claim_hash TEXT NOT NULL,
     created INTEGER NOT NULL
   )`,
  `CREATE INDEX IF NOT EXISTS files2_expires ON files2 (expires)`,
  `CREATE TABLE IF NOT EXISTS chunks (
     id TEXT NOT NULL,
     i INTEGER NOT NULL,
     size INTEGER NOT NULL,
     PRIMARY KEY (id, i)
   )`,
  `CREATE TABLE IF NOT EXISTS rl (
     k TEXT PRIMARY KEY,
     n INTEGER NOT NULL,
     exp INTEGER NOT NULL
   )`,
  `CREATE INDEX IF NOT EXISTS rl_exp ON rl (exp)`,
];

/** Seconds an upload has to deliver all its chunks before its reservation is dropped. */
export const UPLOAD_DEADLINE = 1800;

const ready = new WeakSet<D1Database>();

export async function ensureSchema(db: D1Database): Promise<void> {
  if (ready.has(db)) return;
  await db.batch(SCHEMA.map((sql) => db.prepare(sql)));
  ready.add(db);
}

export interface FileRow {
  id: string;
  size: number;
  chunks: number;
  salt: string;
  expires: number;
  burn: number;
  ready: number;
  claimed: number;
  served: number;
  ticket_hash: string | null;
  ticket_exp: number | null;
  del_hash: string;
  claim_hash: string;
}

/**
 * Inserts the row only if the id is free AND the storage budget still has room,
 * in one statement, so parallel uploads cannot overshoot the budget. Claimed files
 * keep counting until they expire, since their KV values may linger. Uploads that
 * were never finished stop counting after UPLOAD_DEADLINE seconds.
 */
export async function insertFile(
  db: D1Database,
  row: { id: string; size: number; chunks: number; salt: string; expires: number; burn: boolean; delHash: string; claimHash: string; now: number },
  budget: number,
): Promise<'ok' | 'taken' | 'full'> {
  const res = await db
    .prepare(
      `INSERT OR IGNORE INTO files2 (id, size, chunks, salt, expires, burn, del_hash, claim_hash, created)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
       WHERE (SELECT COALESCE(SUM(size), 0) FROM files2 WHERE expires > ?9 AND (ready = 1 OR created > ?9 - ${UPLOAD_DEADLINE})) + ?2 <= ?10`,
    )
    .bind(row.id, row.size, row.chunks, row.salt, row.expires, row.burn ? 1 : 0, row.delHash, row.claimHash, row.now, budget)
    .run();
  if ((res.meta?.changes ?? 0) === 1) return 'ok';
  return (await getFile(db, row.id)) ? 'taken' : 'full';
}

export async function getFile(db: D1Database, id: string): Promise<FileRow | null> {
  return db
    .prepare('SELECT id, size, chunks, salt, expires, burn, ready, claimed, served, ticket_hash, ticket_exp, del_hash, claim_hash FROM files2 WHERE id = ?1')
    .bind(id)
    .first<FileRow>();
}

export async function hasChunk(db: D1Database, id: string, i: number): Promise<boolean> {
  return (await db.prepare('SELECT 1 AS x FROM chunks WHERE id = ?1 AND i = ?2').bind(id, i).first()) !== null;
}

/**
 * Records chunk i after its KV value was written. Refuses if the file row is
 * gone (revoked mid-upload) or the chunk would exceed the declared total size.
 * Returns 'ok', 'dup' if it was already recorded, or 'rejected'.
 */
export async function addChunk(db: D1Database, id: string, i: number, size: number, declaredTotal: number): Promise<'ok' | 'dup' | 'rejected'> {
  const res = await db
    .prepare(
      `INSERT OR IGNORE INTO chunks (id, i, size)
       SELECT ?1, ?2, ?3
       WHERE EXISTS (SELECT 1 FROM files2 WHERE id = ?1 AND ready = 0)
         AND (SELECT COALESCE(SUM(size), 0) FROM chunks WHERE id = ?1) + ?3 <= ?4`,
    )
    .bind(id, i, size, declaredTotal)
    .run();
  if ((res.meta?.changes ?? 0) === 1) return 'ok';
  return (await hasChunk(db, id, i)) ? 'dup' : 'rejected';
}

/** Marks the file ready once every chunk is recorded and the sizes add up exactly. */
export async function finalizeReady(db: D1Database, id: string, chunks: number): Promise<void> {
  await db
    .prepare(
      `UPDATE files2 SET ready = 1 WHERE id = ?1 AND
         (SELECT COUNT(*) FROM chunks WHERE id = ?1) = ?2 AND
         (SELECT SUM(size) FROM chunks WHERE id = ?1) = size`,
    )
    .bind(id, chunks)
    .run();
}

/**
 * Opens a file for download and hands out a ticket (stored as a hash).
 * For burn-after-read files this is the atomic claim: only one caller can
 * move claimed from 0 to 1. If the claimer vanishes before any chunk was
 * served, the claim is a lease: once the ticket expires the link can be opened
 * again. Once a chunk has been served, the file counts as burned.
 */
export async function openTicket(db: D1Database, id: string, ticketHash: string, now: number, ttl: number): Promise<boolean> {
  const row = await db
    .prepare(
      `UPDATE files2 SET claimed = 1, ticket_hash = ?2, ticket_exp = ?3
       WHERE id = ?1 AND ready = 1 AND expires > ?4
         AND burn = 1 AND (claimed = 0 OR (served = 0 AND ticket_hash IS NOT NULL AND ticket_exp <= ?4))
       RETURNING id`,
    )
    .bind(id, ticketHash, now + ttl, now)
    .first<{ id: string }>();
  return row !== null;
}

export async function deleteFile(db: D1Database, id: string): Promise<void> {
  await db.batch([db.prepare('DELETE FROM chunks WHERE id = ?1').bind(id), db.prepare('DELETE FROM files2 WHERE id = ?1').bind(id)]);
}

/** Records that a chunk went out under the ticket, and slides the ticket's expiry while the download is active. */
export async function touchTicket(db: D1Database, id: string, now: number, ttl: number): Promise<void> {
  await db
    .prepare('UPDATE files2 SET served = 1, ticket_exp = ?2 WHERE id = ?1 AND ticket_hash IS NOT NULL AND (served = 0 OR ticket_exp < ?3)')
    .bind(id, now + ttl, now + ttl / 2)
    .run();
}

/** Marks a burned file as fully delivered (row kept so the link says "burned"). */
export async function finishBurn(db: D1Database, id: string): Promise<void> {
  await db.batch([
    db.prepare('DELETE FROM chunks WHERE id = ?1').bind(id),
    db.prepare('UPDATE files2 SET ticket_hash = NULL, ticket_exp = NULL WHERE id = ?1').bind(id),
  ]);
}

/** Fixed-window counter. Adds `amount` and returns the total after this hit. */
export async function hit(db: D1Database, key: string, windowEnd: number, amount: number, max: number): Promise<number> {
  // Once a key is over its limit the UPDATE matches nothing, so floods of
  // rejected requests stop writing rows to D1.
  const row = await db
    .prepare('INSERT INTO rl (k, n, exp) VALUES (?1, ?3, ?2) ON CONFLICT(k) DO UPDATE SET n = n + ?3 WHERE n <= ?4 RETURNING n')
    .bind(key, windowEnd, amount, max)
    .first<{ n: number }>();
  return row?.n ?? max + 1;
}

export async function peek(db: D1Database, key: string): Promise<number> {
  const row = await db.prepare('SELECT n FROM rl WHERE k = ?1').bind(key).first<{ n: number }>();
  return row?.n ?? 0;
}

/** Housekeeping, run now and then: drop old rate-limit windows and long-expired rows. */
export async function sweep(db: D1Database, now: number): Promise<void> {
  await db.batch([
    db.prepare('DELETE FROM rl WHERE exp < ?1').bind(now),
    db.prepare('DELETE FROM chunks WHERE id IN (SELECT id FROM files2 WHERE expires < ?1)').bind(now - 3600),
    db.prepare('DELETE FROM files2 WHERE expires < ?1').bind(now - 3600),
    db.prepare(`DELETE FROM chunks WHERE id IN (SELECT id FROM files2 WHERE ready = 0 AND created < ?1)`).bind(now - UPLOAD_DEADLINE),
    db.prepare(`DELETE FROM files2 WHERE ready = 0 AND created < ?1`).bind(now - UPLOAD_DEADLINE),
    db.prepare('DELETE FROM chunks WHERE id NOT IN (SELECT id FROM files2)'),
  ]);
}
