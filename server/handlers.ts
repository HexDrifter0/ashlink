// Request handlers for the Ashlink API. They only ever handle ciphertext:
// the server cannot read file names, contents or passwords.

import {
  BIG_FILE_MAX_EXPIRY,
  CHUNK_OVERHEAD,
  CHUNK_PLAIN,
  CLAIM_PATTERN,
  ID_PATTERN,
  LONG_EXPIRY_MAX_BYTES,
  MAX_CHUNKS,
  MAX_UPLOAD_BYTES,
  SALT_PATTERN,
  isExpiry,
} from '../src/shared';
import { DEFAULT_LIMITS, type Env, type Limits } from './env';
import * as db from './db';

export interface Ctx {
  waitUntil(promise: Promise<unknown>): void;
}

export interface Options {
  now?: number; // seconds since epoch, for tests
  limits?: Limits;
  sweepChance?: number;
}

const API_HEADERS: Record<string, string> = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cross-Origin-Resource-Policy': 'same-origin',
};

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...API_HEADERS, 'Content-Type': 'application/json; charset=utf-8', ...extra },
  });
}

const fail = (status: number, error: string, extra?: Record<string, string>) => json(status, { error }, extra);

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function sameOrigin(request: Request): boolean {
  const origin = request.headers.get('Origin');
  if (origin === null) return true; // non-browser clients; CORS still blocks other sites
  return origin === new URL(request.url).origin;
}

/** IPv6 clients usually own a whole /64, so they are limited as one. */
export function ipBucket(ip: string): string {
  if (!ip.includes(':')) return ip;
  const [head = '', tail = ''] = ip.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const full = ip.includes('::') ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right] : left;
  return full.slice(0, 4).map((g) => (g || '0').toLowerCase().replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

/** HMAC of the client IP so the rate-limit table never stores (or leaks) raw addresses. */
async function clientTag(request: Request, env: Env): Promise<string> {
  if (!env.RL_SALT) throw new Error('RL_SALT is not configured');
  const ip = ipBucket(request.headers.get('CF-Connecting-IP') ?? 'unknown');
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.RL_SALT), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(ip)));
  return [...mac.subarray(0, 12)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function limited(env: Env, key: string, max: number, windowSeconds: number, now: number, amount = 1): Promise<number | null> {
  const windowStart = Math.floor(now / windowSeconds) * windowSeconds;
  const windowEnd = windowStart + windowSeconds;
  const count = await db.hit(env.DB, `${key}:${windowStart}`, windowEnd, amount, max);
  return count > max ? windowEnd - now : null;
}

const MiB = 1024 * 1024;

/** A burn claim whose download never finished and whose ticket ran out. */
const leaseExpired = (row: db.FileRow, now: number) => row.served === 0 && row.ticket_hash !== null && (row.ticket_exp ?? 0) <= now;

/** Strict decimal integer header: no hex, exponents, signs or spaces. */
const intHeader = (v: string): number => (/^\d{1,10}$/.test(v) ? Number(v) : NaN);

const dayWindow = (now: number) => Math.floor(now / 86400) * 86400;
const chunkKey = (id: string, i: number) => `${id}:${i}`;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{22}$/;

function chunkIndex(raw: string, chunks: number): number | null {
  if (!/^\d{1,2}$/.test(raw)) return null;
  const i = Number(raw);
  return i < chunks ? i : null;
}

async function deleteChunks(env: Env, id: string, chunks: number): Promise<void> {
  await Promise.all(Array.from({ length: chunks }, (_, i) => env.FILES.delete(chunkKey(id, i)).catch(() => undefined)));
}

async function readLimit(request: Request, env: Env, limits: Limits, now: number): Promise<Response | null> {
  const wait = await limited(env, `rd:${await clientTag(request, env)}`, limits.readsPerHour, 3600, now);
  return wait === null ? null : fail(429, 'rate_limited', { 'Retry-After': String(wait) });
}

async function prepare(env: Env, ctx: Ctx, opts: Options) {
  await db.ensureSchema(env.DB);
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  if (Math.random() < (opts.sweepChance ?? 0.02)) ctx.waitUntil(db.sweep(env.DB, now));
  return { now, limits: opts.limits ?? DEFAULT_LIMITS };
}

// ---------------------------------------------------------------- POST /api/files/:id  (start an upload)

export async function create(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  if (!sameOrigin(request)) return fail(403, 'bad_origin');
  const h = (name: string) => request.headers.get(name) ?? '';

  const expiry = intHeader(h('X-Ashlink-Expires'));
  if (!isExpiry(expiry)) return fail(400, 'bad_expiry');
  const burnHeader = h('X-Ashlink-Burn');
  if (burnHeader !== '0' && burnHeader !== '1') return fail(400, 'bad_burn');
  const claim = h('X-Ashlink-Claim');
  if (!CLAIM_PATTERN.test(claim)) return fail(400, 'bad_claim');
  const salt = h('X-Ashlink-Salt');
  if (!SALT_PATTERN.test(salt)) return fail(400, 'bad_salt');

  const chunks = intHeader(h('X-Ashlink-Chunks'));
  const size = intHeader(h('X-Ashlink-Bytes'));
  if (!Number.isInteger(chunks) || chunks < 1 || chunks > MAX_CHUNKS) return fail(400, 'bad_chunks');
  if (!Number.isInteger(size) || size <= 0) return fail(400, 'bad_length');
  if (size > MAX_UPLOAD_BYTES) return fail(413, 'too_large');
  // Every chunk but the last is exactly full; the last holds 1..CHUNK_PLAIN bytes.
  const minSize = (chunks - 1) * (CHUNK_PLAIN + CHUNK_OVERHEAD) + CHUNK_OVERHEAD + 1;
  const maxSize = chunks * (CHUNK_PLAIN + CHUNK_OVERHEAD);
  if (size < minSize || size > maxSize) return fail(400, 'bad_length');
  if (size > LONG_EXPIRY_MAX_BYTES && expiry > BIG_FILE_MAX_EXPIRY) return fail(400, 'expiry_too_long');

  const { now, limits } = await prepare(env, ctx, opts);
  const tag = await clientTag(request, env);
  const tooMany =
    (await limited(env, `up:${tag}`, limits.uploadsPerHour, 3600, now)) ??
    (await limited(env, `mb:${tag}`, limits.uploadMBPerIpDay, 86400, now, Math.ceil(size / MiB)));
  if (tooMany !== null) return fail(429, 'rate_limited', { 'Retry-After': String(tooMany) });
  // KV writes are charged per chunk actually stored (in putChunk); here we only
  // refuse uploads that could not finish today.
  if ((await db.peek(env.DB, `kvw:all:${dayWindow(now)}`)) + chunks > limits.kvWritesPerDay) {
    return fail(429, 'daily_cap', { 'Retry-After': String(dayWindow(now) + 86400 - now) });
  }

  const deleteToken = randomToken();
  const inserted = await db.insertFile(
    env.DB,
    {
      id,
      size,
      chunks,
      salt,
      expires: now + expiry,
      burn: burnHeader === '1',
      delHash: await sha256Hex(deleteToken),
      claimHash: await sha256Hex(claim),
      now,
    },
    limits.storageBytes,
  );
  if (inserted === 'taken') return fail(409, 'id_taken');
  if (inserted === 'full') return fail(507, 'storage_full');
  return json(201, { id, expiresAt: now + expiry, burn: burnHeader === '1', deleteToken });
}

// ---------------------------------------------------------------- PUT /api/files/:id/chunks/:i

export async function putChunk(request: Request, env: Env, ctx: Ctx, id: string, rawIndex: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  if (!sameOrigin(request)) return fail(403, 'bad_origin');
  const token = request.headers.get('X-Ashlink-Delete-Token') ?? '';
  if (!TOKEN_PATTERN.test(token)) return fail(403, 'bad_token');
  const declared = intHeader(request.headers.get('Content-Length') ?? '');
  if (!Number.isFinite(declared) || declared <= 0) return fail(411, 'length_required');
  if (declared > CHUNK_PLAIN + CHUNK_OVERHEAD) return fail(413, 'too_large');

  const { now, limits } = await prepare(env, ctx, opts);
  const row = await db.getFile(env.DB, id);
  if (!row || !timingSafeEqual(await sha256Hex(token), row.del_hash)) return fail(403, 'bad_token');
  if (row.expires <= now) return fail(404, 'not_found');
  const i = chunkIndex(rawIndex, row.chunks);
  if (i === null) return fail(400, 'bad_chunk');

  const body = new Uint8Array(await request.arrayBuffer());
  if (body.length !== declared) return fail(400, 'bad_length');
  const last = i === row.chunks - 1;
  if (!last && body.length !== CHUNK_PLAIN + CHUNK_OVERHEAD) return fail(400, 'bad_length');
  if (body.length <= CHUNK_OVERHEAD) return fail(400, 'bad_length');

  // Idempotent: a chunk that is already recorded is stored, so a retry after a
  // lost response just succeeds without writing again.
  const done = () => new Response(null, { status: 204, headers: API_HEADERS });
  if (await db.hasChunk(env.DB, id, i)) return done();
  if (row.ready) return fail(409, 'complete');

  const capWait = await limited(env, 'kvw:all', limits.kvWritesPerDay, 86400, now);
  if (capWait !== null) return fail(429, 'daily_cap', { 'Retry-After': String(capWait) });

  // KV first, then the record: a chunk is only ever recorded once its bytes exist.
  try {
    await env.FILES.put(chunkKey(id, i), body, { expirationTtl: Math.max(60, row.expires - now) });
  } catch {
    return fail(503, 'store_failed', { 'Retry-After': '5' });
  }
  const added = await db.addChunk(env.DB, id, i, body.length, row.size);
  if (added === 'rejected') {
    ctx.waitUntil(env.FILES.delete(chunkKey(id, i)).catch(() => undefined));
    return fail(409, 'chunk_rejected');
  }
  await db.finalizeReady(env.DB, id, row.chunks);
  return done();
}

// ---------------------------------------------------------------- GET /api/files/:id/meta

export async function meta(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  const { now, limits } = await prepare(env, ctx, opts);
  const limitedRes = await readLimit(request, env, limits, now);
  if (limitedRes) return limitedRes;

  const row = await db.getFile(env.DB, id);
  if (!row || row.expires <= now) return fail(404, 'not_found');
  if (row.burn && row.claimed && !leaseExpired(row, now)) return fail(410, 'burned');
  if (!row.ready) return fail(503, 'not_ready', { 'Retry-After': '10' });
  return json(200, { size: row.size, chunks: row.chunks, salt: row.salt, expiresAt: row.expires, burn: row.burn === 1 });
}

// ---------------------------------------------------------------- POST /api/files/:id/open

export async function open(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  if (!sameOrigin(request)) return fail(403, 'bad_origin');
  const { now, limits } = await prepare(env, ctx, opts);
  const limitedRes = await readLimit(request, env, limits, now);
  if (limitedRes) return limitedRes;

  // Only someone holding the link key can open (and so burn) the file. A wrong
  // claim looks exactly like a missing file, so ids can't be probed.
  const claim = request.headers.get('X-Ashlink-Claim') ?? '';
  const row = await db.getFile(env.DB, id);
  if (!row || row.expires <= now || !CLAIM_PATTERN.test(claim) || !timingSafeEqual(await sha256Hex(claim), row.claim_hash)) {
    return fail(404, 'not_found');
  }
  if (!row.ready) return fail(503, 'not_ready', { 'Retry-After': '10' });
  if (row.burn && row.claimed && !leaseExpired(row, now)) return fail(410, 'burned');

  // Files that don't burn need no ticket: chunks are served on the claim alone,
  // so several people can download the same link at once.
  if (!row.burn) return json(200, { ticket: null, chunks: row.chunks, burn: false });
  const ticket = randomToken();
  if (!(await db.openTicket(env.DB, id, await sha256Hex(ticket), now, limits.ticketSeconds))) return fail(410, 'burned');
  return json(200, { ticket, chunks: row.chunks, burn: row.burn === 1 });
}

// ---------------------------------------------------------------- GET /api/files/:id/chunks/:i

export async function getChunk(request: Request, env: Env, ctx: Ctx, id: string, rawIndex: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  const { now, limits } = await prepare(env, ctx, opts);
  const limitedRes = await readLimit(request, env, limits, now);
  if (limitedRes) return limitedRes;

  const ticket = request.headers.get('X-Ashlink-Ticket') ?? '';
  const claim = request.headers.get('X-Ashlink-Claim') ?? '';
  const row = await db.getFile(env.DB, id);
  if (!row || row.expires <= now || !row.ready) return fail(404, 'not_found');
  const allowed = row.burn
    ? TOKEN_PATTERN.test(ticket) && row.ticket_hash !== null && (row.ticket_exp ?? 0) > now && timingSafeEqual(await sha256Hex(ticket), row.ticket_hash)
    : CLAIM_PATTERN.test(claim) && timingSafeEqual(await sha256Hex(claim), row.claim_hash);
  if (!allowed) return fail(404, 'not_found');
  const i = chunkIndex(rawIndex, row.chunks);
  if (i === null) return fail(400, 'bad_chunk');

  let blob: ArrayBuffer | null = null;
  try {
    blob = await env.FILES.get(chunkKey(id, i), 'arrayBuffer');
  } catch {
    blob = null; // transient KV error: the ticket stays valid, so the client just retries
  }
  if (blob === null) return fail(503, 'not_ready', { 'Retry-After': '5' });

  // Burn links: once anything is served the file counts as burned, and the
  // ticket slides forward so slow connections can finish.
  if (row.burn) await db.touchTicket(env.DB, id, now, limits.ticketSeconds);
  return new Response(blob, {
    status: 200,
    headers: {
      ...API_HEADERS,
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(blob.byteLength),
    },
  });
}

// ---------------------------------------------------------------- POST /api/files/:id/ack

/** The receiver confirms every chunk decrypted. For burn links this wipes the file. */
export async function ack(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  if (!sameOrigin(request)) return fail(403, 'bad_origin');
  const { now } = await prepare(env, ctx, opts);
  const ticket = request.headers.get('X-Ashlink-Ticket') ?? '';
  const row = await db.getFile(env.DB, id);
  if (!row || !row.burn || !TOKEN_PATTERN.test(ticket) || row.ticket_hash === null || (row.ticket_exp ?? 0) <= now) return fail(404, 'not_found');
  if (!timingSafeEqual(await sha256Hex(ticket), row.ticket_hash)) return fail(404, 'not_found');
  await db.finishBurn(env.DB, id);
  ctx.waitUntil(deleteChunks(env, id, row.chunks));
  return new Response(null, { status: 204, headers: API_HEADERS });
}

// ---------------------------------------------------------------- DELETE /api/files/:id

export async function revoke(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  if (!sameOrigin(request)) return fail(403, 'bad_origin');
  const token = request.headers.get('X-Ashlink-Delete-Token') ?? '';
  if (!TOKEN_PATTERN.test(token)) return fail(403, 'bad_token');

  const { now, limits } = await prepare(env, ctx, opts);
  const limitedRes = await readLimit(request, env, limits, now);
  if (limitedRes) return limitedRes;

  const row = await db.getFile(env.DB, id);
  if (!row || !timingSafeEqual(await sha256Hex(token), row.del_hash)) return fail(403, 'bad_token');

  await db.deleteFile(env.DB, id);
  await deleteChunks(env, id, row.chunks);
  return new Response(null, { status: 204, headers: API_HEADERS });
}
