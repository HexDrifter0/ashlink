// Request handlers for the Ashlink API. They only ever handle ciphertext:
// the server cannot read file names, contents or passwords.

import { CLAIM_PATTERN, ID_PATTERN, MAGIC, MAX_UPLOAD_BYTES, isExpiry } from '../src/shared';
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

async function limited(env: Env, key: string, max: number, windowSeconds: number, now: number): Promise<number | null> {
  const windowStart = Math.floor(now / windowSeconds) * windowSeconds;
  const windowEnd = windowStart + windowSeconds;
  const count = await db.hit(env.DB, `${key}:${windowStart}`, windowEnd);
  return count > max ? windowEnd - now : null;
}

async function prepare(env: Env, ctx: Ctx, opts: Options) {
  await db.ensureSchema(env.DB);
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  if (Math.random() < (opts.sweepChance ?? 0.02)) ctx.waitUntil(db.sweep(env.DB, now));
  return { now, limits: opts.limits ?? DEFAULT_LIMITS };
}

// ---------------------------------------------------------------- PUT /api/files/:id

export async function upload(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  if (!sameOrigin(request)) return fail(403, 'bad_origin');

  const expiry = Number(request.headers.get('X-Ashlink-Expires'));
  if (!isExpiry(expiry)) return fail(400, 'bad_expiry');
  const burnHeader = request.headers.get('X-Ashlink-Burn');
  if (burnHeader !== '0' && burnHeader !== '1') return fail(400, 'bad_burn');

  const declared = Number(request.headers.get('Content-Length'));
  if (!Number.isFinite(declared) || declared <= 0) return fail(411, 'length_required');
  if (declared > MAX_UPLOAD_BYTES) return fail(413, 'too_large');
  const claim = request.headers.get('X-Ashlink-Claim') ?? '';
  if (!CLAIM_PATTERN.test(claim)) return fail(400, 'bad_claim');

  const { now, limits } = await prepare(env, ctx, opts);
  const tag = await clientTag(request, env);
  const wait =
    (await limited(env, `up:${tag}`, limits.uploadsPerHour, 3600, now)) ??
    (await limited(env, 'up:all', limits.uploadsPerDay, 86400, now));
  if (wait !== null) return fail(429, 'rate_limited', { 'Retry-After': String(wait) });

  const body = new Uint8Array(await request.arrayBuffer());
  if (body.length !== declared || body.length > MAX_UPLOAD_BYTES) return fail(400, 'bad_length');
  if (body.length < MAGIC.length + 16 + 12 + 16) return fail(400, 'bad_blob');
  for (let i = 0; i < MAGIC.length; i++) if (body[i] !== MAGIC[i]) return fail(400, 'bad_blob');

  const deleteToken = randomToken();
  const inserted = await db.insertFile(
    env.DB,
    {
      id,
      size: body.length,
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

  try {
    await env.FILES.put(id, body, { expirationTtl: expiry });
  } catch {
    await db.deleteFileRow(env.DB, id);
    return fail(500, 'store_failed');
  }
  return json(201, { id, expiresAt: now + expiry, burn: burnHeader === '1', deleteToken });
}

// ---------------------------------------------------------------- GET /api/files/:id/meta

export async function meta(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  const { now, limits } = await prepare(env, ctx, opts);
  const wait = await limited(env, `rd:${await clientTag(request, env)}`, limits.readsPerHour, 3600, now);
  if (wait !== null) return fail(429, 'rate_limited', { 'Retry-After': String(wait) });

  const row = await db.getFile(env.DB, id);
  if (!row || row.expires <= now) return fail(404, 'not_found');
  if (row.burn && row.claimed) return fail(410, 'burned');
  return json(200, { size: row.size, expiresAt: row.expires, burn: row.burn === 1 });
}

// ---------------------------------------------------------------- GET /api/files/:id

export async function download(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  const { now, limits } = await prepare(env, ctx, opts);
  const wait = await limited(env, `rd:${await clientTag(request, env)}`, limits.readsPerHour, 3600, now);
  if (wait !== null) return fail(429, 'rate_limited', { 'Retry-After': String(wait) });

  // Only someone holding the link key can fetch or burn the file. A wrong
  // claim looks exactly like a missing file, so ids can't be probed.
  const claim = request.headers.get('X-Ashlink-Claim') ?? '';
  const row = await db.getFile(env.DB, id);
  if (!row || row.expires <= now || !CLAIM_PATTERN.test(claim) || !timingSafeEqual(await sha256Hex(claim), row.claim_hash)) {
    return fail(404, 'not_found');
  }

  const burn = row.burn === 1;
  if (burn) {
    if (row.claimed) return fail(410, 'burned');
    if (!(await db.claimBurn(env.DB, id, now))) return fail(410, 'burned');
  }

  let blob: ArrayBuffer | null = null;
  try {
    blob = await env.FILES.get(id, 'arrayBuffer');
  } catch {
    blob = null; // transient KV error: treat like "not there yet"
  }
  if (blob === null) {
    // KV can lag behind a fresh upload in another region, or fail briefly.
    // Release the claim so the link is not burned without being delivered.
    if (burn) await db.unclaim(env.DB, id);
    return fail(503, 'not_ready', { 'Retry-After': '20' });
  }

  if (burn) {
    try {
      await env.FILES.delete(id);
    } catch {
      ctx.waitUntil(env.FILES.delete(id).catch(() => undefined)); // the TTL removes it anyway
    }
  }
  return new Response(blob, {
    status: 200,
    headers: {
      ...API_HEADERS,
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(blob.byteLength),
      'X-Ashlink-Burned': burn ? '1' : '0',
    },
  });
}

// ---------------------------------------------------------------- DELETE /api/files/:id

export async function revoke(request: Request, env: Env, ctx: Ctx, id: string, opts: Options = {}): Promise<Response> {
  if (!ID_PATTERN.test(id)) return fail(400, 'bad_id');
  if (!sameOrigin(request)) return fail(403, 'bad_origin');
  const token = request.headers.get('X-Ashlink-Delete-Token') ?? '';
  if (!/^[A-Za-z0-9_-]{22}$/.test(token)) return fail(403, 'bad_token');

  const { now, limits } = await prepare(env, ctx, opts);
  const wait = await limited(env, `rd:${await clientTag(request, env)}`, limits.readsPerHour, 3600, now);
  if (wait !== null) return fail(429, 'rate_limited', { 'Retry-After': String(wait) });

  const row = await db.getFile(env.DB, id);
  if (!row || !timingSafeEqual(await sha256Hex(token), row.del_hash)) return fail(403, 'bad_token');

  await env.FILES.delete(id);
  await db.deleteFileRow(env.DB, id);
  return new Response(null, { status: 204, headers: API_HEADERS });
}
