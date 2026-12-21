import { beforeEach, describe, expect, it } from 'vitest';
import { download, ipBucket, meta, revoke, upload, type Ctx } from '../server/handlers';
import { DEFAULT_LIMITS, type Env } from '../server/env';
import { claimToken, decryptFile, encryptFile, newFileId, newLinkKey } from '../src/crypto';
import { MAX_UPLOAD_BYTES } from '../src/shared';
import { fakeD1, fakeKV } from './fakes';

const ORIGIN = 'https://ashlink.pages.dev';
let now = 1_800_000_000;
let env: Env & { FILES: ReturnType<typeof fakeKV> };
let pending: Promise<unknown>[];
const ctx: Ctx = { waitUntil: (p) => void pending.push(p) };
const opts = () => ({ now, sweepChance: 0 });

beforeEach(() => {
  now = 1_800_000_000;
  pending = [];
  env = { DB: fakeD1(), FILES: fakeKV(() => now), RL_SALT: 'test' };
});

async function sealed(id = newFileId(), key = newLinkKey(), content = 'hello') {
  const blob = await encryptFile({ name: 'a.txt', type: 'text/plain', bytes: new TextEncoder().encode(content) }, id, key);
  const claim = await claimToken(key);
  claims.set(id, claim);
  return { id, key, blob, claim };
}
const claims = new Map<string, string>();

function putReq(id: string, body: Uint8Array<ArrayBuffer>, headers: Record<string, string> = {}) {
  return new Request(`${ORIGIN}/api/files/${id}`, {
    method: 'PUT',
    body,
    headers: {
      'Content-Length': String(body.length),
      'X-Ashlink-Expires': '3600',
      'X-Ashlink-Burn': '0',
      'CF-Connecting-IP': '203.0.113.7',
      'X-Ashlink-Claim': claims.get(id) ?? 'A'.repeat(43),
      ...headers,
    },
  });
}
const getReq = (path: string, ip = '203.0.113.7', claim?: string) => {
  const id = path.split('/')[3] ?? '';
  return new Request(`${ORIGIN}${path}`, {
    headers: { 'CF-Connecting-IP': ip, 'X-Ashlink-Claim': claim ?? claims.get(id) ?? 'A'.repeat(43) },
  });
};

async function put(id: string, body: Uint8Array<ArrayBuffer>, headers: Record<string, string> = {}) {
  return upload(putReq(id, body, headers), env, ctx, id, opts());
}

describe('upload', () => {
  it('stores ciphertext and returns a delete token', async () => {
    const { id, blob } = await sealed();
    const res = await put(id, blob);
    expect(res.status).toBe(201);
    const body = (await res.json()) as { id: string; deleteToken: string; expiresAt: number };
    expect(body.id).toBe(id);
    expect(body.deleteToken).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(body.expiresAt).toBe(now + 3600);
    expect(res.headers.get('Cache-Control')).toBe('no-store');
  });

  it('validates id, expiry, burn flag, size and blob format', async () => {
    const { id, blob } = await sealed();
    expect((await upload(putReq('bad', blob), env, ctx, 'bad', opts())).status).toBe(400);
    expect((await put(id, blob, { 'X-Ashlink-Expires': '999' })).status).toBe(400);
    expect((await put(id, blob, { 'X-Ashlink-Burn': 'yes' })).status).toBe(400);
    expect((await put(id, blob, { 'Content-Length': String(MAX_UPLOAD_BYTES + 1) })).status).toBe(413);
    const junk = new Uint8Array(200);
    expect((await put(id, junk)).status).toBe(400);
  });

  it('refuses cross-origin uploads', async () => {
    const { id, blob } = await sealed();
    expect((await put(id, blob, { Origin: 'https://evil.example' })).status).toBe(403);
    expect((await put(id, blob, { Origin: ORIGIN })).status).toBe(201);
  });

  it('refuses to overwrite an existing id', async () => {
    const { id, blob } = await sealed();
    expect((await put(id, blob)).status).toBe(201);
    expect((await put(id, blob)).status).toBe(409);
  });

  it('rate-limits uploads per IP', async () => {
    for (let i = 0; i < DEFAULT_LIMITS.uploadsPerHour; i++) {
      const { id, blob } = await sealed();
      expect((await put(id, blob)).status).toBe(201);
    }
    const { id, blob } = await sealed();
    const res = await put(id, blob);
    expect(res.status).toBe(429);
    expect(Number(res.headers.get('Retry-After'))).toBeGreaterThan(0);
    // a different IP is not affected
    expect((await put(id, blob, { 'CF-Connecting-IP': '198.51.100.1' })).status).toBe(201);
  });

  it('stops accepting files when the storage budget is used up', async () => {
    const { id, blob } = await sealed();
    const res = await upload(putReq(id, blob), env, ctx, id, {
      now,
      sweepChance: 0,
      limits: { ...DEFAULT_LIMITS, storageBytes: blob.length - 1 },
    });
    expect(res.status).toBe(507);
  });
});

describe('download', () => {
  it('returns the exact ciphertext, which decrypts in the client', async () => {
    const { id, key, blob } = await sealed(undefined, undefined, 'round trip');
    await put(id, blob);
    const res = await download(getReq(`/api/files/${id}`), env, ctx, id, opts());
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Type')).toBe('application/octet-stream');
    const got = new Uint8Array(await res.arrayBuffer());
    const out = await decryptFile(got, id, key);
    expect(new TextDecoder().decode(out.bytes)).toBe('round trip');
  });

  it('keeps non-burn files readable until they expire', async () => {
    const { id, blob } = await sealed();
    await put(id, blob);
    expect((await download(getReq(`/api/files/${id}`), env, ctx, id, opts())).status).toBe(200);
    expect((await download(getReq(`/api/files/${id}`), env, ctx, id, opts())).status).toBe(200);
    now += 3601;
    expect((await download(getReq(`/api/files/${id}`), env, ctx, id, opts())).status).toBe(404);
    expect((await meta(getReq(`/api/files/${id}/meta`), env, ctx, id, opts())).status).toBe(404);
  });

  it('burns after the first download', async () => {
    const { id, blob } = await sealed();
    await put(id, blob, { 'X-Ashlink-Burn': '1' });
    const m = await meta(getReq(`/api/files/${id}/meta`), env, ctx, id, opts());
    expect(await m.json()).toMatchObject({ burn: true, size: blob.length });
    const first = await download(getReq(`/api/files/${id}`), env, ctx, id, opts());
    expect(first.status).toBe(200);
    expect(first.headers.get('X-Ashlink-Burned')).toBe('1');
    await Promise.all(pending);
    expect(env.FILES.size()).toBe(0);
    expect((await download(getReq(`/api/files/${id}`), env, ctx, id, opts())).status).toBe(410);
    expect((await meta(getReq(`/api/files/${id}/meta`), env, ctx, id, opts())).status).toBe(410);
  });

  it('lets exactly one of several simultaneous downloads win a burn link', async () => {
    const { id, blob } = await sealed();
    await put(id, blob, { 'X-Ashlink-Burn': '1' });
    const results = await Promise.all(
      Array.from({ length: 6 }, (_, i) => download(getReq(`/api/files/${id}`, `192.0.2.${i}`), env, ctx, id, opts())),
    );
    const statuses = results.map((r) => r.status).sort();
    expect(statuses.filter((s) => s === 200)).toHaveLength(1);
    expect(statuses.filter((s) => s === 410)).toHaveLength(5);
  });

  it('does not reveal anything for unknown ids', async () => {
    const id = newFileId();
    const res = await download(getReq(`/api/files/${id}`), env, ctx, id, opts());
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: 'not_found' });
  });

  it('rate-limits reads per IP', async () => {
    const id = newFileId();
    const limits = { ...DEFAULT_LIMITS, readsPerHour: 3 };
    for (let i = 0; i < 3; i++) expect((await meta(getReq(`/api/files/${id}/meta`), env, ctx, id, { now, limits })).status).toBe(404);
    expect((await meta(getReq(`/api/files/${id}/meta`), env, ctx, id, { now, limits })).status).toBe(429);
    now += 3600;
    expect((await meta(getReq(`/api/files/${id}/meta`), env, ctx, id, { now, limits })).status).toBe(404);
  });
});

describe('review fixes', () => {
  it('needs the claim token derived from the key: the id alone cannot fetch or burn', async () => {
    const { id, blob } = await sealed();
    await put(id, blob, { 'X-Ashlink-Burn': '1' });
    const wrong = await claimToken(newLinkKey());
    for (const c of [wrong, '', 'short']) {
      const r = await download(getReq(`/api/files/${id}`, undefined, c), env, ctx, id, opts());
      expect(r.status).toBe(404);
    }
    expect((await download(getReq(`/api/files/${id}`), env, ctx, id, opts())).status).toBe(200);
  });

  it('rejects uploads without a valid claim', async () => {
    const { id, blob } = await sealed();
    expect((await put(id, blob, { 'X-Ashlink-Claim': 'nope' })).status).toBe(400);
  });

  it('does not burn a link when KV fails', async () => {
    const { id, blob } = await sealed();
    await put(id, blob, { 'X-Ashlink-Burn': '1' });
    const realGet = env.FILES.get;
    (env.FILES as { get: unknown }).get = async () => {
      throw new Error('KV 500');
    };
    expect((await download(getReq(`/api/files/${id}`), env, ctx, id, opts())).status).toBe(503);
    (env.FILES as { get: unknown }).get = realGet;
    expect((await download(getReq(`/api/files/${id}`), env, ctx, id, opts())).status).toBe(200);
  });

  it('enforces the storage budget atomically across parallel uploads', async () => {
    const items = await Promise.all(Array.from({ length: 5 }, () => sealed()));
    const size = items[0]!.blob.length;
    const limits = { ...DEFAULT_LIMITS, storageBytes: size * 2 };
    const res = await Promise.all(items.map((it) => upload(putReq(it.id, it.blob), env, ctx, it.id, { now, sweepChance: 0, limits })));
    expect(res.filter((r) => r.status === 201)).toHaveLength(2);
    expect(res.filter((r) => r.status === 507)).toHaveLength(3);
  });

  it('groups IPv6 addresses by /64 for rate limits', () => {
    expect(ipBucket('2001:db8:1:2:aaaa::1')).toBe('2001:db8:1:2::/64');
    expect(ipBucket('2001:db8:1:2:ffff:ffff:ffff:ffff')).toBe('2001:db8:1:2::/64');
    expect(ipBucket('2001:db8::1')).toBe('2001:db8:0:0::/64');
    expect(ipBucket('203.0.113.7')).toBe('203.0.113.7');
  });

  it('fails closed without RL_SALT', async () => {
    const { id, blob } = await sealed();
    env.RL_SALT = '';
    await expect(put(id, blob)).rejects.toThrow('RL_SALT');
  });
});

describe('revoke', () => {
  it('needs the delete token from the upload', async () => {
    const { id, blob } = await sealed();
    const { deleteToken } = (await (await put(id, blob)).json()) as { deleteToken: string };
    const del = (token: string, origin?: string) =>
      revoke(
        new Request(`${ORIGIN}/api/files/${id}`, {
          method: 'DELETE',
          headers: { 'X-Ashlink-Delete-Token': token, ...(origin ? { Origin: origin } : {}) },
        }),
        env,
        ctx,
        id,
        opts(),
      );
    expect((await del('A'.repeat(22))).status).toBe(403);
    const unknown = newFileId();
    const r404 = await revoke(new Request(`${ORIGIN}/api/files/${unknown}`, { method: 'DELETE', headers: { 'X-Ashlink-Delete-Token': deleteToken } }), env, ctx, unknown, opts());
    expect(r404.status).toBe(403); // no existence oracle
    expect((await del('nope')).status).toBe(403);
    expect((await del(deleteToken, 'https://evil.example')).status).toBe(403);
    expect((await del(deleteToken)).status).toBe(204);
    expect((await download(getReq(`/api/files/${id}`), env, ctx, id, opts())).status).toBe(404);
    expect(env.FILES.size()).toBe(0);
  });
});
