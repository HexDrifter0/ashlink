import { beforeEach, describe, expect, it } from 'vitest';
import { ack, create, getChunk, ipBucket, meta, open, putChunk, revoke, type Ctx } from '../server/handlers';
import { DEFAULT_LIMITS, type Env, type Limits } from '../server/env';
import { claimToken, decryptFile, encryptFile, newFileId, newLinkKey } from '../src/crypto';
import { CHUNK_OVERHEAD, CHUNK_PLAIN, MAX_UPLOAD_BYTES } from '../src/shared';
import { fakeD1, fakeKV } from './fakes';

const ORIGIN = 'https://ashlink.pages.dev';
const IP = '203.0.113.7';
let now = 1_800_000_000;
let env: Env & { FILES: ReturnType<typeof fakeKV> };
let pending: Promise<unknown>[];
const ctx: Ctx = { waitUntil: (p) => void pending.push(p) };
let limits: Limits;
const opts = () => ({ now, sweepChance: 0, limits });

beforeEach(() => {
  now = 1_800_000_000;
  pending = [];
  limits = { ...DEFAULT_LIMITS };
  env = { DB: fakeD1(), FILES: fakeKV(() => now), RL_SALT: 'test' };
});

type Sealed = Awaited<ReturnType<typeof seal>>;

async function seal(content: Uint8Array | string = 'hello') {
  const id = newFileId();
  const key = newLinkKey();
  const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
  const sealed = await encryptFile({ name: 'a.txt', type: 'text/plain', bytes }, id, key);
  const size = sealed.chunks.reduce((n, c) => n + c.length, 0);
  return { id, key, ...sealed, size, claim: await claimToken(key) };
}

function createReq(f: Sealed, headers: Record<string, string> = {}) {
  return new Request(`${ORIGIN}/api/files/${f.id}`, {
    method: 'POST',
    headers: {
      'CF-Connecting-IP': IP,
      'X-Ashlink-Expires': '3600',
      'X-Ashlink-Burn': '0',
      'X-Ashlink-Claim': f.claim,
      'X-Ashlink-Salt': f.salt,
      'X-Ashlink-Chunks': String(f.chunks.length),
      'X-Ashlink-Bytes': String(f.size),
      ...headers,
    },
  });
}

const chunkReq = (id: string, i: number, token: string, body: Uint8Array<ArrayBuffer>, headers: Record<string, string> = {}) =>
  new Request(`${ORIGIN}/api/files/${id}/chunks/${i}`, {
    method: 'PUT',
    body,
    headers: { 'Content-Length': String(body.length), 'X-Ashlink-Delete-Token': token, ...headers },
  });

async function start(f: Sealed, headers: Record<string, string> = {}) {
  return create(createReq(f, headers), env, ctx, f.id, opts());
}

async function upload(f: Sealed, headers: Record<string, string> = {}): Promise<string> {
  const res = await start(f, headers);
  expect(res.status).toBe(201);
  const { deleteToken } = (await res.json()) as { deleteToken: string };
  for (let i = 0; i < f.chunks.length; i++) {
    expect((await putChunk(chunkReq(f.id, i, deleteToken, f.chunks[i]!), env, ctx, f.id, String(i), opts())).status).toBe(204);
  }
  return deleteToken;
}

const getReq = (path: string, headers: Record<string, string> = {}) =>
  new Request(`${ORIGIN}${path}`, { headers: { 'CF-Connecting-IP': IP, ...headers } });
const postReq = (path: string, headers: Record<string, string> = {}) =>
  new Request(`${ORIGIN}${path}`, { method: 'POST', headers: { 'CF-Connecting-IP': IP, ...headers } });

async function openIt(f: Sealed, claim = f.claim) {
  return open(postReq(`/api/files/${f.id}/open`, { 'X-Ashlink-Claim': claim }), env, ctx, f.id, opts());
}
async function chunk(f: Sealed, i: number, ticket: string | null) {
  const auth: Record<string, string> = ticket ? { 'X-Ashlink-Ticket': ticket } : { 'X-Ashlink-Claim': f.claim };
  return getChunk(getReq(`/api/files/${f.id}/chunks/${i}`, auth), env, ctx, f.id, String(i), opts());
}
const ackIt = (f: Sealed, ticket: string) =>
  ack(new Request(`${ORIGIN}/api/files/${f.id}/ack`, { method: 'POST', headers: { 'X-Ashlink-Ticket': ticket } }), env, ctx, f.id, opts());
async function download(f: Sealed): Promise<Uint8Array<ArrayBuffer>[]> {
  const o = await openIt(f);
  expect(o.status).toBe(200);
  const { ticket, chunks } = (await o.json()) as { ticket: string | null; chunks: number };
  const out = [];
  for (let i = 0; i < chunks; i++) {
    const r = await chunk(f, i, ticket);
    expect(r.status).toBe(200);
    out.push(new Uint8Array(await r.arrayBuffer()));
  }
  if (ticket) expect((await ackIt(f, ticket)).status).toBe(204);
  return out;
}
const metaOf = (f: Sealed) => meta(getReq(`/api/files/${f.id}/meta`), env, ctx, f.id, opts());

describe('upload', () => {
  it('creates, accepts every chunk, and only then shows the file', async () => {
    const f = await seal();
    const res = await start(f);
    expect(res.status).toBe(201);
    const body = (await res.json()) as { deleteToken: string; expiresAt: number };
    expect(body.deleteToken).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(body.expiresAt).toBe(now + 3600);
    expect((await metaOf(f)).status).toBe(503); // not ready yet
    expect((await putChunk(chunkReq(f.id, 0, body.deleteToken, f.chunks[0]!), env, ctx, f.id, '0', opts())).status).toBe(204);
    const m = await metaOf(f);
    expect(await m.json()).toMatchObject({ chunks: 1, salt: f.salt, size: f.size, burn: false });
  });

  it('validates the create request', async () => {
    const f = await seal();
    expect((await create(createReq(f), env, ctx, 'bad', opts())).status).toBe(400);
    expect((await start(f, { 'X-Ashlink-Expires': '999' })).status).toBe(400);
    expect((await start(f, { 'X-Ashlink-Burn': 'yes' })).status).toBe(400);
    expect((await start(f, { 'X-Ashlink-Claim': 'nope' })).status).toBe(400);
    expect((await start(f, { 'X-Ashlink-Salt': 'x' })).status).toBe(400);
    expect((await start(f, { 'X-Ashlink-Chunks': '0' })).status).toBe(400);
    expect((await start(f, { 'X-Ashlink-Chunks': '14' })).status).toBe(400);
    expect((await start(f, { 'X-Ashlink-Bytes': String(MAX_UPLOAD_BYTES + 1), 'X-Ashlink-Chunks': '13' })).status).toBe(413);
    // 2 chunks declared but only one chunk's worth of bytes
    expect((await start(f, { 'X-Ashlink-Chunks': '2' })).status).toBe(400);
    expect((await start(f, { Origin: 'https://evil.example' })).status).toBe(403);
  });

  it('caps files over 20 MB at one day', async () => {
    const f = await seal();
    const big = { 'X-Ashlink-Chunks': '4', 'X-Ashlink-Bytes': String(3 * (CHUNK_PLAIN + CHUNK_OVERHEAD) + 1000) };
    expect((await start(f, { ...big, 'X-Ashlink-Expires': '604800' })).status).toBe(400);
    expect((await start(f, { ...big, 'X-Ashlink-Expires': '86400' })).status).toBe(201);
  });

  it('checks chunk auth, index, size and duplicates', async () => {
    const f = await seal();
    const { deleteToken } = (await (await start(f)).json()) as { deleteToken: string };
    const c = f.chunks[0]!;
    const put = (i: string, token = deleteToken, body = c) => putChunk(chunkReq(f.id, Number(i) || 0, token, body), env, ctx, f.id, i, opts());
    expect((await put('0', 'A'.repeat(22))).status).toBe(403);
    expect((await put('1')).status).toBe(400); // only one chunk declared
    expect((await put('x')).status).toBe(400);
    const bigger = new Uint8Array(c.length + 10);
    expect((await put('0', deleteToken, bigger)).status).toBe(409); // over the declared total
    expect((await put('0')).status).toBe(204);
    expect((await put('0')).status).toBe(204); // retry of a stored chunk is fine
  });

  it('treats a repeated chunk PUT as success (lost response retry)', async () => {
    const f = await seal();
    const { deleteToken } = (await (await start(f)).json()) as { deleteToken: string };
    const put = () => putChunk(chunkReq(f.id, 0, deleteToken, f.chunks[0]!), env, ctx, f.id, '0', opts());
    expect((await put()).status).toBe(204);
    expect((await put()).status).toBe(204);
    expect(env.FILES.size()).toBe(1);
  });

  it('a failed KV put leaves the file unfinished and retryable', async () => {
    const f = await seal();
    const { deleteToken } = (await (await start(f)).json()) as { deleteToken: string };
    const realPut = env.FILES.put;
    (env.FILES as { put: unknown }).put = async () => { throw new Error('KV 429'); };
    expect((await putChunk(chunkReq(f.id, 0, deleteToken, f.chunks[0]!), env, ctx, f.id, '0', opts())).status).toBe(503);
    expect((await metaOf(f)).status).toBe(503);
    (env.FILES as { put: unknown }).put = realPut;
    expect((await putChunk(chunkReq(f.id, 0, deleteToken, f.chunks[0]!), env, ctx, f.id, '0', opts())).status).toBe(204);
    expect((await metaOf(f)).status).toBe(200);
  });

  it('unfinished uploads stop holding storage after the deadline', async () => {
    const items = await Promise.all([seal(), seal()]);
    limits.storageBytes = items[0]!.size;
    expect((await start(items[0]!)).status).toBe(201);
    expect((await start(items[1]!, { 'CF-Connecting-IP': '192.0.2.9' })).status).toBe(507);
    now += 1801;
    expect((await start(items[1]!, { 'CF-Connecting-IP': '192.0.2.9' })).status).toBe(201);
  });

  it('refuses to overwrite an existing id', async () => {
    const f = await seal();
    expect((await start(f)).status).toBe(201);
    expect((await start(f)).status).toBe(409);
  });

  it('rate-limits new uploads per IP', async () => {
    for (let i = 0; i < limits.uploadsPerHour; i++) expect((await start(await seal())).status).toBe(201);
    const res = await start(await seal());
    expect(res.status).toBe(429);
    expect(Number(res.headers.get('Retry-After'))).toBeGreaterThan(0);
    expect((await start(await seal(), { 'CF-Connecting-IP': '198.51.100.1' })).status).toBe(201);
  });

  it('enforces the daily MB quota per IP', async () => {
    limits.uploadMBPerIpDay = 2; // each small file counts as 1 MB (rounded up)
    expect((await start(await seal())).status).toBe(201);
    expect((await start(await seal())).status).toBe(201);
    expect((await start(await seal())).status).toBe(429);
    expect((await start(await seal(), { 'CF-Connecting-IP': '198.51.100.1' })).status).toBe(201);
    now += 86400;
    expect((await start(await seal())).status).toBe(201);
  });

  it('enforces the global daily KV write cap', async () => {
    limits.kvWritesPerDay = 2;
    await upload(await seal());
    await upload(await seal(), { 'CF-Connecting-IP': '198.51.100.2' });
    const res = await start(await seal(), { 'CF-Connecting-IP': '198.51.100.3' });
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ error: 'daily_cap' });
  });

  it('enforces the storage budget atomically across parallel uploads', async () => {
    const items = await Promise.all(Array.from({ length: 5 }, () => seal()));
    limits.storageBytes = items[0]!.size * 2;
    const res = await Promise.all(items.map((f, i) => start(f, { 'CF-Connecting-IP': `192.0.2.${i}` })));
    expect(res.filter((r) => r.status === 201)).toHaveLength(2);
    const full = res.filter((r) => r.status === 507);
    expect(full).toHaveLength(3);
    expect(await full[0]!.json()).toEqual({ error: 'storage_full' });
  });
});

describe('download', () => {
  it('returns the exact ciphertext, which decrypts in the client (multi-chunk)', async () => {
    const data = new Uint8Array(9 * 1024 * 1024).map((_, i) => i % 251);
    const f = await seal(data);
    expect(f.chunks.length).toBe(2);
    await upload(f);
    const got = await download(f);
    const out = await decryptFile({ salt: f.salt, chunks: got }, f.id, f.key);
    expect(Buffer.from(out.bytes).equals(Buffer.from(data))).toBe(true);
  });

  it('needs the claim derived from the key: the id alone cannot open or burn', async () => {
    const f = await seal();
    await upload(f, { 'X-Ashlink-Burn': '1' });
    for (const c of [await claimToken(newLinkKey()), '', 'short']) expect((await openIt(f, c)).status).toBe(404);
    expect((await metaOf(f)).status).toBe(200); // still unburned
    await download(f);
  });

  it('serves non-burn chunks on the claim, so two people can download at once', async () => {
    const f = await seal();
    await upload(f);
    expect(await (await openIt(f)).json()).toMatchObject({ ticket: null });
    expect((await chunk(f, 0, null)).status).toBe(200);
    const bad = getChunk(getReq(`/api/files/${f.id}/chunks/0`, { 'X-Ashlink-Claim': await claimToken(newLinkKey()) }), env, ctx, f.id, '0', opts());
    expect((await bad).status).toBe(404);
  });

  it('needs a valid ticket for every chunk of a burn link', async () => {
    const f = await seal();
    await upload(f, { 'X-Ashlink-Burn': '1' });
    expect((await chunk(f, 0, null)).status).toBe(404); // claim alone is not enough for burn links
    expect((await chunk(f, 0, 'A'.repeat(22))).status).toBe(404);
    const { ticket } = (await (await openIt(f)).json()) as { ticket: string };
    expect((await chunk(f, 0, ticket)).status).toBe(200);
    now += limits.ticketSeconds + 1;
    expect((await chunk(f, 0, ticket)).status).toBe(404);
  });

  it('keeps non-burn files readable until they expire', async () => {
    const f = await seal();
    await upload(f);
    await download(f);
    await download(f);
    now += 3601;
    expect((await metaOf(f)).status).toBe(404);
    expect((await openIt(f)).status).toBe(404);
  });

  it('a burn link survives a lost last chunk until the receiver acks', async () => {
    const f = await seal(new Uint8Array(9 * 1024 * 1024));
    await upload(f, { 'X-Ashlink-Burn': '1' });
    const { ticket } = (await (await openIt(f)).json()) as { ticket: string };
    expect((await chunk(f, 1, ticket)).status).toBe(200);
    expect((await chunk(f, 1, ticket)).status).toBe(200); // retry works
    expect((await chunk(f, 0, ticket)).status).toBe(200);
    expect(env.FILES.size()).toBe(2);
    expect((await ackIt(f, ticket)).status).toBe(204);
    await Promise.all(pending);
    expect(env.FILES.size()).toBe(0);
    expect((await ackIt(f, ticket)).status).toBe(404);
  });

  it('after a chunk was served, an expired lease does not reopen the link', async () => {
    const f = await seal();
    await upload(f, { 'X-Ashlink-Burn': '1' });
    const { ticket } = (await (await openIt(f)).json()) as { ticket: string };
    expect((await chunk(f, 0, ticket)).status).toBe(200);
    now += limits.ticketSeconds * 3;
    expect((await openIt(f)).status).toBe(410);
  });

  it('slides the ticket while a slow download is active', async () => {
    const f = await seal(new Uint8Array(9 * 1024 * 1024));
    await upload(f, { 'X-Ashlink-Burn': '1' });
    const { ticket } = (await (await openIt(f)).json()) as { ticket: string };
    expect((await chunk(f, 0, ticket)).status).toBe(200);
    now += limits.ticketSeconds - 10;
    expect((await chunk(f, 0, ticket)).status).toBe(200);
    now += limits.ticketSeconds - 10;
    expect((await chunk(f, 1, ticket)).status).toBe(200);
  });

  it('with a password, the claim needs the password: a wrong one cannot open or burn', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const sealed = await encryptFile({ name: 'p', type: '', bytes: new TextEncoder().encode('pw') }, id, key, 'right');
    const size = sealed.chunks.reduce((n, c) => n + c.length, 0);
    const f = { id, key, ...sealed, size, claim: await claimToken(key, sealed.salt, 'right') };
    await upload(f, { 'X-Ashlink-Burn': '1' });
    expect((await openIt(f, await claimToken(key, sealed.salt, 'wrong'))).status).toBe(404);
    expect((await openIt(f, await claimToken(key))).status).toBe(404);
    await download(f);
  });

  it('burns after the receiver acks and deletes every chunk and deletes every chunk', async () => {
    const data = new Uint8Array(9 * 1024 * 1024);
    const f = await seal(data);
    await upload(f, { 'X-Ashlink-Burn': '1' });
    expect(env.FILES.size()).toBe(2);
    await download(f);
    await Promise.all(pending);
    expect(env.FILES.size()).toBe(0);
    expect((await metaOf(f)).status).toBe(410);
    expect((await openIt(f)).status).toBe(410);
  });

  it('lets exactly one of several simultaneous opens win a burn link', async () => {
    const f = await seal();
    await upload(f, { 'X-Ashlink-Burn': '1' });
    const results = await Promise.all(
      Array.from({ length: 6 }, (_, i) => open(postReq(`/api/files/${f.id}/open`, { 'X-Ashlink-Claim': f.claim, 'CF-Connecting-IP': `192.0.2.${i}` }), env, ctx, f.id, opts())),
    );
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    expect(results.filter((r) => r.status === 410)).toHaveLength(5);
  });

  it('does not burn a link when KV fails; the ticket allows a retry', async () => {
    const f = await seal();
    await upload(f, { 'X-Ashlink-Burn': '1' });
    const { ticket } = (await (await openIt(f)).json()) as { ticket: string };
    const realGet = env.FILES.get;
    (env.FILES as { get: unknown }).get = async () => {
      throw new Error('KV 500');
    };
    expect((await chunk(f, 0, ticket)).status).toBe(503);
    (env.FILES as { get: unknown }).get = realGet;
    expect((await chunk(f, 0, ticket)).status).toBe(200);
  });

  it('treats an abandoned burn claim as a lease that expires', async () => {
    const f = await seal();
    await upload(f, { 'X-Ashlink-Burn': '1' });
    expect((await openIt(f)).status).toBe(200); // claimer vanishes
    expect((await openIt(f)).status).toBe(410);
    now += limits.ticketSeconds + 1;
    expect((await metaOf(f)).status).toBe(200);
    await download(f);
    expect((await openIt(f)).status).toBe(410);
  });

  it('rate-limits reads per IP', async () => {
    const f = await seal();
    limits.readsPerHour = 3;
    for (let i = 0; i < 3; i++) expect((await metaOf(f)).status).toBe(404);
    expect((await metaOf(f)).status).toBe(429);
    now += 3600;
    expect((await metaOf(f)).status).toBe(404);
  });
});

describe('revoke', () => {
  it('needs the delete token and removes every chunk', async () => {
    const f = await seal(new Uint8Array(9 * 1024 * 1024));
    const deleteToken = await upload(f);
    const del = (id: string, token: string, origin?: string) =>
      revoke(
        new Request(`${ORIGIN}/api/files/${id}`, { method: 'DELETE', headers: { 'X-Ashlink-Delete-Token': token, ...(origin ? { Origin: origin } : {}) } }),
        env,
        ctx,
        id,
        opts(),
      );
    expect((await del(f.id, 'A'.repeat(22))).status).toBe(403);
    expect((await del(f.id, 'nope')).status).toBe(403);
    expect((await del(newFileId(), deleteToken)).status).toBe(403); // no existence oracle
    expect((await del(f.id, deleteToken, 'https://evil.example')).status).toBe(403);
    expect((await del(f.id, deleteToken)).status).toBe(204);
    expect(env.FILES.size()).toBe(0);
    expect((await metaOf(f)).status).toBe(404);
  });
});

describe('hardening', () => {
  it('groups IPv6 addresses by /64 for rate limits', () => {
    expect(ipBucket('2001:db8:1:2:aaaa::1')).toBe('2001:db8:1:2::/64');
    expect(ipBucket('2001:db8:1:2:ffff:ffff:ffff:ffff')).toBe('2001:db8:1:2::/64');
    expect(ipBucket('2001:db8::1')).toBe('2001:db8:0:0::/64');
    expect(ipBucket('203.0.113.7')).toBe('203.0.113.7');
  });

  it('fails closed without RL_SALT', async () => {
    env.RL_SALT = '';
    await expect(start(await seal())).rejects.toThrow('RL_SALT');
  });
});
