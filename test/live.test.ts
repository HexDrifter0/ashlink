// End-to-end checks against a running deployment.
// Skipped unless ASHLINK_URL is set, e.g.
//   ASHLINK_URL=https://ashlink.pages.dev npx vitest run test/live.test.ts
import { describe, expect, it } from 'vitest';
import { claimToken, decryptFile, DecryptError, encryptFile, newFileId, newLinkKey } from '../src/crypto';

const BASE = process.env.ASHLINK_URL;
const live = BASE ? describe : describe.skip;

async function seal(bytes: Uint8Array, password?: string) {
  const id = newFileId();
  const key = newLinkKey();
  const sealed = await encryptFile({ name: 'live.bin', type: '', bytes }, id, key, password);
  return { id, key, ...sealed, claim: await claimToken(key, sealed.salt, password), size: sealed.chunks.reduce((n, c) => n + c.length, 0) };
}
type Sealed = Awaited<ReturnType<typeof seal>>;

async function create(f: Sealed, burn: boolean, extra: Record<string, string> = {}) {
  return fetch(`${BASE}/api/files/${f.id}`, {
    method: 'POST',
    headers: {
      'X-Ashlink-Expires': '600',
      'X-Ashlink-Burn': burn ? '1' : '0',
      'X-Ashlink-Claim': f.claim,
      'X-Ashlink-Salt': f.salt,
      'X-Ashlink-Chunks': String(f.chunks.length),
      'X-Ashlink-Bytes': String(f.size),
      ...extra,
    },
  });
}

async function upload(f: Sealed, burn: boolean) {
  const res = await create(f, burn);
  expect(res.status).toBe(201);
  const { deleteToken } = (await res.json()) as { deleteToken: string };
  for (let i = 0; i < f.chunks.length; i++) {
    const r = await fetch(`${BASE}/api/files/${f.id}/chunks/${i}`, { method: 'PUT', body: f.chunks[i], headers: { 'X-Ashlink-Delete-Token': deleteToken } });
    expect(r.status).toBe(204);
  }
  return deleteToken;
}

const openIt = (f: Sealed, claim = f.claim) => fetch(`${BASE}/api/files/${f.id}/open`, { method: 'POST', headers: { 'X-Ashlink-Claim': claim } });

async function fetchChunk(f: Sealed, i: number, ticket: string | null) {
  for (let attempt = 0; ; attempt++) {
    const r = await fetch(`${BASE}/api/files/${f.id}/chunks/${i}`, { headers: ticket ? { 'X-Ashlink-Ticket': ticket } : { 'X-Ashlink-Claim': f.claim } });
    if (r.status !== 503 || attempt > 6) return r; // KV may need a moment to propagate
    await new Promise((res) => setTimeout(res, 2000));
  }
}

async function download(f: Sealed) {
  const o = await openIt(f);
  expect(o.status).toBe(200);
  const { ticket, chunks } = (await o.json()) as { ticket: string | null; chunks: number };
  const out = [];
  for (let i = 0; i < chunks; i++) {
    const r = await fetchChunk(f, i, ticket);
    expect(r.status).toBe(200);
    out.push(new Uint8Array(await r.arrayBuffer()));
  }
  if (ticket) expect((await fetch(`${BASE}/api/files/${f.id}/ack`, { method: 'POST', headers: { 'X-Ashlink-Ticket': ticket } })).status).toBe(204);
  return out;
}

live('live deployment', () => {
  it('serves the app with security headers', async () => {
    const res = await fetch(`${BASE}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toContain("script-src 'self'");
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect((await fetch(`${BASE}/f/${newFileId()}`)).status).toBe(200);
  });

  it('round-trips a multi-chunk file (9 MB, 2 chunks)', async () => {
    const data = new Uint8Array(9 * 1024 * 1024).map((_, i) => (i * 7) % 256);
    const f = await seal(data);
    expect(f.chunks.length).toBe(2);
    await upload(f, false);
    const out = await decryptFile({ salt: f.salt, chunks: await download(f) }, f.id, f.key);
    expect(Buffer.from(out.bytes).equals(Buffer.from(data))).toBe(true);
  });

  it('burn-after-read with password: id alone fails, one download, then 410', async () => {
    const f = await seal(new TextEncoder().encode('burn me'), 'pw-123');
    await upload(f, true);
    expect((await openIt(f, await claimToken(newLinkKey()))).status).toBe(404);
    expect((await openIt(f, await claimToken(f.key, f.salt, 'wrong'))).status).toBe(404);
    const chunks = await download(f);
    await expect(decryptFile({ salt: f.salt, chunks }, f.id, f.key, 'wrong')).rejects.toBeInstanceOf(DecryptError);
    expect(new TextDecoder().decode((await decryptFile({ salt: f.salt, chunks }, f.id, f.key, 'pw-123')).bytes)).toBe('burn me');
    expect((await openIt(f)).status).toBe(410);
    expect((await fetch(`${BASE}/api/files/${f.id}/meta`)).status).toBe(410);
  });

  it('racing opens of a burn link: exactly one wins', async () => {
    const f = await seal(new TextEncoder().encode('race'));
    await upload(f, true);
    const results = await Promise.all(Array.from({ length: 5 }, () => openIt(f)));
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
  });

  it('tampered ciphertext is rejected by the client', async () => {
    const f = await seal(new TextEncoder().encode('tamper'));
    f.chunks[0]![f.chunks[0]!.length - 5]! ^= 0xff;
    await upload(f, false);
    await expect(decryptFile({ salt: f.salt, chunks: await download(f) }, f.id, f.key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('revoke deletes the file', async () => {
    const f = await seal(new TextEncoder().encode('revoke'));
    const token = await upload(f, false);
    expect((await fetch(`${BASE}/api/files/${f.id}`, { method: 'DELETE', headers: { 'X-Ashlink-Delete-Token': token } })).status).toBe(204);
    expect((await openIt(f)).status).toBe(404);
  });

  it('rejects cross-origin writes, long expiry on big files, and junk', async () => {
    const f = await seal(new TextEncoder().encode('x'));
    expect((await create(f, false, { Origin: 'https://evil.example' })).status).toBe(403);
    expect((await create(f, false, { 'X-Ashlink-Expires': '604800', 'X-Ashlink-Chunks': '4', 'X-Ashlink-Bytes': String(3 * (8 * 1024 * 1024 + 28) + 1000) })).status).toBe(400);
    expect((await fetch(`${BASE}/api/files/not-an-id/meta`)).status).toBe(400);
    expect((await fetch(`${BASE}/api/files/${newFileId()}/meta`)).status).toBe(404);
  });
});
