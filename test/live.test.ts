// End-to-end checks against a running deployment.
// Skipped unless ASHLINK_URL is set, e.g.
//   ASHLINK_URL=https://ashlink.pages.dev npx vitest run test/live.test.ts
import { describe, expect, it } from 'vitest';
import { claimToken, decryptFile, DecryptError, encryptFile, newFileId, newLinkKey } from '../src/crypto';

const BASE = process.env.ASHLINK_URL;
const live = BASE ? describe : describe.skip;

const claims = new Map<string, string>();
async function put(id: string, blob: Uint8Array<ArrayBuffer>, burn: boolean, expires = 600) {
  return fetch(`${BASE}/api/files/${id}`, {
    method: 'PUT',
    body: blob,
    headers: {
      'Content-Type': 'application/octet-stream',
      'X-Ashlink-Expires': String(expires),
      'X-Ashlink-Burn': burn ? '1' : '0',
      'X-Ashlink-Claim': claims.get(id) ?? 'A'.repeat(43),
    },
  });
}
const get = (id: string, claim?: string) =>
  fetch(`${BASE}/api/files/${id}`, { headers: { 'X-Ashlink-Claim': claim ?? claims.get(id) ?? 'A'.repeat(43) } });

async function seal(content: string, password?: string) {
  const id = newFileId();
  const key = newLinkKey();
  const blob = await encryptFile({ name: 'live.txt', type: 'text/plain', bytes: new TextEncoder().encode(content) }, id, key, password);
  claims.set(id, await claimToken(key));
  return { id, key, blob };
}

live('live deployment', () => {
  it('serves the app with security headers', async () => {
    const res = await fetch(`${BASE}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toContain("script-src 'self'");
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    const link = await fetch(`${BASE}/f/${newFileId()}`);
    expect(link.status).toBe(200); // SPA route for receive links
  });

  it('round-trips a file and the server never sees the key', async () => {
    const { id, key, blob } = await seal('live round trip');
    const up = await put(id, blob, false);
    expect(up.status).toBe(201);
    const res = await get(id);
    expect(res.status).toBe(200);
    const out = await decryptFile(new Uint8Array(await res.arrayBuffer()), id, key);
    expect(new TextDecoder().decode(out.bytes)).toBe('live round trip');
  });

  it('burn-after-read: one download, then 410', async () => {
    const { id, key, blob } = await seal('burn me', 'pw-123');
    expect((await put(id, blob, true)).status).toBe(201);
    const meta = await fetch(`${BASE}/api/files/${id}/meta`);
    expect(await meta.json()).toMatchObject({ burn: true });
    const first = await get(id);
    expect(first.status).toBe(200);
    const bytes = new Uint8Array(await first.arrayBuffer());
    await expect(decryptFile(bytes, id, key, 'wrong')).rejects.toBeInstanceOf(DecryptError);
    expect(new TextDecoder().decode((await decryptFile(bytes, id, key, 'pw-123')).bytes)).toBe('burn me');
    expect((await get(id)).status).toBe(410);
  });

  it('racing downloads of a burn link: exactly one wins', async () => {
    const { id, blob } = await seal('race');
    expect((await put(id, blob, true)).status).toBe(201);
    const results = await Promise.all(Array.from({ length: 5 }, () => get(id)));
    const ok = results.filter((r) => r.status === 200).length;
    expect(ok).toBe(1);
  });

  it('tampered ciphertext is rejected by the client', async () => {
    const { id, key, blob } = await seal('tamper');
    blob[blob.length - 5]! ^= 0xff;
    expect((await put(id, blob, false)).status).toBe(201);
    const res = await get(id);
    await expect(decryptFile(new Uint8Array(await res.arrayBuffer()), id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects cross-origin writes and junk', async () => {
    const { id, blob } = await seal('x');
    const evil = await fetch(`${BASE}/api/files/${id}`, {
      method: 'PUT',
      body: blob,
      headers: { Origin: 'https://evil.example', 'X-Ashlink-Expires': '600', 'X-Ashlink-Burn': '0', 'X-Ashlink-Claim': 'A'.repeat(43) },
    });
    expect(evil.status).toBe(403);
    expect((await put(newFileId(), new Uint8Array(100), false)).status).toBe(400);
    expect((await fetch(`${BASE}/api/files/not-an-id`)).status).toBe(400);
    expect((await fetch(`${BASE}/api/files/${newFileId()}`)).status).toBe(404);
  });
});
