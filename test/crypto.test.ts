import { describe, expect, it } from 'vitest';
import {
  DecryptError,
  buildLink,
  claimToken,
  createSealer,
  decryptFile,
  encryptFile,
  fromBase64Url,
  newFileId,
  newLinkKey,
  paddedLength,
  parseLink,
  safeFileName,
  sourceFromBytes,
  toBase64Url,
} from '../src/crypto';
import { CHUNK_OVERHEAD, CHUNK_PLAIN, MAX_CHUNKS, MAX_FILE_BYTES, MAX_UPLOAD_BYTES } from '../src/shared';

const bytes = (s: string) => new TextEncoder().encode(s);
const file = (content = 'top secret plans', name = 'plans.txt', type = 'text/plain') => ({ name, type, bytes: bytes(content) });
const pattern = (n: number) => new Uint8Array(n).map((_, i) => (i * 131 + 7) % 256);
const latin = (chunks: Uint8Array[]) => chunks.map((c) => new TextDecoder('latin1').decode(c)).join('');

describe('encrypt / decrypt', () => {
  it('round-trips content, name and type', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const out = await decryptFile(await encryptFile(file(), id, key), id, key);
    expect(new TextDecoder().decode(out.bytes)).toBe('top secret plans');
    expect(out.name).toBe('plans.txt');
    expect(out.type).toBe('text/plain');
  });

  it('never puts the plaintext or the file name in the ciphertext', async () => {
    const sealed = await encryptFile(file('VERY-RECOGNISABLE-CONTENT', 'secret-name.pdf'), newFileId(), newLinkKey());
    expect(latin(sealed.chunks)).not.toContain('VERY-RECOGNISABLE');
    expect(latin(sealed.chunks)).not.toContain('secret-name');
  });

  it('uses a fresh salt and IV every time', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const a = await encryptFile(file(), id, key);
    const b = await encryptFile(file(), id, key);
    expect(a.salt).not.toBe(b.salt);
    expect(toBase64Url(a.chunks[0]!.slice(0, 12))).not.toBe(toBase64Url(b.chunks[0]!.slice(0, 12)));
  });

  it('rejects the wrong key', async () => {
    const id = newFileId();
    const sealed = await encryptFile(file(), id, newLinkKey());
    await expect(decryptFile(sealed, id, newLinkKey())).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects any flipped bit (GCM authentication)', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const sealed = await encryptFile(file(), id, key);
    const c = sealed.chunks[0]!;
    for (const pos of [0, 11, 12, 40, c.length - 1, Math.floor(c.length / 2)]) {
      const tampered = c.slice();
      tampered[pos]! ^= 0x01;
      await expect(decryptFile({ salt: sealed.salt, chunks: [tampered] }, id, key)).rejects.toBeInstanceOf(DecryptError);
    }
  });

  it('rejects a changed salt', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const sealed = await encryptFile(file(), id, key);
    await expect(decryptFile({ ...sealed, salt: toBase64Url(new Uint8Array(16)) }, id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects a truncated chunk', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const sealed = await encryptFile(file(), id, key);
    const c = sealed.chunks[0]!;
    await expect(decryptFile({ salt: sealed.salt, chunks: [c.slice(0, c.length - 10)] }, id, key)).rejects.toBeInstanceOf(DecryptError);
    await expect(decryptFile({ salt: sealed.salt, chunks: [c.slice(0, 20)] }, id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('binds the ciphertext to its file id (no swapping between links)', async () => {
    const key = newLinkKey();
    const sealed = await encryptFile(file(), newFileId(), key);
    await expect(decryptFile(sealed, newFileId(), key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('handles empty and binary files', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const empty = await decryptFile(await encryptFile({ name: 'e', type: '', bytes: new Uint8Array(0) }, id, key), id, key);
    expect(empty.bytes.length).toBe(0);
    const bin = pattern(70_000);
    const out = await decryptFile(await encryptFile({ name: 'b.bin', type: '', bytes: bin }, id, key), id, key);
    expect(Buffer.from(out.bytes).equals(Buffer.from(bin))).toBe(true);
  });

  it('keeps unicode file names', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const out = await decryptFile(await encryptFile(file('x', 'año—informe 📁.txt'), id, key), id, key);
    expect(out.name).toBe('año—informe 📁.txt');
  });
});

describe('chunks', () => {
  // 17 MiB + a bit: 3 chunks (8 + 8 + rest), header and padding spill across boundaries
  const big = pattern(17 * 1024 * 1024 + 12345);

  it('round-trips a multi-chunk file exactly', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const sealed = await encryptFile({ name: 'big.bin', type: '', bytes: big }, id, key, 'pw');
    expect(sealed.chunks.length).toBe(3);
    expect(sealed.chunks[0]!.length).toBe(CHUNK_PLAIN + CHUNK_OVERHEAD);
    expect(sealed.chunks[1]!.length).toBe(CHUNK_PLAIN + CHUNK_OVERHEAD);
    const out = await decryptFile(sealed, id, key, 'pw');
    expect(out.size).toBe(big.length);
    expect(Buffer.from(out.bytes).equals(Buffer.from(big))).toBe(true);
  });

  it('rejects reordered chunks', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const s = await encryptFile({ name: 'big.bin', type: '', bytes: big }, id, key);
    const swapped = { salt: s.salt, chunks: [s.chunks[1]!, s.chunks[0]!, s.chunks[2]!] };
    await expect(decryptFile(swapped, id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects a dropped last chunk, even if the attacker also lies about the total', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const s = await encryptFile({ name: 'big.bin', type: '', bytes: big }, id, key);
    const cut = { salt: s.salt, chunks: s.chunks.slice(0, 2) };
    await expect(decryptFile(cut, id, key, undefined, 2)).rejects.toBeInstanceOf(DecryptError);
    await expect(decryptFile(cut, id, key, undefined, 3)).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects an extra or duplicated chunk', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const s = await encryptFile({ name: 'big.bin', type: '', bytes: big }, id, key);
    const extra = { salt: s.salt, chunks: [...s.chunks, s.chunks[2]!] };
    await expect(decryptFile(extra, id, key, undefined, 4)).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects a chunk taken from another file with the same key', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const a = await encryptFile({ name: 'big.bin', type: '', bytes: big }, id, key);
    const b = await encryptFile({ name: 'big.bin', type: '', bytes: big }, id, key);
    const mixed = { salt: a.salt, chunks: [a.chunks[0]!, b.chunks[1]!, a.chunks[2]!] };
    await expect(decryptFile(mixed, id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('stays within the server limits at the maximum file size', async () => {
    let read = 0;
    const src = { name: 'max.bin', type: '', size: MAX_FILE_BYTES, read: async (a: number, b: number) => ((read += b - a), new Uint8Array(b - a)) };
    const sealer = await createSealer(src, newFileId(), newLinkKey());
    expect(sealer.chunks).toBeLessThanOrEqual(MAX_CHUNKS);
    expect(sealer.cipherBytes).toBeLessThanOrEqual(MAX_UPLOAD_BYTES);
    const last = await sealer.seal(sealer.chunks - 1);
    expect(last.length).toBeLessThanOrEqual(CHUNK_PLAIN + CHUNK_OVERHEAD);
    await expect(createSealer({ ...src, size: MAX_FILE_BYTES + 2 * 1024 * 1024 }, newFileId(), newLinkKey())).rejects.toThrow();
  });

  it('reads the source one chunk at a time', async () => {
    const ranges: Array<[number, number]> = [];
    const src = sourceFromBytes('big.bin', '', big);
    const spy = { ...src, read: (a: number, b: number) => (ranges.push([a, b]), src.read(a, b)) };
    const sealer = await createSealer(spy, newFileId(), newLinkKey());
    for (let i = 0; i < sealer.chunks; i++) await sealer.seal(i);
    for (const [a, b] of ranges) expect(b - a).toBeLessThanOrEqual(CHUNK_PLAIN);
  });
});

describe('password layer', () => {
  it('round-trips with the right password', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const out = await decryptFile(await encryptFile(file(), id, key, 'correct horse'), id, key, 'correct horse');
    expect(new TextDecoder().decode(out.bytes)).toBe('top secret plans');
  });

  it('fails with a wrong or missing password, even with the right link key', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const sealed = await encryptFile(file(), id, key, 'correct horse');
    await expect(decryptFile(sealed, id, key, 'wrong horse')).rejects.toBeInstanceOf(DecryptError);
    await expect(decryptFile(sealed, id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('fails with the right password but the wrong link key', async () => {
    const id = newFileId();
    const sealed = await encryptFile(file(), id, newLinkKey(), 'pw');
    await expect(decryptFile(sealed, id, newLinkKey(), 'pw')).rejects.toBeInstanceOf(DecryptError);
  });

  it('normalises unicode passwords (NFC vs NFD)', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const out = await decryptFile(await encryptFile(file(), id, key, 'contrase\u00f1a'), id, key, 'contrasen\u0303a');
    expect(out.name).toBe('plans.txt');
  });
});

describe('claim token', () => {
  it('is deterministic per key and different across keys', async () => {
    const k = newLinkKey();
    expect(await claimToken(k)).toBe(await claimToken(k));
    expect(await claimToken(k)).not.toBe(await claimToken(newLinkKey()));
    expect(await claimToken(k)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await claimToken(k)).not.toBe(k);
  });
});

describe('padding', () => {
  it('rounds sizes up to buckets so the server only sees a range', async () => {
    expect(paddedLength(1)).toBe(65536);
    expect(paddedLength(65537)).toBe(131072);
    expect(paddedLength(1024 * 1024 + 1)).toBe(2 * 1024 * 1024);
    const id = newFileId();
    const key = newLinkKey();
    const small = await encryptFile(file('a'), id, key);
    const bigger = await encryptFile(file('a'.repeat(30_000)), id, key);
    expect(small.chunks[0]!.length).toBe(bigger.chunks[0]!.length);
  });
});

describe('links', () => {
  it('builds and parses links, with and without password flag', () => {
    const id = newFileId();
    const key = newLinkKey();
    const plain = new URL(buildLink('https://ashlink.pages.dev', id, key, false));
    expect(parseLink(plain.pathname, plain.hash)).toEqual({ id, key, hasPassword: false });
    const pw = new URL(buildLink('https://ashlink.pages.dev', id, key, true));
    expect(parseLink(pw.pathname, pw.hash)).toEqual({ id, key, hasPassword: true });
  });

  it('keeps the key out of the path and query (only in the fragment)', () => {
    const id = newFileId();
    const key = newLinkKey();
    const url = new URL(buildLink('https://ashlink.pages.dev', id, key, false));
    expect(url.pathname + url.search).not.toContain(key);
    expect(url.hash).toBe('#' + key);
  });

  it('rejects incomplete or malformed links', () => {
    const id = newFileId();
    const key = newLinkKey();
    expect(parseLink(`/f/${id}`, '')).toBeNull();
    expect(parseLink(`/f/${id}`, '#' + key.slice(0, 40))).toBeNull();
    expect(parseLink(`/f/${id}`, `#${key}~x`)).toBeNull();
    expect(parseLink('/f/short', '#' + key)).toBeNull();
    expect(parseLink(`/x/${id}`, '#' + key)).toBeNull();
  });

  it('base64url round-trips and rejects junk', () => {
    const b = crypto.getRandomValues(new Uint8Array(33));
    expect(Buffer.from(fromBase64Url(toBase64Url(b))).equals(Buffer.from(b))).toBe(true);
    expect(() => fromBase64Url('abc$')).toThrow(DecryptError);
  });
});

describe('file names from the sender', () => {
  it('strips paths, control and bidi characters', () => {
    expect(safeFileName('../../etc/passwd')).toBe('_.._etc_passwd');
    expect(safeFileName('C:\\Windows\\evil.exe')).toBe('C__Windows_evil.exe');
    expect(safeFileName('invoice\u202Efdp.exe')).toBe('invoicefdp.exe');
    expect(safeFileName('\u0000\u0007')).toBe('file');
    expect(safeFileName('...hidden')).toBe('hidden');
    expect(safeFileName('a'.repeat(500)).length).toBe(200);
    expect(safeFileName('a'.repeat(500) + '.pdf').endsWith('.pdf')).toBe(true);
    expect(safeFileName('report.pdf. . ')).toBe('report.pdf');
    expect(safeFileName('CON.txt')).toBe('_CON.txt');
    expect(safeFileName('a\u200bb\u061cc')).toBe('abc');
  });
});
