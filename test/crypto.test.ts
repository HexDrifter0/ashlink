import { describe, expect, it } from 'vitest';
import {
  DecryptError,
  buildLink,
  claimToken,
  decryptFile,
  encryptFile,
  fromBase64Url,
  newFileId,
  newLinkKey,
  paddedLength,
  parseLink,
  safeFileName,
  toBase64Url,
} from '../src/crypto';

const bytes = (s: string) => new TextEncoder().encode(s);
const file = (content = 'top secret plans', name = 'plans.txt', type = 'text/plain') => ({ name, type, bytes: bytes(content) });

describe('encrypt / decrypt', () => {
  it('round-trips content, name and type', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const blob = await encryptFile(file(), id, key);
    const out = await decryptFile(blob, id, key);
    expect(new TextDecoder().decode(out.bytes)).toBe('top secret plans');
    expect(out.name).toBe('plans.txt');
    expect(out.type).toBe('text/plain');
    expect(out.size).toBe(16);
  });

  it('never puts the plaintext or the file name in the blob', async () => {
    const id = newFileId();
    const blob = await encryptFile(file('VERY-RECOGNISABLE-CONTENT', 'secret-name.pdf'), id, newLinkKey());
    const asText = new TextDecoder('latin1').decode(blob);
    expect(asText).not.toContain('VERY-RECOGNISABLE');
    expect(asText).not.toContain('secret-name');
  });

  it('uses a fresh salt and IV every time', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const a = await encryptFile(file(), id, key);
    const b = await encryptFile(file(), id, key);
    expect(toBase64Url(a.slice(0, 32))).not.toBe(toBase64Url(b.slice(0, 32)));
  });

  it('rejects the wrong key', async () => {
    const id = newFileId();
    const blob = await encryptFile(file(), id, newLinkKey());
    await expect(decryptFile(blob, id, newLinkKey())).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects any flipped bit (GCM authentication)', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const blob = await encryptFile(file(), id, key);
    for (const pos of [5, 20, 33, blob.length - 1, Math.floor(blob.length / 2)]) {
      const tampered = blob.slice();
      tampered[pos]! ^= 0x01;
      await expect(decryptFile(tampered, id, key)).rejects.toBeInstanceOf(DecryptError);
    }
  });

  it('rejects a truncated blob', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const blob = await encryptFile(file(), id, key);
    await expect(decryptFile(blob.slice(0, blob.length - 10), id, key)).rejects.toBeInstanceOf(DecryptError);
    await expect(decryptFile(blob.slice(0, 20), id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('binds the blob to its file id (no swapping blobs between links)', async () => {
    const key = newLinkKey();
    const blob = await encryptFile(file(), newFileId(), key);
    await expect(decryptFile(blob, newFileId(), key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects a blob with the wrong magic bytes', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const blob = await encryptFile(file(), id, key);
    blob[0] = 0x00;
    await expect(decryptFile(blob, id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('handles empty and binary files', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const empty = await decryptFile(await encryptFile({ name: 'e', type: '', bytes: new Uint8Array(0) }, id, key), id, key);
    expect(empty.bytes.length).toBe(0);
    const bin = new Uint8Array(70_000).map((_, i) => (i * 131 + 7) % 256);
    const out = await decryptFile(await encryptFile({ name: 'b.bin', type: 'application/octet-stream', bytes: bin }, id, key), id, key);
    expect(Buffer.from(out.bytes).equals(Buffer.from(bin))).toBe(true);
  });

  it('keeps unicode file names', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const out = await decryptFile(await encryptFile(file('x', 'año—informe 📁.txt'), id, key), id, key);
    expect(out.name).toBe('año—informe 📁.txt');
  });
});

describe('password layer', () => {
  it('round-trips with the right password', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const blob = await encryptFile(file(), id, key, 'correct horse');
    const out = await decryptFile(blob, id, key, 'correct horse');
    expect(new TextDecoder().decode(out.bytes)).toBe('top secret plans');
  });

  it('fails with a wrong or missing password, even with the right link key', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const blob = await encryptFile(file(), id, key, 'correct horse');
    await expect(decryptFile(blob, id, key, 'wrong horse')).rejects.toBeInstanceOf(DecryptError);
    await expect(decryptFile(blob, id, key)).rejects.toBeInstanceOf(DecryptError);
  });

  it('fails with the right password but the wrong link key', async () => {
    const id = newFileId();
    const blob = await encryptFile(file(), id, newLinkKey(), 'pw');
    await expect(decryptFile(blob, id, newLinkKey(), 'pw')).rejects.toBeInstanceOf(DecryptError);
  });

  it('normalises unicode passwords (NFC vs NFD)', async () => {
    const id = newFileId();
    const key = newLinkKey();
    const blob = await encryptFile(file(), id, key, 'contrase\u00f1a');
    const out = await decryptFile(blob, id, key, 'contrasen\u0303a');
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
    expect(paddedLength(65536)).toBe(65536);
    expect(paddedLength(65537)).toBe(131072);
    expect(paddedLength(1024 * 1024 + 1)).toBe(2 * 1024 * 1024);
    const id = newFileId();
    const key = newLinkKey();
    const small = await encryptFile(file('a'), id, key);
    const bigger = await encryptFile(file('a'.repeat(30_000)), id, key);
    expect(small.length).toBe(bigger.length);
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
