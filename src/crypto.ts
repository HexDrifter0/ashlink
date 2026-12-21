// Ashlink crypto. Everything here runs in the browser; the server never sees
// the key, the password, the file name or the file contents.
//
// Format v2 (chunked):
//   plaintext stream = u32 header length | header JSON {v,n,t,s} | file bytes | zero padding
//   The stream is padded to a size bucket, then cut into CHUNK_PLAIN-sized chunks.
//   Each chunk on the wire: iv (12) | AES-256-GCM ciphertext + tag (16)
//   AAD per chunk = "ASH2" || file id || u32 index || u32 total
//   so chunks cannot be reordered, swapped between files, dropped or added.
//
// Key schedule:
//   linkKey  = 32 random bytes, stored only in the URL fragment (#...)
//   salt     = 16 random bytes per file (public, stored with the metadata)
//   pwBits   = PBKDF2-SHA256(password, salt, 600k iterations)    (optional)
//   fileKey  = HKDF-SHA256(ikm = linkKey [|| pwBits], salt, info)
//   Every chunk gets a fresh random 96-bit IV; at most a few dozen chunks per key.

import { CHUNK_OVERHEAD, CHUNK_PLAIN, MAGIC, ID_PATTERN, KEY_PATTERN, MAX_CHUNKS, MAX_FILE_BYTES } from './shared';

export const PBKDF2_ITERATIONS = 600_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const INFO = new TextEncoder().encode('ashlink/v2/file-key');

export class DecryptError extends Error {
  constructor(message = 'Could not decrypt: wrong password or damaged link') {
    super(message);
    this.name = 'DecryptError';
  }
}

export interface FileHeader {
  /** File name, as the sender had it. */
  name: string;
  /** MIME type reported by the sender's browser (untrusted on the receiving side). */
  type: string;
  /** Real size in bytes, used to strip the padding. */
  size: number;
}

export interface DecryptedFile extends FileHeader {
  bytes: Uint8Array<ArrayBuffer>;
}

// ---------------------------------------------------------------- encoding

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new DecryptError('Malformed link');
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function newFileId(): string {
  return toBase64Url(randomBytes(16));
}

export function newLinkKey(): string {
  return toBase64Url(randomBytes(KEY_BYTES));
}

// ---------------------------------------------------------------- padding

/** Size buckets: 64 KiB steps up to 1 MiB, then 1 MiB steps. */
export function paddedLength(length: number): number {
  const step = length <= 1024 * 1024 ? 64 * 1024 : 1024 * 1024;
  return Math.max(step, Math.ceil(length / step) * step);
}

// ---------------------------------------------------------------- keys

/** linkKey || PBKDF2(password, salt). */
async function withPassword(linkKey: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, password: string): Promise<Uint8Array<ArrayBuffer>> {
  const pwKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  const pwBits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS }, pwKey, 256));
  const ikm = new Uint8Array(linkKey.length + pwBits.length);
  ikm.set(linkKey, 0);
  ikm.set(pwBits, linkKey.length);
  return ikm;
}

async function deriveFileKey(linkKey: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, password?: string): Promise<CryptoKey> {
  if (linkKey.length !== KEY_BYTES) throw new DecryptError('Malformed link');
  const ikm = password ? await withPassword(linkKey, salt, password) : linkKey;
  const hkdf = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: INFO },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function aadFor(id: string, index: number, total: number): Uint8Array<ArrayBuffer> {
  if (!ID_PATTERN.test(id)) throw new Error('Invalid file id');
  const idBytes = new TextEncoder().encode(id);
  const aad = new Uint8Array(MAGIC.length + idBytes.length + 8);
  aad.set(MAGIC, 0);
  aad.set(idBytes, MAGIC.length);
  const view = new DataView(aad.buffer);
  view.setUint32(MAGIC.length + idBytes.length, index);
  view.setUint32(MAGIC.length + idBytes.length + 4, total);
  return aad;
}

// ---------------------------------------------------------------- encrypt (streaming)

/** Anything that can hand out byte ranges: a File/Blob in the browser, a buffer in tests. */
export interface Source {
  name: string;
  type: string;
  size: number;
  read(start: number, end: number): Promise<Uint8Array>;
}

export function sourceFromBytes(name: string, type: string, bytes: Uint8Array): Source {
  return { name, type, size: bytes.length, read: async (a, b) => bytes.subarray(a, b) };
}

export interface Sealer {
  salt: string;
  chunks: number;
  /** Total bytes the server will store (padded stream + per-chunk IV and tag). */
  cipherBytes: number;
  /** Encrypts chunk i. Only one chunk is held in memory at a time. */
  seal(index: number): Promise<Uint8Array<ArrayBuffer>>;
}

export async function createSealer(src: Source, id: string, linkKeyText: string, password?: string): Promise<Sealer> {
  if (!KEY_PATTERN.test(linkKeyText)) throw new Error('Invalid key');
  aadFor(id, 0, 1); // validates the id
  const header = new TextEncoder().encode(JSON.stringify({ v: 2, n: src.name.slice(0, 255), t: src.type.slice(0, 127), s: src.size }));
  const prefix = new Uint8Array(4 + header.length);
  new DataView(prefix.buffer).setUint32(0, header.length);
  prefix.set(header, 4);

  const streamLength = paddedLength(prefix.length + src.size);
  const chunks = Math.ceil(streamLength / CHUNK_PLAIN);
  if (src.size > MAX_FILE_BYTES || chunks > MAX_CHUNKS) throw new Error('File too large');
  const saltBytes = randomBytes(SALT_BYTES);
  const key = await deriveFileKey(fromBase64Url(linkKeyText), saltBytes, password);

  return {
    salt: toBase64Url(saltBytes),
    chunks,
    cipherBytes: streamLength + chunks * CHUNK_OVERHEAD,
    async seal(index) {
      if (!Number.isInteger(index) || index < 0 || index >= chunks) throw new Error('Bad chunk index');
      const from = index * CHUNK_PLAIN;
      const to = Math.min(streamLength, from + CHUNK_PLAIN);
      const plain = new Uint8Array(to - from); // zero-filled: anything past the file is padding
      // part of the prefix that falls in this chunk
      if (from < prefix.length) plain.set(prefix.subarray(from, Math.min(prefix.length, to)), 0);
      // part of the file that falls in this chunk
      const fileFrom = Math.max(0, from - prefix.length);
      const fileTo = Math.min(src.size, to - prefix.length);
      if (fileTo > fileFrom) plain.set(await src.read(fileFrom, fileTo), fileFrom + prefix.length - from);

      const iv = randomBytes(IV_BYTES);
      const ct = new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadFor(id, index, chunks) }, key, plain),
      );
      plain.fill(0);
      const out = new Uint8Array(IV_BYTES + ct.length);
      out.set(iv, 0);
      out.set(ct, IV_BYTES);
      return out;
    },
  };
}

// ---------------------------------------------------------------- decrypt (streaming)

export interface Opener {
  /** Decrypts and authenticates chunk i. Throws DecryptError on any tampering. */
  open(index: number, wire: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>>;
}

export async function createOpener(id: string, linkKeyText: string, saltText: string, chunks: number, password?: string): Promise<Opener> {
  if (!KEY_PATTERN.test(linkKeyText)) throw new DecryptError('Malformed link');
  if (!Number.isInteger(chunks) || chunks < 1 || chunks > MAX_CHUNKS) throw new DecryptError('Damaged file');
  const salt = fromBase64Url(saltText);
  if (salt.length !== SALT_BYTES) throw new DecryptError('Damaged file');
  const key = await deriveFileKey(fromBase64Url(linkKeyText), salt, password);
  return {
    async open(index, wire) {
      if (!Number.isInteger(index) || index < 0 || index >= chunks) throw new DecryptError('Damaged file');
      if (wire.length < IV_BYTES + 16 || wire.length > CHUNK_PLAIN + CHUNK_OVERHEAD) throw new DecryptError('Damaged file');
      try {
        return new Uint8Array(
          await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: wire.subarray(0, IV_BYTES), additionalData: aadFor(id, index, chunks) },
            key,
            wire.subarray(IV_BYTES),
          ),
        );
      } catch {
        throw new DecryptError();
      }
    },
  };
}

/** Reads the header from the first decrypted chunk. */
export function parseHead(first: Uint8Array<ArrayBuffer>, chunks: number): FileHeader & { offset: number } {
  if (first.length < 4) throw new DecryptError('Damaged file');
  const headerLength = new DataView(first.buffer, first.byteOffset, first.byteLength).getUint32(0);
  if (headerLength > 4096 || 4 + headerLength > first.length) throw new DecryptError('Damaged file');
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(first.subarray(4, 4 + headerLength)));
  } catch {
    throw new DecryptError('Damaged file');
  }
  if (typeof raw !== 'object' || raw === null) throw new DecryptError('Damaged file');
  const h = raw as { v?: unknown; n?: unknown; t?: unknown; s?: unknown };
  if (h.v !== 2 || typeof h.n !== 'string' || typeof h.t !== 'string' || typeof h.s !== 'number') throw new DecryptError('Damaged file');
  const offset = 4 + headerLength;
  if (!Number.isSafeInteger(h.s) || h.s < 0 || offset + h.s > chunks * CHUNK_PLAIN) throw new DecryptError('Damaged file');
  return { name: safeFileName(h.n), type: h.t, size: h.s, offset };
}

/** Collects the real file bytes out of decrypted chunks, dropping header and padding. */
export class Assembler {
  private taken = 0;
  private stream = 0;
  readonly parts: Uint8Array<ArrayBuffer>[] = [];
  constructor(private readonly head: { size: number; offset: number }) {}
  push(plain: Uint8Array<ArrayBuffer>): void {
    const start = Math.max(0, this.head.offset - this.stream);
    const want = this.head.size - this.taken;
    const piece = plain.slice(start, Math.min(plain.length, start + want));
    if (piece.length) this.parts.push(piece);
    this.taken += piece.length;
    this.stream += plain.length;
  }
  get done(): boolean {
    return this.taken === this.head.size;
  }
}

// ---------------------------------------------------------------- whole-file helpers (tests, small files)

export async function encryptFile(
  file: { name: string; type: string; bytes: Uint8Array },
  id: string,
  linkKeyText: string,
  password?: string,
): Promise<{ salt: string; chunks: Uint8Array<ArrayBuffer>[] }> {
  const sealer = await createSealer(sourceFromBytes(file.name, file.type, file.bytes), id, linkKeyText, password);
  const chunks = [];
  for (let i = 0; i < sealer.chunks; i++) chunks.push(await sealer.seal(i));
  return { salt: sealer.salt, chunks };
}

export async function decryptFile(
  sealed: { salt: string; chunks: Uint8Array<ArrayBuffer>[] },
  id: string,
  linkKeyText: string,
  password?: string,
  expectedChunks = sealed.chunks.length,
): Promise<DecryptedFile> {
  if (sealed.chunks.length !== expectedChunks) throw new DecryptError('Damaged file');
  const opener = await createOpener(id, linkKeyText, sealed.salt, expectedChunks, password);
  let asm: Assembler | null = null;
  let head: (FileHeader & { offset: number }) | null = null;
  for (let i = 0; i < sealed.chunks.length; i++) {
    const plain = await opener.open(i, sealed.chunks[i]!);
    if (i === 0) {
      head = parseHead(plain, expectedChunks);
      asm = new Assembler(head);
    }
    asm!.push(plain);
  }
  if (!head || !asm!.done) throw new DecryptError('Damaged file');
  const bytes = new Uint8Array(head.size);
  let o = 0;
  for (const p of asm!.parts) {
    bytes.set(p, o);
    o += p.length;
  }
  return { name: head.name, type: head.type, size: head.size, bytes };
}

/** File names come from the sender: strip paths, control characters and odd dots. */
export function safeFileName(name: string): string {
  let cleaned = name
    .replace(/[\u0000-\u001f\u007f\u00ad\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]|\udb40[\udc00-\udc7f]/g, '')
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/^[. ]+/, '')
    .replace(/[. ]+$/, '')
    .trim();
  if (cleaned.length > 200) {
    const dot = cleaned.lastIndexOf('.');
    const ext = dot > 0 && cleaned.length - dot <= 16 ? cleaned.slice(dot) : '';
    cleaned = cleaned.slice(0, 200 - ext.length) + ext;
  }
  if (/^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)/i.test(cleaned)) cleaned = '_' + cleaned;
  return cleaned || 'file';
}

/**
 * Proof that a downloader holds the link key, without revealing it.
 * The server stores only SHA-256 of this, so knowing a file id alone is not
 * enough to fetch (or burn) the ciphertext.
 */
export async function claimToken(linkKeyText: string, saltText?: string, password?: string): Promise<string> {
  if (!KEY_PATTERN.test(linkKeyText)) throw new DecryptError('Malformed link');
  // With a password, the claim also depends on it: a wrong password cannot
  // even open the file on the server, so it can't burn it.
  let ikm = fromBase64Url(linkKeyText);
  if (password) {
    if (!saltText) throw new Error('Salt needed');
    ikm = await withPassword(ikm, fromBase64Url(saltText), password);
  }
  const hkdf = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode('ashlink/v1/claim') },
    hkdf,
    256,
  );
  return toBase64Url(new Uint8Array(bits));
}

// ---------------------------------------------------------------- links

export interface ParsedLink {
  id: string;
  key: string;
  hasPassword: boolean;
}

/** Link shape: https://host/f/<id>#<key>   or   #<key>~p when a password was set. */
export function buildLink(origin: string, id: string, key: string, hasPassword: boolean): string {
  return `${origin}/f/${id}#${key}${hasPassword ? '~p' : ''}`;
}

export function parseLink(pathname: string, hash: string): ParsedLink | null {
  const m = /^\/f\/([A-Za-z0-9_-]{22})\/?$/.exec(pathname);
  if (!m) return null;
  const frag = hash.startsWith('#') ? hash.slice(1) : hash;
  const [key, flag] = frag.split('~');
  if (!key || !KEY_PATTERN.test(key)) return null;
  if (flag !== undefined && flag !== 'p') return null;
  return { id: m[1]!, key, hasPassword: flag === 'p' };
}
