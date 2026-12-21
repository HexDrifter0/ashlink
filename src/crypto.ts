// Ashlink crypto. Everything here runs in the browser; the server never sees
// the key, the password, the file name or the file contents.
//
// Blob layout (format v1):
//   "ASH1" (4) | salt (16) | iv (12) | AES-256-GCM ciphertext + tag
//
// Key schedule:
//   linkKey  = 32 random bytes, stored only in the URL fragment (#...)
//   pwBits   = PBKDF2-SHA256(password, salt, 600k iterations)    (optional)
//   fileKey  = HKDF-SHA256(ikm = linkKey [|| pwBits], salt, info)
//   AAD      = "ASH1" || file id   (binds the ciphertext to its link)
//
// Plaintext frame, before encryption:
//   u32 header length | header JSON {v,n,t,s} | file bytes | zero padding
// Padding rounds the size up to a bucket so the server only learns a range.

import { MAGIC, ID_PATTERN, KEY_PATTERN } from './shared';

export const PBKDF2_ITERATIONS = 600_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const HEADER_OFFSET = MAGIC.length + SALT_BYTES + IV_BYTES;
const INFO = new TextEncoder().encode('ashlink/v1/file-key');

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
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new DecryptError('Malformed link');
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

async function deriveFileKey(linkKey: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, password?: string): Promise<CryptoKey> {
  if (linkKey.length !== KEY_BYTES) throw new DecryptError('Malformed link');
  let ikm: Uint8Array<ArrayBuffer> = linkKey;
  if (password) {
    const pwKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
    const pwBits = new Uint8Array(
      await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS }, pwKey, 256),
    );
    ikm = new Uint8Array(linkKey.length + pwBits.length);
    ikm.set(linkKey, 0);
    ikm.set(pwBits, linkKey.length);
  }
  const hkdf = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: INFO },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function aadFor(id: string): Uint8Array<ArrayBuffer> {
  if (!ID_PATTERN.test(id)) throw new Error('Invalid file id');
  const idBytes = new TextEncoder().encode(id);
  const aad = new Uint8Array(MAGIC.length + idBytes.length);
  aad.set(MAGIC, 0);
  aad.set(idBytes, MAGIC.length);
  return aad;
}

// ---------------------------------------------------------------- encrypt / decrypt

export async function encryptFile(
  file: { name: string; type: string; bytes: Uint8Array },
  id: string,
  linkKeyText: string,
  password?: string,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!KEY_PATTERN.test(linkKeyText)) throw new Error('Invalid key');
  const header = new TextEncoder().encode(
    JSON.stringify({ v: 1, n: file.name.slice(0, 255), t: file.type.slice(0, 127), s: file.bytes.length }),
  );
  const used = 4 + header.length + file.bytes.length;
  const plain = new Uint8Array(paddedLength(used));
  new DataView(plain.buffer).setUint32(0, header.length);
  plain.set(header, 4);
  plain.set(file.bytes, 4 + header.length);
  // the rest stays zero: that is the padding

  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const key = await deriveFileKey(fromBase64Url(linkKeyText), salt, password);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadFor(id) }, key, plain));
  plain.fill(0);

  const out = new Uint8Array(HEADER_OFFSET + ciphertext.length);
  out.set(MAGIC, 0);
  out.set(salt, MAGIC.length);
  out.set(iv, MAGIC.length + SALT_BYTES);
  out.set(ciphertext, HEADER_OFFSET);
  return out;
}

export async function decryptFile(
  blob: Uint8Array<ArrayBuffer>,
  id: string,
  linkKeyText: string,
  password?: string,
): Promise<DecryptedFile> {
  if (!KEY_PATTERN.test(linkKeyText)) throw new DecryptError('Malformed link');
  if (blob.length < HEADER_OFFSET + 16 + 4) throw new DecryptError('Damaged file');
  for (let i = 0; i < MAGIC.length; i++) if (blob[i] !== MAGIC[i]) throw new DecryptError('Unknown file format');

  const salt = blob.slice(MAGIC.length, MAGIC.length + SALT_BYTES);
  const iv = blob.slice(MAGIC.length + SALT_BYTES, HEADER_OFFSET);
  const key = await deriveFileKey(fromBase64Url(linkKeyText), salt, password);

  let plain: Uint8Array<ArrayBuffer>;
  try {
    plain = new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadFor(id) }, key, blob.subarray(HEADER_OFFSET)),
    );
  } catch {
    throw new DecryptError();
  }
  return parseFrame(plain);
}

function parseFrame(plain: Uint8Array<ArrayBuffer>): DecryptedFile {
  // GCM already authenticated these bytes, but the parser stays strict anyway.
  const headerLength = new DataView(plain.buffer, plain.byteOffset, plain.byteLength).getUint32(0);
  if (headerLength > 4096 || 4 + headerLength > plain.length) throw new DecryptError('Damaged file');
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain.subarray(4, 4 + headerLength)));
  } catch {
    throw new DecryptError('Damaged file');
  }
  if (typeof raw !== 'object' || raw === null) throw new DecryptError('Damaged file');
  const h = raw as { v?: unknown; n?: unknown; t?: unknown; s?: unknown };
  if (h.v !== 1 || typeof h.n !== 'string' || typeof h.t !== 'string' || typeof h.s !== 'number') {
    throw new DecryptError('Damaged file');
  }
  const start = 4 + headerLength;
  if (!Number.isSafeInteger(h.s) || h.s < 0 || start + h.s > plain.length) throw new DecryptError('Damaged file');
  return { name: safeFileName(h.n), type: h.t, size: h.s, bytes: plain.slice(start, start + h.s) };
}

/** File names come from the sender: strip paths, control characters and odd dots. */
export function safeFileName(name: string): string {
  let cleaned = name
    .replace(/[\u0000-\u001f\u007f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '')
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
export async function claimToken(linkKeyText: string): Promise<string> {
  if (!KEY_PATTERN.test(linkKeyText)) throw new DecryptError('Malformed link');
  const hkdf = await crypto.subtle.importKey('raw', fromBase64Url(linkKeyText), 'HKDF', false, ['deriveBits']);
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
