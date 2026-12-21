// Constants shared by the browser app and the Pages Functions.
// Keep this file free of DOM and Workers types so both sides can import it.

const MiB = 1024 * 1024;

/** Largest file a user can pick, before encryption and padding. */
export const MAX_FILE_BYTES = 100 * MiB;

/** Files above this size can live at most one day. */
export const LONG_EXPIRY_MAX_FILE = 20 * MiB;

/** Plaintext bytes per encrypted chunk. Each chunk is one KV value (KV allows 25 MiB). */
export const CHUNK_PLAIN = 8 * MiB;

/** Per-chunk overhead on the wire: 12-byte IV + 16-byte GCM tag. */
export const CHUNK_OVERHEAD = 28;

/** Padded stream for a 100 MiB file is at most 101 MiB -> 13 chunks. */
export const MAX_CHUNKS = 13;

/** Largest total ciphertext the server accepts for one file. */
export const MAX_UPLOAD_BYTES = 101 * MiB + MAX_CHUNKS * CHUNK_OVERHEAD;

/** Ciphertext size that a 20 MiB file can reach (21 MiB padded, 3 chunks). Above it, max expiry is 1 day. */
export const LONG_EXPIRY_MAX_BYTES = 21 * MiB + 3 * CHUNK_OVERHEAD;
export const BIG_FILE_MAX_EXPIRY = 86400;

/** Salt: 16 bytes base64url = 22 chars. */
export const SALT_PATTERN = /^[A-Za-z0-9_-]{22}$/;

/** Allowed lifetimes, in seconds. Anything else is rejected by the server. */
export const EXPIRY_OPTIONS = [600, 3600, 86400, 604800] as const;
export type ExpirySeconds = (typeof EXPIRY_OPTIONS)[number];

/** File ids: 16 random bytes, base64url without padding = 22 chars. */
export const ID_PATTERN = /^[A-Za-z0-9_-]{22}$/;

/** Keys: 32 random bytes, base64url without padding = 43 chars. */
export const KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** Magic bytes at the start of every encrypted blob (format version 2). */
export const MAGIC = new Uint8Array([0x41, 0x53, 0x48, 0x32]); // "ASH2"

/** Download claim tokens: 32 bytes base64url = 43 chars. */
export const CLAIM_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function isExpiry(value: number): value is ExpirySeconds {
  return (EXPIRY_OPTIONS as readonly number[]).includes(value);
}
