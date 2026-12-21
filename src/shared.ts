// Constants shared by the browser app and the Pages Functions.
// Keep this file free of DOM and Workers types so both sides can import it.

/** Largest file a user can pick, before encryption and padding. */
export const MAX_FILE_BYTES = 20 * 1024 * 1024; // 20 MiB

/** Largest encrypted upload the server accepts (padding + header + GCM tag fit in this). */
export const MAX_UPLOAD_BYTES = 22 * 1024 * 1024; // 22 MiB, KV allows 25 MiB per value

/** Allowed lifetimes, in seconds. Anything else is rejected by the server. */
export const EXPIRY_OPTIONS = [600, 3600, 86400, 604800] as const;
export type ExpirySeconds = (typeof EXPIRY_OPTIONS)[number];

/** File ids: 16 random bytes, base64url without padding = 22 chars. */
export const ID_PATTERN = /^[A-Za-z0-9_-]{22}$/;

/** Keys: 32 random bytes, base64url without padding = 43 chars. */
export const KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** Magic bytes at the start of every encrypted blob (format version 1). */
export const MAGIC = new Uint8Array([0x41, 0x53, 0x48, 0x31]); // "ASH1"

/** Download claim tokens: 32 bytes base64url = 43 chars. */
export const CLAIM_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function isExpiry(value: number): value is ExpirySeconds {
  return (EXPIRY_OPTIONS as readonly number[]).includes(value);
}
