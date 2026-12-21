// Bindings configured in the Cloudflare Pages project settings.
export interface Env {
  /** KV namespace that holds the encrypted chunks, one value per chunk, with a TTL. */
  FILES: KVNamespace;
  /** D1 database for metadata, burn-after-read claims and rate limits. */
  DB: D1Database;
  /** Secret used to HMAC IP addresses for rate limiting. Required. */
  RL_SALT?: string;
}

export interface Limits {
  /** New files per IP per hour. */
  uploadsPerHour: number;
  /** Ciphertext megabytes per IP per day. */
  uploadMBPerIpDay: number;
  /** API reads (meta, open, chunk) per IP per hour. */
  readsPerHour: number;
  /** Chunk writes per day across everyone, below the KV free tier (1,000 writes/day). */
  kvWritesPerDay: number;
  /** Upper bound for bytes stored at once, below the KV free tier (1 GB). */
  storageBytes: number;
  /** How long a download ticket stays valid, in seconds. */
  ticketSeconds: number;
}

export const DEFAULT_LIMITS: Limits = {
  uploadsPerHour: 12,
  uploadMBPerIpDay: 300,
  readsPerHour: 400,
  kvWritesPerDay: 900,
  storageBytes: 800 * 1024 * 1024,
  ticketSeconds: 600,
};
