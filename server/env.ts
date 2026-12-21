// Bindings configured in the Cloudflare Pages project settings.
export interface Env {
  /** KV namespace that holds the encrypted blobs (with a TTL). */
  FILES: KVNamespace;
  /** D1 database for metadata, burn-after-read claims and rate limits. */
  DB: D1Database;
  /** Optional secret used to hash IP addresses for rate limiting. */
  RL_SALT?: string;
}

export interface Limits {
  uploadsPerHour: number;
  readsPerHour: number;
  uploadsPerDay: number;
  /** Upper bound for bytes stored at once, below the KV free tier (1 GB). */
  storageBytes: number;
}

export const DEFAULT_LIMITS: Limits = {
  uploadsPerHour: 12,
  readsPerHour: 120,
  uploadsPerDay: 500,
  storageBytes: 800 * 1024 * 1024,
};
