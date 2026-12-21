// Thin client for the Ashlink API. Only ciphertext ever leaves the browser.

import type { ExpirySeconds } from './shared';

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
  ) {
    super(code);
    this.name = 'ApiError';
  }
}

export interface UploadResult {
  id: string;
  expiresAt: number;
  burn: boolean;
  deleteToken: string;
}

export interface FileMeta {
  size: number;
  chunks: number;
  salt: string;
  expiresAt: number;
  burn: boolean;
}

async function errorOf(res: Response): Promise<ApiError> {
  let code = 'http_' + res.status;
  try {
    const body = (await res.json()) as { error?: string };
    if (body.error) code = body.error;
  } catch {
    /* not JSON */
  }
  return new ApiError(res.status, code);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Retries 503 (KV still propagating or briefly failing) and network blips a few times. */
async function withRetry<T>(fn: () => Promise<T>, tries = 4): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      const retryable = err instanceof ApiError && (err.status === 503 || err.status === 0);
      if (!retryable || attempt >= tries) throw err;
      await sleep(1500 * attempt);
    }
  }
}

export async function createUpload(
  id: string,
  opts: { expires: ExpirySeconds; burn: boolean; claim: string; salt: string; chunks: number; bytes: number },
): Promise<UploadResult> {
  const res = await fetch(`/api/files/${id}`, {
    method: 'POST',
    headers: {
      'X-Ashlink-Expires': String(opts.expires),
      'X-Ashlink-Burn': opts.burn ? '1' : '0',
      'X-Ashlink-Claim': opts.claim,
      'X-Ashlink-Salt': opts.salt,
      'X-Ashlink-Chunks': String(opts.chunks),
      'X-Ashlink-Bytes': String(opts.bytes),
    },
  });
  if (res.status !== 201) throw await errorOf(res);
  return (await res.json()) as UploadResult;
}

/** Uploads one encrypted chunk. XHR, because fetch() still has no upload progress events. */
export function uploadChunk(id: string, index: number, token: string, body: Uint8Array<ArrayBuffer>, onProgress: (f: number) => void): Promise<void> {
  return withRetry(
    () =>
      new Promise<void>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open('PUT', `/api/files/${id}/chunks/${index}`);
        xhr.setRequestHeader('Content-Type', 'application/octet-stream');
        xhr.setRequestHeader('X-Ashlink-Delete-Token', token);
        xhr.responseType = 'json';
        xhr.upload.onprogress = (e) => {
          if (e.lengthComputable) onProgress(e.loaded / e.total);
        };
        xhr.onload = () => {
          if (xhr.status === 204) resolve();
          else reject(new ApiError(xhr.status, (xhr.response as { error?: string } | null)?.error ?? 'http_' + xhr.status));
        };
        xhr.onerror = () => reject(new ApiError(0, 'network'));
        xhr.send(body);
      }),
  );
}

export async function fetchMeta(id: string): Promise<FileMeta> {
  const res = await fetch(`/api/files/${id}/meta`, { cache: 'no-store' });
  if (!res.ok) throw await errorOf(res);
  return (await res.json()) as FileMeta;
}

export async function openFile(id: string, claim: string): Promise<{ ticket: string | null; chunks: number; burn: boolean }> {
  const res = await fetch(`/api/files/${id}/open`, { method: 'POST', cache: 'no-store', headers: { 'X-Ashlink-Claim': claim } });
  if (!res.ok) throw await errorOf(res);
  return (await res.json()) as { ticket: string | null; chunks: number; burn: boolean };
}

export function fetchChunk(id: string, index: number, auth: { ticket: string | null; claim: string }, onProgress: (f: number) => void): Promise<Uint8Array<ArrayBuffer>> {
  return withRetry(async () => {
    let res: Response;
    try {
      res = await fetch(`/api/files/${id}/chunks/${index}`, { cache: 'no-store', headers: auth.ticket ? { 'X-Ashlink-Ticket': auth.ticket } : { 'X-Ashlink-Claim': auth.claim } });
    } catch {
      throw new ApiError(0, 'network');
    }
    if (!res.ok) throw await errorOf(res);
    const total = Number(res.headers.get('Content-Length')) || 0;
    if (!res.body || !total) return new Uint8Array(await res.arrayBuffer());
    const out = new Uint8Array(total);
    const reader = res.body.getReader();
    let offset = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (offset + value.length > total) throw new ApiError(0, 'bad_length');
      out.set(value, offset);
      offset += value.length;
      onProgress(offset / total);
    }
    if (offset !== total) throw new ApiError(0, 'bad_length');
    return out;
  });
}

export async function ackFile(id: string, ticket: string): Promise<void> {
  const res = await fetch(`/api/files/${id}/ack`, { method: 'POST', cache: 'no-store', headers: { 'X-Ashlink-Ticket': ticket } });
  if (!res.ok) throw await errorOf(res);
}

export async function revokeFile(id: string, deleteToken: string): Promise<void> {
  const res = await fetch(`/api/files/${id}`, { method: 'DELETE', headers: { 'X-Ashlink-Delete-Token': deleteToken } });
  if (!res.ok && res.status !== 404) throw await errorOf(res);
}
