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

export function uploadBlob(
  id: string,
  blob: Uint8Array<ArrayBuffer>,
  expires: ExpirySeconds,
  burn: boolean,
  claim: string,
  onProgress: (fraction: number) => void,
): Promise<UploadResult> {
  // XHR, because fetch() still has no upload progress events.
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', `/api/files/${id}`);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('X-Ashlink-Expires', String(expires));
    xhr.setRequestHeader('X-Ashlink-Burn', burn ? '1' : '0');
    xhr.setRequestHeader('X-Ashlink-Claim', claim);
    xhr.responseType = 'json';
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      const body = xhr.response as (UploadResult & { error?: string }) | null;
      if (xhr.status === 201 && body) resolve(body);
      else reject(new ApiError(xhr.status, body?.error ?? 'http_' + xhr.status));
    };
    xhr.onerror = () => reject(new ApiError(0, 'network'));
    xhr.send(blob);
  });
}

export async function fetchMeta(id: string): Promise<FileMeta> {
  const res = await fetch(`/api/files/${id}/meta`, { cache: 'no-store' });
  if (!res.ok) throw await errorOf(res);
  return (await res.json()) as FileMeta;
}

export async function downloadBlob(id: string, claim: string, onProgress: (fraction: number) => void): Promise<Uint8Array<ArrayBuffer>> {
  const res = await fetch(`/api/files/${id}`, { cache: 'no-store', headers: { 'X-Ashlink-Claim': claim } });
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
}

export async function revokeFile(id: string, deleteToken: string): Promise<void> {
  const res = await fetch(`/api/files/${id}`, { method: 'DELETE', headers: { 'X-Ashlink-Delete-Token': deleteToken } });
  if (!res.ok && res.status !== 404) throw await errorOf(res);
}
