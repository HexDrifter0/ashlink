// In-memory stand-ins for Cloudflare KV and D1 so the handlers can be tested
// in Node. D1 is SQLite, so the D1 shim runs the real SQL on node:sqlite.
import { DatabaseSync } from 'node:sqlite';

export function fakeD1(): D1Database {
  const sqlite = new DatabaseSync(':memory:');
  const make = (sql: string, args: unknown[] = []) => {
    const stmt = {
      bind: (...a: unknown[]) => make(sql, a),
      async first<T>() {
        const row = sqlite.prepare(sql).get(...(args as never[]));
        return (row ?? null) as T | null;
      },
      async run() {
        const r = sqlite.prepare(sql).run(...(args as never[]));
        return { success: true, meta: { changes: Number(r.changes) }, results: [] };
      },
      async all<T>() {
        return { success: true, meta: {}, results: sqlite.prepare(sql).all(...(args as never[])) as T[] };
      },
    };
    return stmt;
  };
  const db = {
    prepare: (sql: string) => make(sql),
    async batch(stmts: Array<{ run(): Promise<unknown> }>) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  };
  return db as unknown as D1Database;
}

export function fakeKV(clock: () => number): KVNamespace & { size(): number } {
  const store = new Map<string, { value: Uint8Array; expires: number }>();
  const kv = {
    async put(key: string, value: Uint8Array | ArrayBuffer, opts?: { expirationTtl?: number }) {
      const bytes = value instanceof Uint8Array ? value.slice() : new Uint8Array(value.slice(0));
      store.set(key, { value: bytes, expires: opts?.expirationTtl ? clock() + opts.expirationTtl : Infinity });
    },
    async get(key: string) {
      const e = store.get(key);
      if (!e || e.expires <= clock()) return null;
      return e.value.buffer.slice(e.value.byteOffset, e.value.byteOffset + e.value.byteLength);
    },
    async delete(key: string) {
      store.delete(key);
    },
    size: () => store.size,
  };
  return kv as unknown as KVNamespace & { size(): number };
}
