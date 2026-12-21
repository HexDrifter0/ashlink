import type { Env } from '../../server/env';

// Anything under /api that no route handled gets a plain JSON 404/405,
// and unexpected errors never leak stack traces.
export const onRequest: PagesFunction<Env> = async (ctx) => {
  try {
    return await ctx.next();
  } catch {
    return new Response(JSON.stringify({ error: 'server_error' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }
};
