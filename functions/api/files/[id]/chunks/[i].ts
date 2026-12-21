import { getChunk, putChunk } from '../../../../../server/handlers';
import type { Env } from '../../../../../server/env';

const p = (v: string | string[] | undefined): string => (typeof v === 'string' ? v : '');

export const onRequestGet: PagesFunction<Env, 'id' | 'i'> = (ctx) => getChunk(ctx.request, ctx.env, ctx, p(ctx.params.id), p(ctx.params.i));
export const onRequestPut: PagesFunction<Env, 'id' | 'i'> = (ctx) => putChunk(ctx.request, ctx.env, ctx, p(ctx.params.id), p(ctx.params.i));
