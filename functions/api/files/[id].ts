import { download, revoke, upload } from '../../../server/handlers';
import type { Env } from '../../../server/env';

const idOf = (params: Record<string, string | string[]>): string => (typeof params.id === 'string' ? params.id : '');

export const onRequestPut: PagesFunction<Env, 'id'> = (ctx) => upload(ctx.request, ctx.env, ctx, idOf(ctx.params));
export const onRequestGet: PagesFunction<Env, 'id'> = (ctx) => download(ctx.request, ctx.env, ctx, idOf(ctx.params));
export const onRequestDelete: PagesFunction<Env, 'id'> = (ctx) => revoke(ctx.request, ctx.env, ctx, idOf(ctx.params));
